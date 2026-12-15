"""Minimal DHCPv6 Prefix Delegation client for TCPeer."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import ipaddress
import logging
import os
import socket
import struct
import subprocess

LOG = logging.getLogger("tcppeer.pd")

CLIENT_PORT = 546
SERVER_PORT = 547

SOLICIT = 1
ADVERTISE = 2
REQUEST = 3
RENEW = 5
REBIND = 6
REPLY = 7
RELEASE = 8

OPT_CLIENTID = 1
OPT_SERVERID = 2
OPT_ORO = 6
OPT_ELAPSED_TIME = 8
OPT_STATUS_CODE = 13
OPT_IA_PD = 25
OPT_IAPREFIX = 26

STATUS_SUCCESS = 0

ALL_DHCP_RELAY_AGENTS_AND_SERVERS = "ff02::1:2"


@dataclass(frozen=True)
class DelegatedPrefix:
    prefix: ipaddress.IPv6Network
    preferred_lifetime: int
    valid_lifetime: int
    server_id: bytes
    t1: int = 0
    t2: int = 0
    iaid: int = 0


def discover_ipv6_upstream(excluded: set[str]) -> str | None:
    try:
        result = subprocess.run(
            ("ip", "-6", "route", "show", "default"),
            check=False,
            capture_output=True,
            text=True,
        )
    except OSError:
        return None

    for line in result.stdout.splitlines():
        fields = line.split()
        if "dev" not in fields:
            continue
        index = fields.index("dev") + 1
        if index >= len(fields):
            continue
        interface = fields[index]
        if interface not in excluded:
            return interface

    return None


def _option(code: int, payload: bytes) -> bytes:
    return struct.pack("!HH", code, len(payload)) + payload


def _duid() -> bytes:
    # DUID-EN with a TCPeer private enterprise identifier.
    # Persistence comes from machine-id.
    try:
        machine_id = open("/etc/machine-id", "rb").read().strip()
    except OSError:
        machine_id = os.urandom(16).hex().encode()

    identifier = machine_id[:32]
    return struct.pack("!HI", 2, 0x54505044) + identifier


def _ia_prefix(delegated: DelegatedPrefix) -> bytes:
    return struct.pack(
        "!IIB16s",
        delegated.preferred_lifetime,
        delegated.valid_lifetime,
        delegated.prefix.prefixlen,
        delegated.prefix.network_address.packed,
    )


def _ia_pd(iaid: int, delegated: DelegatedPrefix | None = None) -> bytes:
    header = struct.pack("!III", iaid, 0, 0)
    if delegated is None:
        return header
    return header + _option(OPT_IAPREFIX, _ia_prefix(delegated))


def _message(
    kind: int,
    transaction: bytes,
    duid: bytes,
    iaid: int,
    server_id: bytes | None = None,
    delegated: DelegatedPrefix | None = None,
) -> bytes:
    body = _option(OPT_CLIENTID, duid)
    if server_id is not None:
        body += _option(OPT_SERVERID, server_id)
    body += _option(OPT_ELAPSED_TIME, b"\x00\x00")
    body += _option(OPT_IA_PD, _ia_pd(iaid, delegated=delegated))
    return bytes((kind,)) + transaction + body


def _options(data: bytes):
    offset = 0
    while offset + 4 <= len(data):
        code, length = struct.unpack_from("!HH", data, offset)
        offset += 4
        end = offset + length
        if end > len(data):
            break
        yield code, data[offset:end]
        offset = end


def _parse_pd(packet: bytes, transaction: bytes) -> DelegatedPrefix | None:
    if len(packet) < 4 or packet[1:4] != transaction:
        return None
    if packet[0] not in (ADVERTISE, REPLY):
        return None

    server_id = None
    ia_pd = None
    top_status = STATUS_SUCCESS

    for code, payload in _options(packet[4:]):
        if code == OPT_SERVERID:
            server_id = payload
        elif code == OPT_IA_PD:
            ia_pd = payload
        elif code == OPT_STATUS_CODE and len(payload) >= 2:
            top_status = struct.unpack_from("!H", payload, 0)[0]

    if top_status != STATUS_SUCCESS or server_id is None or ia_pd is None or len(ia_pd) < 12:
        return None

    iaid, t1, t2 = struct.unpack_from("!III", ia_pd, 0)
    ia_status = STATUS_SUCCESS
    found_prefix: DelegatedPrefix | None = None

    for code, payload in _options(ia_pd[12:]):
        if code == OPT_STATUS_CODE and len(payload) >= 2:
            ia_status = struct.unpack_from("!H", payload, 0)[0]
            continue
        if code != OPT_IAPREFIX or len(payload) < 25:
            continue

        preferred, valid, prefix_length = struct.unpack_from("!IIB", payload, 0)
        if valid == 0:
            continue
        prefix_address = ipaddress.IPv6Address(payload[9:25])

        try:
            prefix = ipaddress.ip_network(
                f"{prefix_address}/{prefix_length}",
                strict=False,
            )
        except ValueError:
            continue

        if found_prefix is None:
            found_prefix = DelegatedPrefix(
                prefix=prefix,
                preferred_lifetime=preferred,
                valid_lifetime=valid,
                server_id=server_id,
                t1=t1,
                t2=t2,
                iaid=iaid,
            )

    if ia_status != STATUS_SUCCESS:
        return None
    return found_prefix


class PrefixDelegationClient:
    def __init__(self, interface: str):
        self.interface = interface
        self.duid = _duid()
        self.iaid = socket.if_nametoindex(interface)

    async def _recv_matching(
        self,
        loop: asyncio.AbstractEventLoop,
        sock: socket.socket,
        transaction: bytes,
        expected_kind: int,
        timeout: float,
    ) -> DelegatedPrefix | None:
        deadline = loop.time() + timeout
        while True:
            remaining = deadline - loop.time()
            if remaining <= 0:
                return None
            try:
                packet, _ = await asyncio.wait_for(
                    loop.sock_recvfrom(sock, 65535),
                    remaining,
                )
            except asyncio.TimeoutError:
                return None

            if not packet or packet[0] != expected_kind:
                continue

            parsed = _parse_pd(packet, transaction)
            if parsed is not None:
                return parsed

    def _open_socket(self) -> tuple[socket.socket, tuple[str, int, int, int]]:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        sock.setblocking(False)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(
            socket.SOL_SOCKET,
            socket.SO_BINDTODEVICE,
            self.interface.encode() + b"\0",
        )
        sock.bind(("::", CLIENT_PORT))
        destination = (
            ALL_DHCP_RELAY_AGENTS_AND_SERVERS,
            SERVER_PORT,
            0,
            socket.if_nametoindex(self.interface),
        )
        return sock, destination

    async def _send_and_recv_reply(
        self,
        kind: int,
        delegated: DelegatedPrefix,
        *,
        include_server_id: bool,
        timeout: float = 3.0,
        attempts: int = 2,
    ) -> DelegatedPrefix | None:
        loop = asyncio.get_running_loop()
        sock, destination = self._open_socket()
        try:
            total_attempts = max(1, attempts)
            for attempt in range(1, total_attempts + 1):
                transaction = os.urandom(3)
                msg = _message(
                    kind,
                    transaction,
                    self.duid,
                    delegated.iaid or self.iaid,
                    server_id=delegated.server_id if include_server_id else None,
                    delegated=delegated,
                )
                await loop.sock_sendto(sock, msg, destination)
                reply = await self._recv_matching(loop, sock, transaction, REPLY, timeout)
                if reply is not None:
                    return reply
                if attempt < total_attempts:
                    await asyncio.sleep(0.5)
            return None
        except (OSError, ValueError) as exc:
            LOG.warning("DHCPv6-PD kind=%d failed on %s: %s", kind, self.interface, exc)
            return None
        finally:
            sock.close()

    async def renew(
        self,
        delegated: DelegatedPrefix,
        timeout: float = 3.0,
        attempts: int = 2,
    ) -> DelegatedPrefix | None:
        renewed = await self._send_and_recv_reply(
            RENEW,
            delegated,
            include_server_id=True,
            timeout=timeout,
            attempts=attempts,
        )
        if renewed is not None:
            LOG.info("DHCPv6-PD renewed %s on %s", renewed.prefix, self.interface)
        return renewed

    async def rebind(
        self,
        delegated: DelegatedPrefix,
        timeout: float = 3.0,
        attempts: int = 2,
    ) -> DelegatedPrefix | None:
        rebound = await self._send_and_recv_reply(
            REBIND,
            delegated,
            include_server_id=False,
            timeout=timeout,
            attempts=attempts,
        )
        if rebound is not None:
            LOG.info("DHCPv6-PD rebound %s on %s", rebound.prefix, self.interface)
        return rebound

    async def release(self, delegated: DelegatedPrefix) -> None:
        loop = asyncio.get_running_loop()
        sock = None
        try:
            sock, destination = self._open_socket()
            msg = _message(
                RELEASE,
                os.urandom(3),
                self.duid,
                delegated.iaid or self.iaid,
                server_id=delegated.server_id,
                delegated=delegated,
            )
            await loop.sock_sendto(sock, msg, destination)
            LOG.info("DHCPv6-PD released %s on %s", delegated.prefix, self.interface)
        except OSError as exc:
            LOG.debug("DHCPv6-PD release failed on %s: %s", self.interface, exc)
        finally:
            if sock is not None:
                sock.close()

    async def refresh(
        self,
        delegated: DelegatedPrefix | None,
        timeout: float = 3.0,
    ) -> DelegatedPrefix | None:
        if delegated is not None:
            renewed = await self.renew(delegated, timeout=timeout, attempts=2)
            if renewed is not None:
                return renewed
            rebound = await self.rebind(delegated, timeout=timeout, attempts=2)
            if rebound is not None:
                return rebound
        return await self.acquire(timeout=timeout)

    async def acquire(
        self,
        timeout: float = 3.0,
        attempts: int = 3,
    ) -> DelegatedPrefix | None:
        loop = asyncio.get_running_loop()
        sock = None

        try:
            sock, destination = self._open_socket()

            total_attempts = max(1, attempts)
            for attempt in range(1, total_attempts + 1):
                transaction = os.urandom(3)
                solicit = _message(SOLICIT, transaction, self.duid, self.iaid)

                await loop.sock_sendto(sock, solicit, destination)

                advertised = await self._recv_matching(
                    loop, sock, transaction, ADVERTISE, timeout
                )
                if advertised is None:
                    if attempt < total_attempts:
                        await asyncio.sleep(0.5)
                    continue

                transaction = os.urandom(3)
                request = _message(
                    REQUEST,
                    transaction,
                    self.duid,
                    self.iaid,
                    advertised.server_id,
                )
                await loop.sock_sendto(sock, request, destination)

                delegated = await self._recv_matching(
                    loop, sock, transaction, REPLY, timeout
                )
                if delegated is None:
                    if attempt < total_attempts:
                        await asyncio.sleep(0.5)
                    continue

                LOG.info(
                    "DHCPv6-PD acquired %s from upstream interface %s",
                    delegated.prefix,
                    self.interface,
                )
                return delegated

            return None

        except (OSError, ValueError) as exc:
            LOG.warning(
                "DHCPv6-PD failed on %s: %s",
                self.interface,
                exc,
            )
            return None
        finally:
            if sock is not None:
                sock.close()


def slaac_subnet(prefix: ipaddress.IPv6Network) -> ipaddress.IPv6Network | None:
    """Take the first /64 from a delegated prefix."""
    if prefix.prefixlen > 64:
        return None
    if prefix.prefixlen == 64:
        return prefix
    return next(prefix.subnets(new_prefix=64))


def router_address(prefix: ipaddress.IPv6Network) -> ipaddress.IPv6Address:
    return ipaddress.IPv6Address(int(prefix.network_address) + 1)
