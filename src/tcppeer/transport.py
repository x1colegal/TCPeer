"""Direct TCP address-family policy and connection helpers."""

from __future__ import annotations

from dataclasses import dataclass
import asyncio
import errno
import ipaddress
import logging
import random
import socket
import struct
from typing import Iterable


class DirectConnectionError(ConnectionError):
    """Raised when the mandatory direct connection cannot be established."""


DIRECT_STREAM_BUFFER_LIMIT = 4 * 1024 * 1024
LOG = logging.getLogger("tcppeer.transport")


def is_usable_ipv6(address: str | None) -> bool:
    if not address:
        return False
    try:
        parsed = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    return isinstance(parsed, ipaddress.IPv6Address) and not (
        parsed.is_unspecified
        or parsed.is_loopback
        or parsed.is_multicast
        or parsed.is_link_local
        or parsed.ipv4_mapped is not None
    )


def set_ipv6_prefer_public(sock: socket.socket) -> None:
    """RFC 5014: Instruct the kernel to prefer stable public IPv6 addresses over temporary privacy ones."""
    if sock.family == socket.AF_INET6:
        try:
            # IPV6_ADDR_PREFERENCES = 72, IPV6_PREFER_SRC_PUBLIC = 0x0002
            sock.setsockopt(socket.IPPROTO_IPV6, 72, 2)
        except OSError:
            pass


def choose_family(local_ipv6: Iterable[str], remote_ipv6: Iterable[str]) -> socket.AddressFamily:
    local_has_ipv6 = any(is_usable_ipv6(item) for item in local_ipv6)
    remote_has_ipv6 = any(is_usable_ipv6(item) for item in remote_ipv6)
    return socket.AF_INET6 if local_has_ipv6 and remote_has_ipv6 else socket.AF_INET


async def resolve_tcp_endpoints(
    host: str,
    port: int,
    *,
    use_ips: bool = False,
    ipv4: str | None = None,
    ipv6: str | None = None,
):
    """Resolve a coordinator DNS name or use explicit IPv4/IPv6 addresses."""
    if use_ips:
        endpoints = []
        if ipv4 and ipv4.strip():
            endpoints.append((socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, ipv4.strip(), (ipv4.strip(), port)))
        if ipv6 and ipv6.strip():
            addr6 = ipv6.strip().strip("[]")
            endpoints.append((socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, addr6, (addr6, port, 0, 0)))
        if not endpoints:
            raise DirectConnectionError("no coordinator IPv4 or IPv6 address configured")
        return endpoints

    normalized = host.strip().strip("[]")
    if not normalized:
        raise DirectConnectionError("coordinator DNS name is empty")
    loop = asyncio.get_running_loop()
    try:
        return await loop.getaddrinfo(
            normalized,
            port,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
            proto=socket.IPPROTO_TCP,
        )
    except socket.gaierror as exc:
        raise DirectConnectionError(f"cannot resolve coordinator DNS name: {host}") from exc


@dataclass(frozen=True)
class Endpoint:
    address: str
    port: int
    family: socket.AddressFamily


class DirectConnector:
    """Attempt exactly one policy-approved direct TCP family."""

    def __init__(self, timeout: float = 8.0, retry_window: float = 12.0):
        self.timeout = timeout
        self.retry_window = retry_window

    @staticmethod
    def _retry_without_prebound(exc: Exception) -> bool:
        # A reserved candidate is only the first SYN attempt.  In a real TCP
        # simultaneous-open the other peer may not have entered SYN-SENT yet,
        # so a NAT or host can reject that first SYN.  Discard the failed
        # candidate and keep retrying from the same local port with fresh
        # sockets during the existing retry window.
        return isinstance(exc, (OSError, asyncio.TimeoutError))

    @staticmethod
    def _retry_delay(exc: Exception) -> float:
        """De-phase simultaneous-open retries after an immediate TCP RST."""
        if isinstance(exc, OSError) and exc.errno == errno.ECONNREFUSED:
            return random.uniform(0.015, 0.075)
        return 0.1

    async def connect(
        self,
        local: Endpoint,
        remote: Endpoint,
        required_family: socket.AddressFamily,
        prebound_socket: socket.socket | None = None,
        *,
        peer_id: str = "unknown",
        attempt: int = 0,
    ):
        if local.family != required_family or remote.family != required_family:
            raise DirectConnectionError("endpoint family violates transport policy")
        loop = asyncio.get_running_loop()
        # The coordinator leases a simultaneous-open pair for 13 seconds and
        # Android attempts it for 12 seconds.  Keeping a Python connector alive
        # for the old 60-second window made it reject subsequent coordinated
        # rounds as attempt-already-active after the remote side had already
        # stopped punching.  End just before the lease expires so the next
        # PUNCH-GO can create a fresh, synchronized attempt.
        deadline = loop.time() + self.retry_window
        first_refused_at: float | None = None
        last_exc = None

        while loop.time() < deadline:
            sock = prebound_socket or socket.socket(required_family, socket.SOCK_STREAM, socket.IPPROTO_TCP)
            sock.setblocking(False)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if required_family == socket.AF_INET6:
                try:
                    # IPV6_ADDR_PREFERENCES = 72, IPV6_PREFER_SRC_PUBLIC = 0x0002 (RFC 5014)
                    sock.setsockopt(socket.IPPROTO_IPV6, 72, 2)
                except OSError:
                    pass
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            if hasattr(socket, "SO_REUSEPORT"):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)

            try:
                bind_candidates = [local.address]
                wildcard = "::" if required_family == socket.AF_INET6 else "0.0.0.0"
                if prebound_socket is None and local.address != wildcard:
                    bind_candidates.append(wildcard)

                if prebound_socket is None:
                    bound = False
                    bind_error = None
                    for bind_address in bind_candidates:
                        try:
                            sock.bind((bind_address, local.port))
                            bound = True
                            LOG.info(
                                "direct-connect bind-ok ts=%.6f peer_id=%s family=%s attempt=%s initiated=yes fd=%s local=%s:%s remote=%s:%s",
                                loop.time(),
                                peer_id,
                                "tcp6" if required_family == socket.AF_INET6 else "tcp4",
                                attempt,
                                sock.fileno(),
                                bind_address,
                                local.port,
                                remote.address,
                                remote.port,
                            )
                            break
                        except OSError as exc:
                            bind_error = exc
                            LOG.warning(
                                "direct-connect bind-failed ts=%.6f peer_id=%s family=%s attempt=%s initiated=yes fd=%s local=%s:%s remote=%s:%s errno=%s reason=%s",
                                loop.time(),
                                peer_id,
                                "tcp6" if required_family == socket.AF_INET6 else "tcp4",
                                attempt,
                                sock.fileno(),
                                bind_address,
                                local.port,
                                remote.address,
                                remote.port,
                                getattr(exc, "errno", None),
                                exc,
                            )
                            if exc.errno not in {99, 49, 19}:
                                raise
                    if not bound:
                        raise bind_error or OSError("bind failed")

                LOG.info(
                    "direct-connect connect-start ts=%.6f peer_id=%s family=%s attempt=%s initiated=yes fd=%s local=%s remote=%s:%s",
                    loop.time(),
                    peer_id,
                    "tcp6" if required_family == socket.AF_INET6 else "tcp4",
                    attempt,
                    sock.fileno(),
                    sock.getsockname(),
                    remote.address,
                    remote.port,
                )

                remaining = deadline - loop.time()
                attempt_timeout = min(self.timeout, remaining)
                await asyncio.wait_for(
                    loop.sock_connect(sock, (remote.address, remote.port)),
                    attempt_timeout,
                )

                LOG.info(
                    "direct-connect connect-ok ts=%.6f peer_id=%s family=%s attempt=%s initiated=yes fd=%s local=%s remote=%s",
                    loop.time(),
                    peer_id,
                    "tcp6" if required_family == socket.AF_INET6 else "tcp4",
                    attempt,
                    sock.fileno(),
                    sock.getsockname(),
                    sock.getpeername(),
                )

                reader, writer = await asyncio.open_connection(
                    sock=sock,
                    limit=DIRECT_STREAM_BUFFER_LIMIT,
                )
                # asyncio enables TCP_NODELAY for TCP transports by default.
                # TCPeer intentionally leaves Nagle enabled so adjacent raw-IP
                # writes can be coalesced by the kernel.
                transport_socket = writer.get_extra_info("socket")
                if transport_socket is not None:
                    transport_socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 0)
                return reader, writer

            except asyncio.CancelledError:
                LOG.info(
                    "direct-connect cancelled ts=%.6f peer_id=%s family=%s attempt=%s initiated=yes fd=%s",
                    loop.time(),
                    peer_id,
                    "tcp6" if required_family == socket.AF_INET6 else "tcp4",
                    attempt,
                    sock.fileno(),
                )
                sock.close()
                raise
            except Exception as exc:
                last_exc = exc
                LOG.warning(
                    "direct-connect failed ts=%.6f peer_id=%s family=%s attempt=%s initiated=yes fd=%s local=%s remote=%s:%s reason=%s",
                    loop.time(),
                    peer_id,
                    "tcp6" if required_family == socket.AF_INET6 else "tcp4",
                    attempt,
                    sock.fileno(),
                    sock.getsockname() if sock.fileno() >= 0 else "closed",
                    remote.address,
                    remote.port,
                    exc,
                )
                sock.close()

                if isinstance(exc, ConnectionRefusedError):
                    now = loop.time()
                    if first_refused_at is None:
                        first_refused_at = now
                    elif now - first_refused_at >= 2.0:
                        break
                else:
                    first_refused_at = None

                if prebound_socket is not None:
                    if self._retry_without_prebound(exc):
                        # A recently closed direct stream can leave its exact
                        # four-tuple unavailable even though the local address
                        # is still valid. The reserved candidate is only an
                        # optimization; discard it and continue the same retry
                        # window with a freshly bound socket.
                        LOG.info(
                            "direct-connect retry-fresh-socket ts=%.6f peer_id=%s family=%s attempt=%s reason=prebound-connect-failed error=%s",
                            loop.time(),
                            peer_id,
                            "tcp6" if required_family == socket.AF_INET6 else "tcp4",
                            attempt,
                            exc,
                        )
                        prebound_socket = None
                        await asyncio.sleep(self._retry_delay(exc))
                        continue
                    break

                await asyncio.sleep(self._retry_delay(exc))

        family_name = "TCP6" if required_family == socket.AF_INET6 else "TCP4"
        raise DirectConnectionError(
            f"{family_name} direct connection failed after retry window"
        ) from last_exc

    # No alternate-family attempt exists here by design. Callers must treat an
    # exception as final when IPv6 was selected.
