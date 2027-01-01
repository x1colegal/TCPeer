"""Stateful TCPeer Linux server."""

from __future__ import annotations

import argparse
import asyncio
from collections import deque
import contextlib
import errno
import fcntl
import hmac
import ipaddress
import logging
import os
from pathlib import Path
import secrets
import signal
import socket
import struct
import sys
import time
import uuid

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tcppeer.address_negotiation import (
    Ipv4AddressAssignment,
    Ipv6AddressAssignment,
    PeerAddressAssignment,
    combine_tpap_assignments,
    encode_addr_req,
    encode_get_addr,
    encode_tpap_reply_ipv4,
    encode_tpap_reply_ipv6,
    merge_tpap_ipv4,
    merge_tpap_ipv6,
    parse_tpap_reply_ipv4,
    parse_tpap_reply_ipv6,
)
from tcppeer.config import ConfigurationError, ServerConfig
from tcppeer.pq_crypto import (
    CIPHER_ALG,
    KEM_ALG,
    AesGcmCipher,
    EncryptedStreamReader,
    EncryptedStreamWriter,
    decode_b64,
    derive_session_keys,
    encode_b64,
    pq_decap,
    pq_handshake_p2p_async,
    pq_keygen,
)
from tcppeer.dns import discover_upstream_dns
from tcppeer.edm import classify_endpoint_mapping, classify_mapping, format_port_guesses, parse_port_guesses, predict_ports
from tcppeer.exit_node import ExitNodeFirewall
from tcppeer.packet import (
    PD_MULTICAST_IID,
    PdMulticastDeduper,
    build_tcp_reset,
    build_tcp_reset_for_flow,
    decrement_ttl_or_hop_limit,
    is_allpeers_packet,
    is_tcp_syn,
    parse_tcp_flow,
    rewrite_ipv4_destination,
    rewrite_ipv6_destination,
)
from tcppeer.protocol import ControlMessage, ProtocolError, encode_data, encode_data_plane_control, encode_tpp_control, read_control, read_data
from tcppeer.pd import PrefixDelegationClient, discover_ipv6_upstream, router_address, slaac_subnet
from tcppeer.state import StateStore
from tcppeer.transport import (
    DirectConnectionError,
    DirectConnector,
    Endpoint,
    choose_family,
    is_usable_ipv6,
    DIRECT_STREAM_BUFFER_LIMIT,
    resolve_tcp_endpoints,
    set_ipv6_prefer_public,
)
from tcppeer.tun import TunDevice

LOG = logging.getLogger("tcppeer.server")

CONTROL_IDLE_SECONDS = 30
CONTROL_REPLY_TIMEOUT_SECONDS = 15
TCP_SOCKET_BUFFER_LIMIT = 8 * 1024 * 1024
DIRECT_BATCH_BYTES = 256 * 1024


def format_endpoint_address(host: str, port: int | str) -> str:
    host_str = str(host).strip()
    if ":" in host_str and not host_str.startswith("["):
        return f"[{host_str}]:{port}"
    return f"{host_str}:{port}"


def configure_tcp_socket_buffer_limits(
    sysctl_root: Path = Path("/proc/sys/net/core"),
    minimum: int = TCP_SOCKET_BUFFER_LIMIT,
) -> None:
    """Raise kernel socket-buffer ceilings used by direct TCP streams."""
    for name in ("rmem_max", "wmem_max"):
        path = sysctl_root / name
        try:
            current = int(path.read_text(encoding="ascii").strip())
            if current < minimum:
                path.write_text(f"{minimum}\n", encoding="ascii")
                LOG.info("Raised net.core.%s from %s to %s", name, current, minimum)
        except (OSError, ValueError) as exc:
            LOG.warning("Could not configure net.core.%s: %s", name, exc)


def public_address(address: str | None) -> str | None:
    if not address:
        return None
    try:
        parsed = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return None
    return str(parsed) if parsed.is_global else None


def discover_direct_ipv4(excluded_interfaces: set[str] | None = None) -> str | None:
    """Find the IPv4 source selected by the kernel's default route."""
    excluded = excluded_interfaces or set()
    # A CLAT interface commonly owns both its point-to-point address and a
    # dedicated 192.0.0.0/29 source. SIOCGIFADDR only returns the first one,
    # while route selection correctly chooses the dedicated CLAT source.
    route_probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        route_probe.connect(("192.0.2.1", 9))
        selected = str(route_probe.getsockname()[0])
        parsed = ipaddress.ip_address(selected)
        if not parsed.is_loopback and not parsed.is_link_local and not parsed.is_unspecified:
            return selected
    except OSError:
        pass
    finally:
        route_probe.close()

    # Retain interface enumeration for systems without an IPv4 default route.
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        for _index, name in socket.if_nameindex():
            if name in excluded or name.startswith(("lo", "tun", "tap", "tailscale", "docker", "veth", "tcppeer")):
                continue
            request = struct.pack("256s", name.encode("ascii", "ignore")[:15])
            try:
                flags = struct.unpack("H", fcntl.ioctl(probe.fileno(), 0x8913, request)[16:18])[0]
                if not flags & 0x1 or not flags & 0x40:  # IFF_UP and IFF_RUNNING
                    continue
                packed = fcntl.ioctl(probe.fileno(), 0x8915, request)[20:24]
            except OSError:
                continue
            address = socket.inet_ntoa(packed)
            parsed = ipaddress.ip_address(address)
            if not parsed.is_loopback and not parsed.is_link_local and not parsed.is_unspecified:
                return address
    finally:
        probe.close()
    return None


def _can_bind_local_address(address: str | None, family: socket.AddressFamily) -> bool:
    """Return whether an address still belongs to this host."""
    if not address:
        return False
    probe = socket.socket(family, socket.SOCK_STREAM, socket.IPPROTO_TCP)
    try:
        probe.bind((address, 0))
        return True
    except OSError:
        return False
    finally:
        probe.close()


def discover_direct_ipv6(excluded_interfaces: set[str] | None = None) -> str | None:
    """Find a usable IPv6 address on an active physical interface, preferring non-temporary addresses."""
    excluded = excluded_interfaces or set()
    interfaces = dict(socket.if_nameindex())
    try:
        rows = Path("/proc/net/if_inet6").read_text(encoding="ascii").splitlines()
    except OSError:
        return None
    candidates: list[tuple[int, str]] = []
    for row in rows:
        fields = row.split()
        if len(fields) != 6:
            continue
        raw, _index, _prefix, _scope, flags, name = fields
        if name in excluded or name.startswith(("lo", "tun", "tap", "tailscale", "docker", "veth", "tcppeer")):
            continue
        try:
            address = str(ipaddress.IPv6Address(int(raw, 16)))
        except ValueError:
            continue
        flags_int = int(flags, 16)
        # Keep stable-only filtering: exclude temporary (0x01), DAD-failed (0x08), tentative (0x40).
        if flags_int & 0x49 or not is_usable_ipv6(address):
            continue
        if name in interfaces.values():
            # Prefer non-deprecated (no 0x20) stable IPv6; keep deprecated stable IPv6 only as fallback (v1.0-beta.121).
            candidates.append((1 if (flags_int & 0x20) else 0, address))
    if candidates:
        candidates.sort(key=lambda x: x[0])
        return candidates[0][1]
    return None


def discover_ipv4_prefix(address: str | None) -> int | None:
    """Return the kernel prefix length for one local IPv4 address."""
    if not address:
        return None
    try:
        parsed = ipaddress.IPv4Address(address)
    except ValueError:
        return None
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for _index, name in socket.if_nameindex():
            request = struct.pack("256s", name.encode("ascii", "ignore")[:15])
            try:
                candidate = socket.inet_ntoa(
                    fcntl.ioctl(probe.fileno(), 0x8915, request)[20:24],
                )
                if ipaddress.IPv4Address(candidate) != parsed:
                    continue
                mask = socket.inet_ntoa(
                    fcntl.ioctl(probe.fileno(), 0x891B, request)[20:24],
                )
                return ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
            except (OSError, ValueError):
                continue
    finally:
        probe.close()
    return None


def discover_secondary_system_addresses(
    primary_ipv4: str = "",
    primary_ipv6: str = "",
) -> tuple[list[str], list[str]]:
    """Return non-link-local IPv4/IPv6 addresses from non-primary interfaces."""
    skip_prefixes = ("lo", "tun", "tap", "dummy", "tcppeer", "v4-", "clat", "tailscale", "wg", "docker", "veth", "virbr", "br-")
    clat_net = ipaddress.IPv4Network("192.0.0.0/29")
    v4_by_iface: dict[str, list[str]] = {}
    v6_by_iface: dict[str, list[str]] = {}
    primary_v4_ifaces: set[str] = set()
    primary_v6_ifaces: set[str] = set()

    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for _index, name in socket.if_nameindex():
            if name == "lo" or name.lower().startswith(skip_prefixes):
                continue
            request = struct.pack("256s", name.encode("ascii", "ignore")[:15])
            try:
                candidate = socket.inet_ntoa(
                    fcntl.ioctl(probe.fileno(), 0x8915, request)[20:24],
                )
                parsed = ipaddress.IPv4Address(candidate)
            except (OSError, ValueError):
                continue
            if parsed.is_loopback or parsed.is_link_local or parsed.is_multicast or parsed.is_unspecified or parsed in clat_net:
                continue
            if primary_ipv4 and candidate == primary_ipv4:
                primary_v4_ifaces.add(name)
            v4_by_iface.setdefault(name, []).append(candidate)
    finally:
        probe.close()

    try:
        rows = Path("/proc/net/if_inet6").read_text(encoding="ascii").splitlines()
    except OSError:
        rows = []
    for row in rows:
        fields = row.split()
        if len(fields) != 6:
            continue
        raw, _index, _prefix, _scope, flags, name = fields
        if name == "lo" or name.lower().startswith(skip_prefixes):
            continue
        try:
            flags_int = int(flags, 16)
            address = str(ipaddress.IPv6Address(int(raw, 16)))
        except ValueError:
            continue
        if flags_int & 0x69 or not is_usable_ipv6(address):
            continue
        if primary_ipv6 and address == primary_ipv6:
            primary_v6_ifaces.add(name)
        v6_by_iface.setdefault(name, []).append(address)

    sec_v4: list[str] = []
    seen_v4: set[str] = set()
    for iface, addrs in v4_by_iface.items():
        if iface in primary_v4_ifaces:
            continue
        for addr in addrs:
            if addr != primary_ipv4 and addr not in seen_v4:
                seen_v4.add(addr)
                sec_v4.append(addr)

    sec_v6: list[str] = []
    seen_v6: set[str] = set()
    for iface, addrs in v6_by_iface.items():
        if iface in primary_v6_ifaces:
            continue
        for addr in addrs:
            if addr != primary_ipv6 and addr not in seen_v6:
                seen_v6.add(addr)
                sec_v6.append(addr)

    return sec_v4, sec_v6


def _close_with_reset(writer: asyncio.StreamWriter | None) -> None:
    """Close *writer* with an immediate TCP RST by setting SO_LINGER(1, 0)."""
    if writer is None:
        return
    sock = writer.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(
                socket.SOL_SOCKET,
                socket.SO_LINGER,
                struct.pack("ii", 1, 0),
            )
        except OSError:
            pass
    transport = getattr(writer, "transport", None)
    if transport is not None:
        try:
            transport.abort()
            return
        except Exception:
            pass
    try:
        writer.close()
    except OSError:
        pass


class Server:
    """Own the TUN device, address services, state, and direct peer streams."""

    def __init__(self, config: ServerConfig):
        self.config = config
        self.store = StateStore(config.state_db)
        self.store.reset_direct_connections()
        if not self.store.metadata("device_name"):
            automatic_name = socket.gethostname().strip()[:64]
            if automatic_name and all(32 <= ord(char) <= 126 for char in automatic_name):
                self.store.set_metadata("device_name", automatic_name)
        self.dns = config.dns or discover_upstream_dns({config.tun_name})
        self._assigned_peer_ipv4: dict[str, ipaddress.IPv4Address] = {}
        self._assigned_peer_iid6: dict[str, int] = {}
        saved_v4_prefixes = self.store.peer_ipv4_prefixes()
        allpeers_iid = int.from_bytes(PD_MULTICAST_IID, "big")
        for saved_peer_id, (saved_v4, saved_iid6) in self.store.peer_addresses().items():
            if saved_iid6 is not None:
                if saved_iid6 == allpeers_iid:
                    saved_iid6 = self._random_ipv6_iid(set(self._assigned_peer_iid6.values()))
                self._assigned_peer_iid6[saved_peer_id] = saved_iid6
            if saved_v4:
                try:
                    parsed_v4 = ipaddress.IPv4Address(saved_v4)
                except ValueError:
                    continue
                remapped_v4 = self._remap_or_allocate_ipv4(
                    parsed_v4,
                    set(self._assigned_peer_ipv4.values()),
                    old_prefixlen=saved_v4_prefixes.get(saved_peer_id),
                )
                self._assigned_peer_ipv4[saved_peer_id] = remapped_v4
                if remapped_v4 != parsed_v4 or saved_v4_prefixes.get(saved_peer_id) != self.config.ipv4_subnet.prefixlen:
                    ipv6_str = None
                    if saved_iid6 is not None:
                        ipv6_str = str(
                            ipaddress.IPv6Address(int(self.config.ipv6_prefix.network_address) | saved_iid6)
                        )
                    self.store.set_peer_address(
                        saved_peer_id,
                        str(remapped_v4),
                        ipv6_str,
                        ipv4_prefix=self.config.ipv4_subnet.prefixlen,
                    )
        self._config_path: Path | None = None
        self._secondary_pending_v4: Ipv4AddressAssignment | None = None
        self._secondary_pending_v6: Ipv6AddressAssignment | None = None
        self._direct_bye_ack_events: dict[object, asyncio.Event] = {}
        self._direct_bye_received: set[object] = set()
        self._coord_bye_ack_event: asyncio.Event | None = None
        self._stopping = False
        self.tun = TunDevice(config.tun_name, config.mtu)
        self.direct_writers: dict[str, object] = {}
        self._overlay_peer_index: dict[bytes, str] = {}
        self._load_overlay_peer_index()
        self._peer_send_queues: dict[str, asyncio.Queue[tuple[object, bytes]]] = {}
        self._peer_send_tasks: dict[str, asyncio.Task] = {}
        self._tun_receive_queue: asyncio.Queue[tuple[str, bytes]] = asyncio.Queue(maxsize=4096)
        self._tasks: set[asyncio.Task] = set()
        self._coord_clock_samples: deque[tuple[int, int]] = deque(maxlen=8)
        self._coord_clock_offset_ms: int | None = None
        self._ipv4_connect_ms: int | None = None
        self._preferred_port_offsets: dict[socket.AddressFamily, int] = {
            socket.AF_INET: 0,
            socket.AF_INET6: 0,
        }
        self._active_direct_ports: dict[socket.AddressFamily, int] = {
            socket.AF_INET: config.direct_port,
            socket.AF_INET6: config.direct_port,
        }
        self._family_listeners: dict[socket.AddressFamily, asyncio.AbstractServer] = {}
        self._port_rotate_lock = asyncio.Lock()
        self._last_port_rotate_at: dict[socket.AddressFamily, float] = {}
        self._listeners: list[asyncio.AbstractServer] = []
        self._direct_bind_ipv4 = config.direct_ipv4 or discover_direct_ipv4({config.tun_name})
        self._direct_bind_ipv6 = config.direct_ipv6 or discover_direct_ipv6({config.tun_name})
        self._registered_ipv4 = public_address(self._direct_bind_ipv4)
        self._registered_ipv6 = public_address(config.direct_ipv6)
        self._registered_port_ipv4: int | None = config.direct_port if self._registered_ipv4 else None
        self._registered_port_ipv6: int | None = config.direct_port if self._registered_ipv6 else None
        self._direct_candidates: dict[tuple[socket.AddressFamily, int], socket.socket] = {}
        self._pool_listeners: dict[tuple[socket.AddressFamily, int], asyncio.Server] = {}
        self._direct_connect_tasks: dict[str, asyncio.Task] = {}
        self._active_edm_peers: set[str] = set()
        self._direct_connect_peer_sessions: dict[str, str] = {}
        self._direct_target_endpoints: dict[tuple[str, int], str] = {}
        self._direct_adoption_lock = asyncio.Lock()
        self._direct_owner_tokens: dict[str, str] = {}
        self._direct_owner_keys: dict[str, tuple[str, str]] = {}
        self._direct_owner_peer_sessions: dict[str, str] = {}
        self._direct_owner_committed: set[str] = set()
        self._direct_attempt_counter = 0
        self._byte_counters: dict[tuple[str, str], int] = {}
        self._coordinator_writer = None
        self._pending_coordinator_connection: tuple[asyncio.StreamReader, asyncio.StreamWriter] | None = None
        # A coordinator connection for the preferred family owns that family's
        # observed NAT mapping.  The auxiliary ENDPOINT-QUERY connection must
        # likewise stay open: closing a TCP flow can make a NAPT immediately
        # discard the advertised public port before simultaneous-open starts.
        self._endpoint_mapping_writers: dict[tuple[socket.AddressFamily, int], object] = {}
        self._ipv4_port_pool: list[tuple[int, int]] = []
        self._ipv6_port_pool: list[tuple[int, int]] = []
        self._registration_complete = asyncio.Event()
        self._pending_tpp_pings: dict[int, asyncio.Future] = {}
        self._active_tcp_flows: dict[str, dict[tuple[int, bytes, int, bytes, int], int]] = {}
        self.exit_node = ExitNodeFirewall(config, config.tun_name)
        self._active_ipv6_prefix = config.ipv6_prefix
        self._active_server_ipv4 = config.server_ipv4
        self._active_server_ipv6 = config.server_ipv6
        self._pd_active = False
        self._pd_interface: str | None = None
        self._pd_consecutive_failures = 0
        self._primary_exit_peer_id: str | None = None
        self._secondary_exit_assigned = False
        self._secondary_exit_assignment: PeerAddressAssignment | None = None
        self._multicast_dedup = PdMulticastDeduper()
        self._advertised_secondary_ipv4: set[str] = set()
        self._advertised_secondary_ipv6: set[str] = set()
        self._advertised_local_ipv4: str = ""
        self._advertised_local_ipv6: str = ""

    def _registration_role(self) -> str:
        return "Exit-Node"

    def _registration_overlays(self) -> tuple[str, str]:
        return str(self._active_server_ipv4), str(self._active_server_ipv6)

    async def _negotiate_pq_streams(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> tuple[EncryptedStreamReader, EncryptedStreamWriter]:
        kem_pub, kem_sk = pq_keygen()
        writer.write(ControlMessage("KEM-HELLO", {
            "KEM-Alg": KEM_ALG,
            "KEM-Pub": encode_b64(kem_pub),
            "Cipher": CIPHER_ALG,
            "Network": self.config.network,
            "Peer-ID": self.config.peer_id,
        }).encode())
        await writer.drain()
        kem_reply = await asyncio.wait_for(read_control(reader), timeout=5.0)
        if kem_reply.command != "KEM-REPLY":
            raise ProtocolError(kem_reply.get("Reason", "coordinator rejected KEM-HELLO"))
        kem_ct = decode_b64(kem_reply.get("KEM-CT") or "")
        shared_secret = pq_decap(kem_ct, kem_sk)
        k_c2s, k_s2c = derive_session_keys(shared_secret, self.config.secret, kem_pub, kem_ct)
        cipher = AesGcmCipher(send_key=k_c2s, recv_key=k_s2c)
        return EncryptedStreamReader(reader, cipher), EncryptedStreamWriter(writer, cipher)

    async def _probe_mapping_behavior(
        self,
        family: socket.AddressFamily,
        pool: list[tuple[int, int]],
    ) -> str:
        """Probe the SAME local port against coordinator's ephemeral Probe-Port to test real EIM vs EDM."""
        if not pool:
            return classify_mapping(pool)
        local_port, first_public = pool[0]
        alt_port = int(
            getattr(self, "_coord_probe_port_v6" if family == socket.AF_INET6 else "_coord_probe_port_v4", 0) or 0
        )
        if not alt_port or alt_port == self.config.coordinator_port:
            return classify_mapping(pool)
        try:
            endpoint = await self._query_public_endpoint_on_port(family, local_port, alt_port)
        except Exception as exc:
            LOG.warning(
                "EIM/EDM probe (%s) against coord:%s failed (%s); falling back to pool classification",
                "IPv6" if family == socket.AF_INET6 else "IPv4", alt_port, exc,
            )
            return classify_mapping(pool)
        if endpoint is None:
            LOG.warning(
                "EIM/EDM probe (%s) against coord:%s returned no endpoint; falling back to pool classification",
                "IPv6" if family == socket.AF_INET6 else "IPv4", alt_port,
            )
            return classify_mapping(pool)
        _addr, second_public = endpoint
        result = classify_endpoint_mapping([first_public, second_public], pool=pool)
        LOG.info(
            "EIM/EDM probe (%s): local_port=%s -> coord:%s=%s, coord:%s=%s => %s",
            "IPv6" if family == socket.AF_INET6 else "IPv4",
            local_port,
            self.config.coordinator_port,
            first_public,
            alt_port,
            second_public,
            result,
        )
        return result

    async def _query_public_endpoint_on_port(
        self,
        family: socket.AddressFamily,
        local_port: int,
        remote_port: int,
    ) -> tuple[str, int] | None:
        loop = asyncio.get_running_loop()
        local_address = self._direct_bind_ipv6 if family == socket.AF_INET6 else self._direct_bind_ipv4
        if not local_address:
            local_address = "::" if family == socket.AF_INET6 else "0.0.0.0"
        infos = await loop.getaddrinfo(
            self.config.coordinator_address,
            remote_port,
            family=family,
            type=socket.SOCK_STREAM,
        )
        for addr_family, socktype, proto, _canon, sockaddr in infos:
            sock = socket.socket(addr_family, socktype, proto)
            sock.setblocking(False)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            writer = None
            try:
                sock.bind((local_address, local_port))
                await asyncio.wait_for(loop.sock_connect(sock, sockaddr), timeout=3.0)
                reader, writer = await asyncio.open_connection(sock=sock)
                reader, writer = await self._negotiate_pq_streams(reader, writer)
                writer.write(ControlMessage("ENDPOINT-QUERY", {}).encode())
                await writer.drain()
                reply = await asyncio.wait_for(read_control(reader), timeout=3.0)
                if reply.command == "ENDPOINT-INFO":
                    addr = reply.get("Address") or ""
                    port = int(reply.get("Port") or 0)
                    if addr and 1 <= port <= 65535:
                        return addr, port
                return None
            except Exception:
                sock.close()
                if writer is not None:
                    _close_with_reset(writer)
                continue
            finally:
                if writer is not None:
                    _close_with_reset(writer)
                    await asyncio.gather(writer.wait_closed(), return_exceptions=True)
        return None

    @staticmethod
    def _port_guesses_header(pool: list[tuple[int, int]]) -> str:
        if classify_mapping(pool) == "EIM":
            return ""
        samples = sorted(mapped for _local, mapped in pool if 1 <= mapped <= 65535)
        prediction = predict_ports(samples)
        return format_port_guesses(prediction.guesses) if prediction is not None else ""

    def _register_address_fields(self) -> tuple[str, str]:
        primary_v4 = self._registered_ipv4 or ""
        primary_v6 = self._registered_ipv6 or ""
        local_v4 = self._direct_bind_ipv4 or ""
        local_v6 = self._direct_bind_ipv6 or ""
        sec_v4_raw, sec_v6_raw = discover_secondary_system_addresses(
            primary_ipv4=primary_v4 or local_v4,
            primary_ipv6=primary_v6 or local_v6,
        )
        sec_v4 = [a for a in sec_v4_raw if a != local_v4 and a != primary_v4]
        sec_v6 = [a for a in sec_v6_raw if a != local_v6 and a != primary_v6]
        self._advertised_secondary_ipv4 = set(sec_v4)
        self._advertised_secondary_ipv6 = set(sec_v6)
        self._advertised_local_ipv4 = local_v4
        self._advertised_local_ipv6 = local_v6 if primary_v6 else ""
        ipv4_list = ([primary_v4] if primary_v4 else []) + sec_v4
        ipv6_list = ([primary_v6] if primary_v6 else []) + sec_v6
        return ",".join(ipv4_list), ",".join(ipv6_list)

    async def _send_underlay_ip_delta_if_changed(self, writer: asyncio.StreamWriter) -> None:
        primary_v4 = self._registered_ipv4 or ""
        primary_v6 = self._registered_ipv6 or ""
        local_v4 = self._direct_bind_ipv4 or ""
        local_v6 = self._direct_bind_ipv6 or ""
        sec_v4_raw, sec_v6_raw = discover_secondary_system_addresses(
            primary_ipv4=primary_v4 or local_v4,
            primary_ipv6=primary_v6 or local_v6,
        )
        current_v4 = {a for a in sec_v4_raw if a != local_v4 and a != primary_v4}
        current_v6 = {a for a in sec_v6_raw if a != local_v6 and a != primary_v6}
        prev_v4 = getattr(self, "_advertised_secondary_ipv4", set())
        prev_v6 = getattr(self, "_advertised_secondary_ipv6", set())
        add_v4 = sorted(current_v4 - prev_v4)
        remove_v4 = sorted(prev_v4 - current_v4)
        add_v6 = sorted(current_v6 - prev_v6)
        remove_v6 = sorted(prev_v6 - current_v6)
        effective_local_v4 = local_v4
        effective_local_v6 = local_v6 if primary_v6 else ""
        prev_local_v4 = getattr(self, "_advertised_local_ipv4", "")
        prev_local_v6 = getattr(self, "_advertised_local_ipv6", "")
        local_v4_changed = effective_local_v4 != prev_local_v4
        local_v6_changed = effective_local_v6 != prev_local_v6
        if not (add_v4 or remove_v4 or add_v6 or remove_v6 or local_v4_changed or local_v6_changed):
            return
        fields: dict[str, str] = {}
        if add_v4:
            fields["Add-IPv4"] = ",".join(add_v4)
        if remove_v4:
            fields["Remove-IPv4"] = ",".join(remove_v4)
        if add_v6:
            fields["Add-IPv6"] = ",".join(add_v6)
        if remove_v6:
            fields["Remove-IPv6"] = ",".join(remove_v6)
        if local_v4_changed:
            if prev_local_v4:
                fields["Remove-Local-IPv4"] = prev_local_v4
            if effective_local_v4:
                fields["Add-Local-IPv4"] = effective_local_v4
                fields["Local-IPv4-Prefix"] = str(discover_ipv4_prefix(effective_local_v4) or "")
        if local_v6_changed:
            if prev_local_v6:
                fields["Remove-Local-IPv6"] = prev_local_v6
            if effective_local_v6:
                fields["Add-Local-IPv6"] = effective_local_v6
        writer.write(ControlMessage("UPDATE-UNDERLAY-IPs", fields).encode())
        await writer.drain()
        self._advertised_secondary_ipv4 = current_v4
        self._advertised_secondary_ipv6 = current_v6
        self._advertised_local_ipv4 = effective_local_v4
        self._advertised_local_ipv6 = effective_local_v6
        LOG.info(
            "Sent UPDATE-UNDERLAY-IPs +v4=%s -v4=%s +v6=%s -v6=%s +lv4=%s -lv4=%s +lv6=%s -lv6=%s",
            ",".join(add_v4) or "-",
            ",".join(remove_v4) or "-",
            ",".join(add_v6) or "-",
            ",".join(remove_v6) or "-",
            effective_local_v4 if (local_v4_changed and effective_local_v4) else "-",
            prev_local_v4 if (local_v4_changed and prev_local_v4) else "-",
            effective_local_v6 if (local_v6_changed and effective_local_v6) else "-",
            prev_local_v6 if (local_v6_changed and prev_local_v6) else "-",
        )

    def _configure_tunnel(self) -> None:
        self.tun.configure(
            str(self._active_server_ipv4), self.config.ipv4_subnet.prefixlen,
            str(self._active_server_ipv6), self._active_ipv6_prefix.prefixlen,
        )

    async def run(self) -> None:
        configure_tcp_socket_buffer_limits()
        self.tun.open()

        await self._configure_initial_ipv6()

        self._configure_tunnel()
        self.exit_node.interface = self.tun.name
        self.exit_node.apply()
        try:
            self._prepare_direct_candidates()
            control_task = asyncio.create_task(self._control_loop(), name="control")
            registration_wait = asyncio.create_task(
                self._registration_complete.wait(),
                name="registration-wait",
            )
            done, _pending = await asyncio.wait(
                {control_task, registration_wait},
                return_when=asyncio.FIRST_COMPLETED,
            )
            if control_task in done:
                registration_wait.cancel()
                await asyncio.gather(registration_wait, return_exceptions=True)
                control_task.result()
                raise ConnectionError("coordinator control loop ended before endpoint registration")
            registration_wait.result()
            await self._start_direct_listeners()
            await self._start_admin_listener()
            self._tasks = {
                control_task,
                asyncio.create_task(self._tun_loop(), name="tun"),
                asyncio.create_task(self._tun_receive_loop(), name="tun-receive"),
                asyncio.create_task(self._statistics_loop(), name="statistics"),
                asyncio.create_task(self._pd_loop(), name="prefix-delegation"),
                asyncio.create_task(self._address_change_loop(), name="address-change"),
                asyncio.create_task(self._endpoint_mapping_loop(), name="endpoint-mapping"),
                asyncio.create_task(self._config_reload_loop(), name="config-reload"),
                asyncio.create_task(self._exit_node_address_refresh_loop(), name="exit-node-addr-refresh"),
            }
            loop = asyncio.get_running_loop()
            stop_event = asyncio.Event()

            def _on_sigterm() -> None:
                stop_event.set()

            with contextlib.suppress(NotImplementedError):
                loop.add_signal_handler(signal.SIGTERM, _on_sigterm)
            stop_task = asyncio.create_task(stop_event.wait(), name="sigterm-waiter")
            try:
                done, pending = await asyncio.wait(
                    [*self._tasks, stop_task],
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if stop_task not in done:
                    for task in pending:
                        task.cancel()
                    for task in done:
                        task.result()
            finally:
                with contextlib.suppress(NotImplementedError):
                    loop.remove_signal_handler(signal.SIGTERM)
                if not stop_task.done():
                    stop_task.cancel()
        finally:
            await self._graceful_bye_all(timeout=15.0)
            for task in self._tasks:
                task.cancel()
            for listener in self._listeners:
                listener.close()
            for candidate in self._direct_candidates.values():
                candidate.close()
            self._direct_candidates.clear()
            self._direct_connect_peer_sessions.clear()
            for writer in list(self.direct_writers.values()):
                _close_with_reset(writer)
            for task in self._peer_send_tasks.values():
                task.cancel()
            await asyncio.gather(*self._peer_send_tasks.values(), return_exceptions=True)
            self._peer_send_tasks.clear()
            self._peer_send_queues.clear()
            self.direct_writers.clear()
            self._direct_owner_tokens.clear()
            self._direct_owner_keys.clear()
            self._direct_owner_peer_sessions.clear()
            self._direct_owner_committed.clear()
            await self._close_endpoint_mapping_writers()
            await asyncio.gather(*(listener.wait_closed() for listener in self._listeners), return_exceptions=True)
            self.tun.close()
            self.exit_node.close()
            pd_delegated = getattr(self, "_pd_delegated", None)
            pd_iface = getattr(self, "_pd_interface", None)
            if getattr(self, "_pd_active", False) and pd_delegated is not None and pd_iface:
                await PrefixDelegationClient(pd_iface).release(pd_delegated)
            self._flush_byte_counters()
            self.store.close()

    def _direct_port_for(self, family: socket.AddressFamily) -> int:
        return self._active_direct_ports.get(family, self.config.direct_port)

    def _advance_port_pool_offset(self, family: socket.AddressFamily, reason: str) -> int:
        base_pool = self._family_base_pool(family)
        next_offset = (self._preferred_port_offsets.get(family, 0) + 1) % len(base_pool)
        self._preferred_port_offsets[family] = next_offset
        next_port = base_pool[next_offset]
        self._active_direct_ports[family] = next_port
        LOG.warning(
            "Rotating %s direct port to %d (%s)",
            "TCP6" if family == socket.AF_INET6 else "TCP4",
            next_port,
            reason,
        )
        return next_port

    def _family_base_pool(self, family: socket.AddressFamily) -> list[int]:
        if family == socket.AF_INET6:
            pool = getattr(self, "_assigned_port_pool_v6", None)
        else:
            pool = getattr(self, "_assigned_port_pool_v4", None)
        return pool or [self.config.direct_port + i for i in range(8)]

    def _port_pool_list(self, family: socket.AddressFamily | None = None) -> list[int]:
        if family is None:
            pool_v4 = self._family_base_pool(socket.AF_INET)
            pool_v6 = self._family_base_pool(socket.AF_INET6)
            return list(dict.fromkeys([*pool_v6, *pool_v4]))
        base_pool = self._family_base_pool(family)
        offset = self._preferred_port_offsets.get(family, 0)
        return [base_pool[(offset + i) % len(base_pool)] for i in range(len(base_pool))]

    @staticmethod
    def _format_port_pool(pool: list[tuple[int, int]]) -> str:
        return ",".join(f"{local_p}:{mapped_p}" for local_p, mapped_p in pool)

    def _prepare_direct_candidates(
        self, only_family: socket.AddressFamily | None = None, only_port: int | None = None,
    ) -> None:
        """Pre-bind ICE-TCP simultaneous-open candidates before listen()."""
        for family, address in (
            (socket.AF_INET6, self._direct_bind_ipv6 or "::"),
            (socket.AF_INET, self._direct_bind_ipv4 or "0.0.0.0"),
        ):
            if only_family is not None and family != only_family:
                continue
            ports = [only_port] if only_port is not None else self._port_pool_list()
            for port in ports:
                key = (family, port)
                current = self._direct_candidates.get(key)
                if current is not None and current.fileno() >= 0:
                    continue
                candidate = socket.socket(family, socket.SOCK_STREAM, socket.IPPROTO_TCP)
                set_ipv6_prefer_public(candidate)
                candidate.setblocking(False)
                candidate.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if hasattr(socket, "SO_REUSEPORT"):
                    candidate.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                try:
                    candidate.bind((address, port))
                except OSError:
                    candidate.close()
                    continue
                self._direct_candidates[key] = candidate

    async def _start_direct_listeners(self) -> None:
        candidates = []
        # Use the effective addresses selected during initialization.  IPv4
        # may have been discovered automatically even when direct_ipv4 was not
        # present in the TOML; consulting only the config value silently
        # omitted the TCP4 passive listener on dual-stack Linux peers.
        if self._direct_bind_ipv6:
            candidates.append((self._direct_bind_ipv6, socket.AF_INET6))
        if self._direct_bind_ipv4:
            candidates.append((self._direct_bind_ipv4, socket.AF_INET))
        if not candidates:
            candidates = [("::", socket.AF_INET6), ("0.0.0.0", socket.AF_INET)]
        for address, family in candidates:
            for port in self._port_pool_list():
                listener = await asyncio.start_server(
                    self._accept_direct, address, port,
                    family=family, reuse_port=True,
                    limit=DIRECT_STREAM_BUFFER_LIMIT,
                )
                pool_listeners = getattr(self, "_pool_listeners", None)
                if pool_listeners is None:
                    pool_listeners = {}
                    self._pool_listeners = pool_listeners
                pool_listeners[(family, port)] = listener
                self._listeners.append(listener)
                if port == self._direct_port_for(family):
                    self._family_listeners[family] = listener

    async def _accept_direct(self, reader, writer) -> None:
        attempt = self._next_direct_attempt()
        try:
            direct_socket = writer.get_extra_info("socket")
            direct_socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 0)
            LOG.info(
                "direct-accept start ts=%.6f attempt=%s initiated=no fd=%s local=%s remote=%s",
                time.time(),
                attempt,
                direct_socket.fileno(),
                self._sockname_text(writer),
                self._peername_text(writer),
            )
            reader, writer, _kem_peer_id = await pq_handshake_p2p_async(
                reader,
                writer,
                self.config.peer_id,
                self.config.secret,
                read_control_fn=read_control,
                control_msg_cls=ControlMessage,
                timeout=CONTROL_REPLY_TIMEOUT_SECONDS,
            )
            info = await asyncio.wait_for(read_control(reader), timeout=CONTROL_REPLY_TIMEOUT_SECONDS)
            if info.command != "AUTH":
                raise ProtocolError("invalid direct peer handshake")
            peer_id = info.get("Peer-ID") or ""
            peer_password = info.get("Password") or ""
            if not peer_id or not hmac.compare_digest(
                peer_password.encode("utf-8"), self.config.secret.encode("utf-8"),
            ):
                raise ProtocolError("direct peer authentication failed")
            actual_family = direct_socket.family
            writer.write(ControlMessage("AUTH", {
                "Peer-ID": self.config.peer_id,
                "Password": self.config.secret,
            }).encode())
            await writer.drain()
            endpoint = writer.get_extra_info("peername") or ("unknown", 0)
            await self._adopt_direct(
                reader,
                writer,
                peer_id,
                actual_family,
                format_endpoint_address(endpoint[0], endpoint[1]),
                initiated=False,
                attempt=attempt,
            )
        except (ProtocolError, ConnectionError, TimeoutError, asyncio.IncompleteReadError) as exc:
            LOG.warning("Rejected direct connection: %s", exc)
            _close_with_reset(writer)

    async def _control_loop(self) -> None:
        """Keep the control plane reconnecting without tearing down the data plane."""
        while True:
            existing_tasks = set(self._tasks)
            try:
                await self._control_session()
                raise ConnectionError("coordinator control session ended")
            except asyncio.CancelledError:
                raise
            except (OSError, ProtocolError, ConnectionError, asyncio.IncompleteReadError) as exc:
                LOG.warning("Coordinator control session lost; reconnecting: %s", exc)
            finally:
                for task in set(self._tasks) - existing_tasks:
                    if task.get_name() == "device-list-refresh":
                        task.cancel()
                writer = self._coordinator_writer
                self._coordinator_writer = None
                if writer is not None:
                    _close_with_reset(writer)
                    await asyncio.gather(writer.wait_closed(), return_exceptions=True)
                await self._close_endpoint_mapping_writers()
            await asyncio.sleep(1)

    def _discover_effective_direct_addresses(
        self,
        fallback_ipv4: str | None = None,
        fallback_ipv6: str | None = None,
    ) -> tuple[str | None, str | None]:
        """Return current physical direct IPv4/IPv6, keeping active addresses while still bindable."""
        current_ipv4 = self.config.direct_ipv4 or discover_direct_ipv4({self.config.tun_name})
        current_ipv6 = self.config.direct_ipv6 or discover_direct_ipv6({self.config.tun_name})
        if (
            not self.config.direct_ipv4
            and fallback_ipv4
            and fallback_ipv4 != str(getattr(self, "_overlay_ipv4", "") or "")
            and _can_bind_local_address(fallback_ipv4, socket.AF_INET)
        ):
            current_ipv4 = fallback_ipv4
        if (
            not self.config.direct_ipv6
            and fallback_ipv6
            and fallback_ipv6 != str(getattr(self, "_overlay_ipv6", "") or "")
            and _can_bind_local_address(fallback_ipv6, socket.AF_INET6)
        ):
            current_ipv6 = fallback_ipv6
        return current_ipv4, current_ipv6

    def _refresh_direct_bind_addresses(self) -> tuple[str | None, str | None]:
        current_ipv4, current_ipv6 = self._discover_effective_direct_addresses(
            self._direct_bind_ipv4,
            self._direct_bind_ipv6,
        )
        self._direct_bind_ipv4 = current_ipv4
        self._direct_bind_ipv6 = current_ipv6
        self._registered_ipv4 = public_address(current_ipv4)
        self._registered_port_ipv4 = self._direct_port_for(socket.AF_INET) if self._registered_ipv4 else None
        return current_ipv4, current_ipv6

    async def _resolve_coordinator_endpoints(self):
        return await resolve_tcp_endpoints(
            self.config.coordinator_address,
            self.config.coordinator_port,
            use_ips=getattr(self.config, "coordinator_use_ips", False),
            ipv4=getattr(self.config, "coordinator_ipv4", None),
            ipv6=getattr(self.config, "coordinator_ipv6", None),
        )

    async def _open_coordinator_ipv6_connection(
        self,
        local_ipv6: str,
        timeout: float = 2.0,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter] | None:
        """Try opening the main IPv6 coordinator connection on :7444 without closing it on success."""
        loop = asyncio.get_running_loop()
        try:
            results = await self._resolve_coordinator_endpoints()
        except OSError:
            return None
        for candidate_family, socktype, protocol, _name, address in results:
            if candidate_family != socket.AF_INET6:
                continue
            sock = socket.socket(candidate_family, socktype, protocol)
            set_ipv6_prefer_public(sock)
            sock.setblocking(False)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            try:
                sock.bind((local_ipv6, self.config.direct_port))
                await asyncio.wait_for(loop.sock_connect(sock, address), timeout=timeout)
                selected_address = str(sock.getsockname()[0]).split("%", 1)[0]
                if is_usable_ipv6(selected_address):
                    self._direct_bind_ipv6 = selected_address
                reader, writer = await asyncio.open_connection(sock=sock)
                transport_socket = writer.get_extra_info("socket")
                if transport_socket is not None:
                    transport_socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 0)
                return reader, writer
            except (OSError, asyncio.TimeoutError):
                sock.close()
        return None

    async def _address_change_loop(self) -> None:
        """Reconnect when a usable physical address appears or changes."""
        initial_ipv4 = self._direct_bind_ipv4
        initial_ipv6 = self._direct_bind_ipv6
        last_ipv6_probe_at = 0.0
        while True:
            await asyncio.sleep(5)
            current_ipv4, current_ipv6 = self._discover_effective_direct_addresses(
                initial_ipv4,
                initial_ipv6,
            )
            if current_ipv4 != initial_ipv4 or current_ipv6 != initial_ipv6:
                LOG.warning(
                    "Physical addresses changed IPv4=%s->%s IPv6=%s->%s; reconnecting to re-register endpoints",
                    initial_ipv4 or "none", current_ipv4 or "none",
                    initial_ipv6 or "none", current_ipv6 or "none",
                )
                raise ConnectionError("physical direct addresses changed")
            coord_writer = self._coordinator_writer
            coord_sock = coord_writer.get_extra_info("socket") if coord_writer is not None else None
            coord_on_ipv4 = coord_sock is not None and coord_sock.family == socket.AF_INET
            now = time.monotonic()
            if (
                current_ipv6
                and (not self._registered_ipv6 or coord_on_ipv4)
                and getattr(self, "_pending_coordinator_connection", None) is None
                and (now - last_ipv6_probe_at) >= 30.0
            ):
                last_ipv6_probe_at = now
                opened = await self._open_coordinator_ipv6_connection(current_ipv6)
                if opened is not None:
                    self._coordinator_has_ipv6 = True
                    LOG.warning(
                        "Coordinator IPv6 connected on :%s (local=%s); switching control session to IPv6",
                        self.config.direct_port,
                        current_ipv6,
                    )
                    self._pending_coordinator_connection = opened
                    writer = self._coordinator_writer
                    if writer is not None:
                        _close_with_reset(writer)

    async def _start_coordinator_probe_sock(self, message: ControlMessage) -> None:
        family_name = (message.get("Family") or "IPv4").strip().upper()
        port_raw = (message.get("Port") or "").strip()
        port = int(port_raw) if port_raw.isdigit() else 0
        if not (1 <= port <= 65535):
            return
        family = socket.AF_INET6 if family_name == "IPV6" else socket.AF_INET
        probes = getattr(self, "_coord_probe_servers", None)
        if probes is None:
            probes = {}
            self._coord_probe_servers = probes
        key = (family_name, port)
        prev = probes.pop(key, None)
        if prev is not None:
            prev.close()
        bind_addr = (
            getattr(self, "_direct_bind_ipv6", None) or "::"
            if family == socket.AF_INET6
            else getattr(self, "_direct_bind_ipv4", None) or "0.0.0.0"
        )

        async def _handle_probe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                req = await asyncio.wait_for(read_control(reader), timeout=2.0)
                if req.command == "COORDINATOR-PROBE-TEST":
                    writer.write(ControlMessage("COORDINATOR-PROBE-OK", {}).encode())
                    await writer.drain()
                    LOG.info("Answered COORDINATOR-PROBE-TEST with COORDINATOR-PROBE-OK (%s port=%d)", family_name, port)
            except Exception:
                pass
            finally:
                writer.close()
                try:
                    await asyncio.wait_for(writer.wait_closed(), timeout=0.3)
                except Exception:
                    pass

        try:
            srv = await asyncio.start_server(
                _handle_probe,
                host=bind_addr,
                port=port,
                family=family,
                reuse_address=True,
                reuse_port=hasattr(socket, "SO_REUSEPORT"),
            )
            probes[key] = srv
            LOG.info("Opened coordinator probe listener (%s %s:%d)", family_name, bind_addr, port)
        except OSError as exc:
            LOG.debug("Coordinator probe listener (%s %s:%d) reusing existing or failed: %s", family_name, bind_addr, port, exc)

    async def _close_coordinator_probe_sock(self, message: ControlMessage) -> None:
        family_name = (message.get("Family") or "IPv4").strip().upper()
        port_raw = (message.get("Port") or "").strip()
        port = int(port_raw) if port_raw.isdigit() else 0
        probes = getattr(self, "_coord_probe_servers", None)
        if not probes:
            return
        targets = [(family_name, port)] if port in range(1, 65536) else [k for k in list(probes) if k[0] == family_name]
        for key in targets:
            srv = probes.pop(key, None)
            if srv is not None:
                srv.close()
                try:
                    await asyncio.wait_for(srv.wait_closed(), timeout=0.3)
                except Exception:
                    pass
                LOG.info("Closed coordinator probe listener (%s port=%d)", key[0], key[1])

    async def _control_session(self) -> None:
        self._refresh_direct_bind_addresses()

        async def _handshake_once(
            bind_port: int,
            claimed_control_port: int | None = None,
        ) -> tuple[EncryptedStreamReader, EncryptedStreamWriter, ControlMessage]:
            reader, writer = await self._open_coordinator_connection(bind_port=bind_port)
            try:
                enc_reader, enc_writer = await self._negotiate_pq_streams(reader, writer)
            except Exception:
                _close_with_reset(writer)
                raise
            auth_fields = {
                "Network": self.config.network,
                "Peer-ID": self.config.peer_id,
                "Password": self.config.secret,
            }
            enc_writer.write(ControlMessage("AUTH", auth_fields).encode())
            await enc_writer.drain()
            response = await read_control(enc_reader)
            if response.command != "AUTH-OK":
                _close_with_reset(enc_writer)
                raise ProtocolError(response.get("Reason", "authentication failed"))
            req_cmd = "GET-NEW-CONTROL-PORT" if claimed_control_port is None else "GET-PORT-POOL-INFO"
            expected_cmd = "NEW-CONTROL-PORT" if claimed_control_port is None else "PORT-POOL-INFO"
            enc_writer.write(ControlMessage(req_cmd, {}).encode())
            await enc_writer.drain()
            info_msg = await read_control(enc_reader)
            if info_msg.command != expected_cmd:
                _close_with_reset(enc_writer)
                raise ProtocolError(f"coordinator did not send {expected_cmd} (got {info_msg.command})")
            return enc_reader, enc_writer, info_msg

        reader, writer, observed = await _handshake_once(self.config.direct_port, None)
        assigned_ctrl_raw = (observed.get("Control-Port") or "").strip()
        assigned_ctrl = (
            int(assigned_ctrl_raw)
            if assigned_ctrl_raw.isdigit() and 10000 <= int(assigned_ctrl_raw) <= 65535
            else 0
        )
        if assigned_ctrl and assigned_ctrl != self.config.direct_port:
            LOG.info(
                "Sending BYE! on bootstrap coordinator socket :%d and migrating control to :%d",
                self.config.direct_port,
                assigned_ctrl,
            )
            try:
                writer.write(ControlMessage("BYE!", {}).encode())
                await writer.drain()
                ack = await asyncio.wait_for(read_control(reader), timeout=15.0)
                if ack.command == "BYE-ACK":
                    LOG.debug("Received BYE-ACK on bootstrap socket :%d", self.config.direct_port)
            except (asyncio.TimeoutError, ConnectionError, OSError, ProtocolError, asyncio.IncompleteReadError):
                pass
            _close_with_reset(writer)
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass
            reader, writer, observed = await _handshake_once(assigned_ctrl, assigned_ctrl)
        self._coordinator_writer = writer
        LOG.info("Authenticated to coordinator using %s + %s (control=:%d)", KEM_ALG, CIPHER_ALG, assigned_ctrl or self.config.direct_port)
        writer.write(ControlMessage("WHERE-ARE-THE-PROBE-PORTS?", {}).encode())
        await writer.drain()
        probe_reply = await read_control(reader)
        if probe_reply.command != "HERE-ARE-THE-PROBE-PORTS!":
            raise ProtocolError(f"coordinator did not send HERE-ARE-THE-PROBE-PORTS! (got {probe_reply.command})")
        self._coord_probe_port_v4 = int(probe_reply.get("Probe-Port-IPv4") or 0) if (probe_reply.get("Probe-Port-IPv4") or "").isdigit() else 0
        self._coord_probe_port_v6 = int(probe_reply.get("Probe-Port-IPv6") or 0) if (probe_reply.get("Probe-Port-IPv6") or "").isdigit() else 0
        def _parse_pool(header: str) -> list[int]:
            return list(dict.fromkeys(
                int(part.strip())
                for part in (observed.get(header) or "").split(",")
                if part.strip().isdigit() and 1 <= int(part.strip()) <= 65535
            ))

        pool_v4 = _parse_pool("Port-Pool-IPv4")
        pool_v6 = _parse_pool("Port-Pool-IPv6")
        fallback_pool = _parse_pool("Port-Pool") or [self.config.direct_port + i for i in range(8)]
        self._assigned_port_pool_v4 = pool_v4 or fallback_pool
        self._assigned_port_pool_v6 = pool_v6 or fallback_pool
        self._active_direct_ports[socket.AF_INET] = self._assigned_port_pool_v4[0]
        self._active_direct_ports[socket.AF_INET6] = self._assigned_port_pool_v6[0]
        LOG.info(
            "Using coordinator-assigned Port-Pool: IPv4=%s IPv6=%s (control=:%d)",
            self._assigned_port_pool_v4,
            self._assigned_port_pool_v6,
            self.config.direct_port,
        )
        coord_sock = writer.get_extra_info("socket")
        observed_version = 6 if (coord_sock is not None and coord_sock.family == socket.AF_INET6) else 4
        self._ipv4_port_pool = []
        self._ipv6_port_pool = []
        if observed_version == 4:
            self._registered_ipv4 = None
            v4_results = await asyncio.gather(*(
                self._query_observed_endpoint(socket.AF_INET, bind_port=p, max_attempts=3)
                for p in self._assigned_port_pool_v4
            ))
            for port, obs in zip(self._assigned_port_pool_v4, v4_results):
                if obs:
                    if not self._ipv4_port_pool:
                        self._registered_ipv4, self._registered_port_ipv4 = obs
                    self._ipv4_port_pool.append((port, obs[1]))
            if not self._ipv4_port_pool:
                self._registered_port_ipv4 = self._assigned_port_pool_v4[0]
        if observed_version == 6:
            self._registered_ipv6 = None
            v6_results = await asyncio.gather(*(
                self._query_observed_endpoint(socket.AF_INET6, bind_port=p, max_attempts=3)
                for p in self._assigned_port_pool_v6
            ))
            for port, obs6 in zip(self._assigned_port_pool_v6, v6_results):
                if obs6:
                    if not self._ipv6_port_pool:
                        self._registered_ipv6, self._registered_port_ipv6 = obs6
                    self._ipv6_port_pool.append((port, obs6[1]))
            if not self._ipv6_port_pool:
                self._registered_port_ipv6 = self._assigned_port_pool_v6[0]
            v4_results = await asyncio.gather(
                self._query_observed_endpoint(socket.AF_INET, bind_port=self._assigned_port_pool_v4[0], max_attempts=15),
                *(
                    self._query_observed_endpoint(socket.AF_INET, bind_port=p, max_attempts=3)
                    for p in self._assigned_port_pool_v4[1:]
                ),
            )
            for port, obs4 in zip(self._assigned_port_pool_v4, v4_results):
                if obs4:
                    if not self._registered_ipv4:
                        self._registered_ipv4, self._registered_port_ipv4 = obs4
                    self._ipv4_port_pool.append((port, obs4[1]))
        LOG.info(
            "Registering direct endpoints IPv4=%s IPv6=%s",
            self._registered_ipv4 or "none",
            self._registered_ipv6 or "none",
        )
        overlay_ipv4, overlay_ipv6 = self._registration_overlays()
        ipv4_csv, ipv6_csv = self._register_address_fields()
        ipv4_mapping = await self._probe_mapping_behavior(socket.AF_INET, self._ipv4_port_pool)
        ipv6_mapping = await self._probe_mapping_behavior(socket.AF_INET6, self._ipv6_port_pool)
        self._ipv4_mapping = ipv4_mapping
        self._ipv6_mapping = ipv6_mapping
        writer.write(ControlMessage("REGISTER", {
            "Peer-ID": self.config.peer_id,
            "Device-Name": self.store.metadata("device_name", self.config.peer_id),
            "IPv4": ipv4_csv,
            "IPv6": ipv6_csv,
            "Mapped-IPv4-Port": str(self._registered_port_ipv4 or ""),
            "Mapped-IPv6-Port": str(self._registered_port_ipv6 or ""),
            "Local-IPv4": self._direct_bind_ipv4 or "",
            "Local-IPv4-Prefix": str(discover_ipv4_prefix(self._direct_bind_ipv4) or ""),
            "Local-IPv6": (self._direct_bind_ipv6 or "") if self._registered_ipv6 else "",
            "Port": str(self.config.direct_port),
            "Role": self._registration_role(),
            "Platform": "Linux",
            "Overlay-IPv4": overlay_ipv4,
            "Overlay-IPv6": overlay_ipv6,
            "IPv4-Connect-Ms": str(self._ipv4_connect_ms or ""),
            "IPv4-Port-Pool": self._format_port_pool(self._ipv4_port_pool),
            "IPv6-Port-Pool": self._format_port_pool(self._ipv6_port_pool),
            "IPv4-Port-Guesses": self._port_guesses_header(self._ipv4_port_pool),
            "IPv6-Port-Guesses": self._port_guesses_header(self._ipv6_port_pool),
            "IPv4-Mapping": ipv4_mapping,
            "IPv6-Mapping": ipv6_mapping,
        }).encode())
        if self.config.target_peer:
            writer.write(ControlMessage("PUNCH-READY", {"Peer-ID": self.config.target_peer}).encode())
        await writer.drain()
        self._registration_complete.set()

        device_list_peers: set[str] = set()
        device_list_in_progress = False

        async def refresh_device_list() -> None:
            nonlocal device_list_in_progress
            while True:
                await asyncio.sleep(5)
                if device_list_in_progress:
                    continue
                device_list_peers.clear()
                device_list_in_progress = True
                writer.write(ControlMessage("PEER-INFO", {
                    "Action": "List-Request",
                }).encode())
                await writer.drain()

        refresh_task = asyncio.create_task(
            refresh_device_list(),
            name="device-list-refresh",
        )
        self._tasks.add(refresh_task)
        refresh_task.add_done_callback(self._tasks.discard)

        async def watch_underlay_ips() -> None:
            while True:
                await asyncio.sleep(2)
                if writer.is_closing():
                    return
                try:
                    await self._send_underlay_ip_delta_if_changed(writer)
                except (ConnectionError, OSError):
                    return

        underlay_watch_task = asyncio.create_task(
            watch_underlay_ips(),
            name="underlay-ip-watch",
        )
        self._tasks.add(underlay_watch_task)
        underlay_watch_task.add_done_callback(self._tasks.discard)

        async def sync_coord_clock() -> None:
            for idx in range(3):
                if idx > 0:
                    await asyncio.sleep(0.15)
                if writer.is_closing():
                    return
                writer.write(ControlMessage("PING", {"T1": str(int(time.time() * 1000))}).encode())
                await writer.drain()
            while True:
                await asyncio.sleep(15)
                if writer.is_closing():
                    return
                writer.write(ControlMessage("PING", {"T1": str(int(time.time() * 1000))}).encode())
                await writer.drain()

        clock_sync_task = asyncio.create_task(
            sync_coord_clock(),
            name="coord-clock-sync",
        )
        self._tasks.add(clock_sync_task)
        clock_sync_task.add_done_callback(self._tasks.discard)

        while True:
            message = await self._read_control_alive(reader, writer)
            if message.command == "PING":
                writer.write(ControlMessage("PONG", {}).encode())
                await writer.drain()
            elif message.command == "PONG":
                self._record_coord_pong(message)
            elif message.command == "PUNCH-SUCCESS":
                peer_id = message.get("Peer-ID") or ""
                if peer_id:
                    LOG.info("Coordinator forwarded PUNCH-SUCCESS from peer %s", peer_id)
            elif message.command == "START-COORDINATOR-PROBE-SOCK":
                await self._start_coordinator_probe_sock(message)
            elif message.command == "CLOSE-COORDINATOR-PROBE-SOCK":
                await self._close_coordinator_probe_sock(message)
            elif message.command == "PEER-DISCONNECTED":
                peer_id = (message.get("Peer-ID") or "").strip()
                if peer_id:
                    LOG.warning("Coordinator sent PEER-DISCONNECTED for %s; forcibly disconnecting peer", peer_id)
                    stale = self.direct_writers.pop(peer_id, None)
                    self._direct_owner_tokens.pop(peer_id, None)
                    self._direct_owner_keys.pop(peer_id, None)
                    self._direct_owner_peer_sessions.pop(peer_id, None)
                    self._direct_owner_committed.discard(peer_id)
                    prev_task = self._direct_connect_tasks.pop(peer_id, None)
                    self._direct_connect_peer_sessions.pop(peer_id, None)
                    if prev_task is not None and not prev_task.done():
                        prev_task.cancel()
                    self.store.update_peer(peer_id, transport="-", endpoint=None, online=False)
                    if stale is not None:
                        _close_with_reset(stale)
                    reset_flows = getattr(self, "_reset_peer_tcp_flows", None)
                    if reset_flows is not None:
                        reset_flows(peer_id)
            elif message.command == "CONNECTION-DIED!!":
                peer_id = (message.get("Peer-ID") or "").strip()
                reason = (message.get("Reason") or "").strip()
                if peer_id:
                    LOG.warning(
                        "Coordinator forwarded CONNECTION-DIED!! from %s (%s); closing stale direct socket",
                        peer_id, reason or "no reason",
                    )
                    stale = self.direct_writers.pop(peer_id, None)
                    stale_family = socket.AF_INET
                    if stale is not None:
                        stale_sock = stale.get_extra_info("socket")
                        if stale_sock is not None and stale_sock.family in (socket.AF_INET, socket.AF_INET6):
                            stale_family = stale_sock.family
                    self._direct_owner_tokens.pop(peer_id, None)
                    self._direct_owner_keys.pop(peer_id, None)
                    self._direct_owner_peer_sessions.pop(peer_id, None)
                    self._direct_owner_committed.discard(peer_id)
                    prev_task = self._direct_connect_tasks.pop(peer_id, None)
                    self._direct_connect_peer_sessions.pop(peer_id, None)
                    if prev_task is not None and not prev_task.done():
                        prev_task.cancel()
                    self.store.update_peer(peer_id, transport="-", endpoint=None)
                    if stale is not None:
                        peer_sock_addr = stale.get_extra_info("peername")
                        if peer_sock_addr and len(peer_sock_addr) >= 2:
                            rst_map = getattr(self, "_last_rst_endpoints", None)
                            if rst_map is None:
                                rst_map = {}
                                self._last_rst_endpoints = rst_map
                            rst_map[peer_id] = (str(peer_sock_addr[0]).split("%", 1)[0], int(peer_sock_addr[1]), stale_family)
                        _close_with_reset(stale)
                    self._advance_port_pool_offset(stale_family, "connection-died")
                    asyncio.create_task(self._rotate_direct_port(stale_family, "connection-died"))
                    if not writer.is_closing():
                        writer.write(ControlMessage("PUNCH-READY", {"Peer-ID": peer_id}).encode())
                        await writer.drain()
            elif message.command == "PUNCH-FAILED":
                peer_id = message.get("Peer-ID") or ""
                reason = (message.get("Reason") or "").strip()
                if peer_id and peer_id in getattr(self, "_active_edm_peers", ()):
                    LOG.info(
                        "Ignoring remote PUNCH-FAILED for %s while local EDM race is still active (%s)",
                        peer_id,
                        reason or "no reason",
                    )
                else:
                    previous = self._direct_connect_tasks.pop(peer_id, None) if peer_id else None
                    if previous is not None and not previous.done():
                        LOG.info(
                            "Cancelling direct-connect for %s after remote PUNCH-FAILED (%s)",
                            peer_id,
                            reason or "no reason",
                        )
                        previous.cancel()
                        self._direct_connect_peer_sessions.pop(peer_id, None)
            elif message.command == "PUNCH-GO":
                peer_id = message.get("Peer-ID") or "unknown"
                if not self._prepare_owner_for_peer_session(
                    peer_id, message.get("Peer-Session") or "",
                ):
                    continue
                previous = self._direct_connect_tasks.get(peer_id)
                if previous is not None and not previous.done():
                    if not await self._prepare_connect_attempt_for_peer_session(
                        peer_id, message.get("Peer-Session") or "",
                    ):
                        continue
                task = asyncio.create_task(self._connect_direct(message), name=f"direct-connect:{peer_id}")
                self._direct_connect_tasks[peer_id] = task
                self._direct_connect_peer_sessions[peer_id] = message.get("Peer-Session") or ""
                self._tasks.add(task)
                task.add_done_callback(self._tasks.discard)
                task.add_done_callback(lambda done, pid=peer_id: self._clear_direct_connect_task(pid, done))
            elif message.command == "PUNCH-REQUEST":
                requested_peer = message.get("Peer-ID")
                if requested_peer:
                    writer.write(ControlMessage("PUNCH-READY", {"Peer-ID": requested_peer}).encode())
                    await writer.drain()
            elif message.command == "PEER-INFO" and message.get("Action") == "List":
                peer_ids = [
                    k[5:-len("-Device-Name")]
                    for k in message.fields
                    if k.startswith("Peer-") and k.endswith("-Device-Name")
                ]
                device_list_peers.clear()
                for peer_id in peer_ids:
                    prefix = f"Peer-{peer_id}-"
                    dev_fields = {
                        k[len(prefix):]: v
                        for k, v in message.fields.items()
                        if k.startswith(prefix)
                    }
                    dev_fields["Peer-ID"] = peer_id
                    dev_msg = ControlMessage("PEER-INFO", dev_fields)
                    device_list_peers.add(peer_id)
                    self._update_peer_from_directory(peer_id, dev_msg)
                    if (
                        peer_id != self.config.peer_id
                        and dev_msg.get("Online") == "yes"
                        and dev_msg.get("Role") == "Exit-Node"
                        and not self._is_client_node()
                    ):
                        await self._resolve_exit_node_ip_conflict(
                            peer_id,
                            dev_msg.get("Overlay-IPv4") or "",
                            dev_msg.get("Overlay-IPv6") or "",
                        )
                    if (
                        peer_id != self.config.peer_id
                        and dev_msg.get("Online") == "yes"
                        and peer_id not in self.direct_writers
                        and self._direct_connect_tasks.get(peer_id) is None
                    ):
                        writer.write(ControlMessage("PUNCH-READY", {"Peer-ID": peer_id}).encode())
                        await writer.drain()
                removed_any = False
                for row in self.store.list_table("peers"):
                    pid = row["peer_id"]
                    if pid != self.config.peer_id and pid not in device_list_peers:
                        self._remove_deleted_peer(pid, reload_index=False)
                        removed_any = True
                if removed_any:
                    self._load_overlay_peer_index()
                device_list_in_progress = False
            elif message.command == "PEER-REMOVED":
                peer_id = message.get("Peer-ID") or ""
                if peer_id and peer_id != self.config.peer_id:
                    self._remove_deleted_peer(peer_id)
            elif message.command == "ERROR":
                LOG.warning("Coordinator error: %s", message.get("Reason", "unspecified error"))
            elif message.command == "BYE!":
                try:
                    writer.write(ControlMessage("BYE-ACK", {}).encode())
                    await writer.drain()
                except ConnectionError:
                    pass
                _close_with_reset(writer)
                raise ConnectionError("coordinator sent BYE!")
            elif message.command == "BYE-ACK":
                ev = getattr(self, "_coord_bye_ack_event", None)
                if ev is not None:
                    ev.set()
            elif message.command in {"DISCONNECT", "AUTH-ERROR"}:
                raise ConnectionError(message.get("Reason", "coordinator disconnected"))

    def _is_client_node(self) -> bool:
        return False

    async def _resolve_exit_node_ip_conflict(
        self,
        other_peer_id: str,
        other_ipv4: str,
        other_ipv6: str,
    ) -> None:
        if self.config.peer_id <= other_peer_id:
            return
        if self._primary_exit_peer_id is None or other_peer_id < self._primary_exit_peer_id:
            self._primary_exit_peer_id = other_peer_id
            self._secondary_exit_assigned = False
            self._secondary_exit_assignment = None
        if self._primary_exit_peer_id != other_peer_id:
            return
        writer = self.direct_writers.get(other_peer_id)
        if writer is not None and not getattr(writer, "is_closing", lambda: False)():
            msg = encode_get_addr(self.config.peer_id) if self._secondary_exit_assigned else encode_addr_req(self.config.peer_id)
            writer.write(msg)
            await writer.drain()

    async def _handle_addr_info(self, control: ControlMessage, peer_id: str | None = None) -> None:
        if self._primary_exit_peer_id is None:
            return
        if peer_id is not None and peer_id != self._primary_exit_peer_id:
            return
        old_assignment = self._secondary_exit_assignment
        if control.command != "TPAP-REPLY":
            return
        ip_proto = (control.get("IP-Protocol") or "").strip().lower()
        if ip_proto == "ipv4":
            v4 = parse_tpap_reply_ipv4(control)
            self._secondary_pending_v4 = v4
            if old_assignment is not None:
                assignment = merge_tpap_ipv4(old_assignment, v4)
            elif self._secondary_pending_v6 is not None:
                assignment = combine_tpap_assignments(v4, self._secondary_pending_v6)
            else:
                return
        elif ip_proto == "ipv6":
            v6 = parse_tpap_reply_ipv6(control)
            self._secondary_pending_v6 = v6
            if old_assignment is not None:
                assignment = merge_tpap_ipv6(old_assignment, v6)
            elif self._secondary_pending_v4 is not None:
                assignment = combine_tpap_assignments(self._secondary_pending_v4, v6)
            else:
                return
        else:
            return
        if assignment == old_assignment:
            return
        if old_assignment is not None:
            if old_assignment.ipv4 != assignment.ipv4 or old_assignment.ipv4_prefix != assignment.ipv4_prefix:
                self.tun.remove_address(str(old_assignment.ipv4), old_assignment.ipv4_prefix)
            if old_assignment.ipv6 != assignment.ipv6 or old_assignment.ipv6_prefix != assignment.ipv6_prefix:
                self.tun.remove_address(str(old_assignment.ipv6), old_assignment.ipv6_prefix)
        self._secondary_exit_assignment = assignment
        self._secondary_exit_assigned = True
        self.tun.configure(
            str(assignment.ipv4),
            assignment.ipv4_prefix,
            str(assignment.ipv6),
            assignment.ipv6_prefix,
        )
        writer = self._coordinator_writer
        if writer is not None and not writer.is_closing():
            writer.write(ControlMessage("OVERLAY-UPDATE", {
                "Overlay-IPv4": str(assignment.ipv4),
                "Overlay-IPv6": str(assignment.ipv6),
            }).encode())
            await writer.drain()
        LOG.info(
            "Added Exit-Node peer addresses from primary %s: IPv4=%s/%s IPv6=%s/%s (kept own IPv4=%s IPv6=%s)",
            self._primary_exit_peer_id,
            assignment.ipv4,
            assignment.ipv4_prefix,
            assignment.ipv6,
            assignment.ipv6_prefix,
            self._active_server_ipv4,
            self._active_server_ipv6,
        )

    async def _exit_node_address_refresh_loop(self) -> None:
        while True:
            await asyncio.sleep(30)
            primary_id = self._primary_exit_peer_id
            if not primary_id:
                continue
            writer = self.direct_writers.get(primary_id)
            if writer is None or writer.is_closing():
                continue
            try:
                sec = self._secondary_exit_assignment
                msg = (
                    encode_get_addr(
                        self.config.peer_id,
                        current_ipv4=f"{sec.ipv4}/{sec.ipv4_prefix}" if sec is not None else None,
                        current_ipv6=f"{sec.ipv6}/{sec.ipv6_prefix}" if sec is not None else None,
                    )
                    if self._secondary_exit_assigned
                    else encode_addr_req(self.config.peer_id)
                )
                writer.write(msg)
                await writer.drain()
            except (ConnectionError, OSError):
                LOG.debug("Failed to send 30s Exit-Node TPAP refresh to %s", primary_id, exc_info=True)

    def _remove_deleted_peer(self, peer_id: str, *, reload_index: bool = True) -> None:
        self.store.delete_client(peer_id)
        self._assigned_peer_ipv4.pop(peer_id, None)
        self._assigned_peer_iid6.pop(peer_id, None)
        writer = self.direct_writers.get(peer_id)
        if writer is not None:
            _close_with_reset(writer)
        if reload_index:
            self._load_overlay_peer_index()
        LOG.info("Removed deleted peer %s from Exit Node state", peer_id)

    def _record_coord_pong(self, message: ControlMessage) -> None:
        t1_raw = message.get("T1")
        t2_raw = message.get("T2")
        t3_raw = message.get("T3")
        if not t1_raw or not t2_raw or not t3_raw:
            return
        try:
            t1 = int(t1_raw)
            t2 = int(t2_raw)
            t3 = int(t3_raw)
        except ValueError:
            return
        t4 = int(time.time() * 1000)
        rtt_ms = (t4 - t1) - (t3 - t2)
        if not (0 <= rtt_ms <= 5000):
            return
        offset_ms = ((t2 - t1) + (t3 - t4)) // 2
        self._coord_clock_samples.append((rtt_ms, offset_ms))
        best_rtt, best_offset = min(self._coord_clock_samples, key=lambda item: item[0])
        self._coord_clock_offset_ms = best_offset
        LOG.debug("Coordinator clock sync sample rtt=%sms offset=%sms (best rtt=%sms)", rtt_ms, offset_ms, best_rtt)

    async def _read_control_alive(self, reader, writer) -> ControlMessage:
        """Read control traffic while detecting a black-holed TCP session."""
        try:
            return await asyncio.wait_for(
                read_control(reader), timeout=CONTROL_IDLE_SECONDS,
            )
        except TimeoutError:
            writer.write(ControlMessage("PING", {}).encode())
            await writer.drain()
            try:
                # Any valid control message confirms bidirectional liveness;
                # it may race with the expected PONG.
                return await asyncio.wait_for(
                    read_control(reader), timeout=CONTROL_REPLY_TIMEOUT_SECONDS,
                )
            except TimeoutError as exc:
                raise ConnectionError(
                    "coordinator control connection did not answer keepalive"
                ) from exc
    def _update_peer_from_directory(self, peer_id: str, message: ControlMessage) -> None:
        overlay_ipv4 = message.get("Overlay-IPv4") or None
        overlay_ipv6 = message.get("Overlay-IPv6") or None
        values: dict[str, object] = {
            "display_name": message.get("Device-Name") or peer_id,
            "online": 1 if message.get("Online") == "yes" else 0,
            "overlay_ipv4": overlay_ipv4,
            "overlay_ipv6": overlay_ipv6,
        }
        # Do not copy transport or endpoint from the coordinator directory;
        # both fields must remain '-' until a direct socket is established.
        if peer_id not in self.direct_writers:
            values["transport"] = "-"
            values["endpoint"] = None
        self.store.update_peer(peer_id, **values)
        self._index_peer_overlays(peer_id, overlay_ipv4, overlay_ipv6)
        if message.get("Online") != "yes":
            self._schedule_reset_peer_tcp_flows(peer_id)

    def _load_overlay_peer_index(self) -> None:
        for row in self.store.list_table("peers"):
            self._index_peer_overlays(
                str(row["peer_id"]),
                row.get("overlay_ipv4"),
                row.get("overlay_ipv6"),
            )

    def _index_peer_overlays(
        self, peer_id: str, overlay_ipv4: str | None, overlay_ipv6: str | None,
    ) -> None:
        self._overlay_peer_index = {
            address: owner for address, owner in getattr(self, "_overlay_peer_index", {}).items()
            if owner != peer_id
        }
        for value in (overlay_ipv4, overlay_ipv6):
            if not value or value == "-":
                continue
            try:
                self._overlay_peer_index[ipaddress.ip_address(value.split("%", 1)[0]).packed] = peer_id
            except ValueError:
                LOG.warning("Ignoring invalid overlay address peer_id=%s address=%s", peer_id, value)

    async def _query_observed_endpoint(
        self,
        family: socket.AddressFamily,
        *,
        ephemeral: bool = False,
        bind_port: int | None = None,
        max_attempts: int = 15,
    ) -> tuple[str, int] | None:
        target_port = 0 if ephemeral else (bind_port if bind_port is not None else self._direct_port_for(family))
        previous_entry = self._endpoint_mapping_writers.pop((family, target_port), None)
        if previous_entry is not None:
            _, previous_writer = previous_entry
            _close_with_reset(previous_writer)
            await asyncio.gather(previous_writer.wait_closed(), return_exceptions=True)
        local_address = self._direct_bind_ipv6 if family == socket.AF_INET6 else self._direct_bind_ipv4
        local_address = local_address or ("::" if family == socket.AF_INET6 else "0.0.0.0")
        bind_port = target_port
        results = await self._resolve_coordinator_endpoints()
        loop = asyncio.get_running_loop()
        family_name = "IPv6" if family == socket.AF_INET6 else "IPv4"
        family_results = [item for item in results if item[0] == family]
        # A service restart can briefly leave the previous mapping's identical
        # four-tuple in FIN-WAIT.  Keep retrying EADDRNOTAVAIL long enough for
        # kernel cleanup instead of permanently dropping this address family.
        for attempt in range(1, max_attempts + 1):
            retry_delay = 0.25
            for candidate_family, socktype, protocol, _name, address in family_results:
                sock = socket.socket(candidate_family, socktype, protocol)
                set_ipv6_prefer_public(sock)
                sock.setblocking(False)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if hasattr(socket, "SO_REUSEPORT"):
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                writer = None
                retained = False
                try:
                    sock.bind((local_address, bind_port))
                    connect_started = time.monotonic()
                    await asyncio.wait_for(loop.sock_connect(sock, address), timeout=5)
                    if family == socket.AF_INET:
                        self._ipv4_connect_ms = max(1, round((time.monotonic() - connect_started) * 1000))
                    if ephemeral:
                        self._active_direct_ports[family] = int(sock.getsockname()[1])
                    selected_address = str(sock.getsockname()[0]).split("%", 1)[0]
                    if family == socket.AF_INET6 and is_usable_ipv6(selected_address):
                        self._direct_bind_ipv6 = selected_address
                    elif family == socket.AF_INET and selected_address != "0.0.0.0":
                        self._direct_bind_ipv4 = selected_address
                    reader, writer = await asyncio.open_connection(sock=sock)
                    transport_socket = writer.get_extra_info("socket")
                    if transport_socket is not None:
                        transport_socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 0)
                    reader, writer = await self._negotiate_pq_streams(reader, writer)
                    writer.write(ControlMessage("ENDPOINT-QUERY", {}).encode())
                    await writer.drain()
                    response = await asyncio.wait_for(read_control(reader), timeout=5)
                    if response.command == "ENDPOINT-INFO":
                        address_value = response.get("Address") or ""
                        port_value = int(response.get("Port") or 0)
                        if public_address(address_value) and port_value:
                            actual_local_port = int(sock.getsockname()[1])
                            self._endpoint_mapping_writers[(family, actual_local_port)] = (reader, writer)
                            retained = True
                            LOG.info(
                                "Keeping %s endpoint mapping alive local=%s public=%s:%s attempt=%s",
                                family_name, sock.getsockname(), address_value, port_value, attempt,
                            )
                            return address_value, port_value
                except (OSError, TimeoutError, ProtocolError, asyncio.IncompleteReadError) as exc:
                    if isinstance(exc, OSError) and exc.errno == errno.EADDRNOTAVAIL:
                        retry_delay = 1.0
                    LOG.warning(
                        "%s endpoint discovery attempt %s failed: %s",
                        family_name, attempt, exc,
                    )
                    if (
                        isinstance(exc, OSError)
                        and exc.errno in (errno.ECONNREFUSED, errno.ECONNRESET)
                        and self._coordinator_writer is not None
                        and not self._coordinator_writer.is_closing()
                    ):
                        now = time.monotonic()
                        if now - getattr(self, "_last_coord_fast_probe_at", 0.0) >= 2.0:
                            self._last_coord_fast_probe_at = now
                            try:
                                self._coordinator_writer.write(ControlMessage("PING").encode())
                                await self._coordinator_writer.drain()
                            except (ConnectionError, OSError):
                                LOG.warning("Coordinator control write failed after mapping %s error; closing control socket", exc.errno)
                                _close_with_reset(self._coordinator_writer)
                finally:
                    if writer is not None and not retained:
                        _close_with_reset(writer)
                        await asyncio.gather(writer.wait_closed(), return_exceptions=True)
                    elif writer is None and sock is not None:
                        sock.close()
            if attempt < max_attempts:
                await asyncio.sleep(retry_delay)
        if not family_results:
            LOG.warning("Coordinator DNS has no %s address; that family cannot be advertised", family_name)
        return None

    @staticmethod
    def _upsert_port_pool(
        pool: list[tuple[int, int]],
        local_port: int,
        public_port: int,
    ) -> list[tuple[int, int]]:
        updated = [(lp, public_port if lp == local_port else pp) for lp, pp in pool]
        if not any(lp == local_port for lp, _ in updated):
            updated.append((local_port, public_port))
        return updated

    async def _maintain_endpoint_mapping(
        self,
        family: socket.AddressFamily,
        local_port: int,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        last_pong = time.monotonic()

        async def read_loop() -> None:
            nonlocal last_pong
            while not writer.is_closing():
                message = await read_control(reader)
                if message.command == "PING":
                    writer.write(ControlMessage("PONG", dict(message.fields)).encode())
                    await writer.drain()
                elif message.command == "PONG":
                    last_pong = time.monotonic()
                elif message.command == "BYE!":
                    self._endpoint_mapping_writers.pop((family, local_port), None)
                    try:
                        writer.write(ControlMessage("BYE-ACK", {}).encode())
                        await writer.drain()
                    except (ConnectionError, OSError):
                        pass
                    _close_with_reset(writer)
                    return
                elif message.command == "BYE-ACK":
                    self._endpoint_mapping_writers.pop((family, local_port), None)
                    ev = getattr(self, "_mapping_bye_ack_events", {}).pop(writer, None)
                    if ev is not None:
                        ev.set()
                    _close_with_reset(writer)
                    return

        async def ping_loop() -> None:
            while not writer.is_closing():
                await asyncio.sleep(15)
                if writer.is_closing():
                    return
                sent_at = time.monotonic()
                writer.write(ControlMessage("PING", {}).encode())
                await writer.drain()
                await asyncio.sleep(10)
                if last_pong < sent_at:
                    raise TimeoutError("liveness timeout")

        read_task = asyncio.create_task(read_loop())
        ping_task = asyncio.create_task(ping_loop())
        try:
            done, pending = await asyncio.wait(
                {read_task, ping_task},
                return_when=asyncio.FIRST_COMPLETED,
            )
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            for task in done:
                exc = task.exception()
                if exc is not None:
                    raise exc
            if self._endpoint_mapping_writers.get((family, local_port)) == (reader, writer):
                raise ConnectionError("mapping closed")
        except asyncio.CancelledError:
            read_task.cancel()
            ping_task.cancel()
            await asyncio.gather(read_task, ping_task, return_exceptions=True)
            raise
        except (ConnectionError, OSError, TimeoutError, ProtocolError, asyncio.IncompleteReadError) as exc:
            ev = getattr(self, "_mapping_bye_ack_events", {}).pop(writer, None)
            if ev is not None:
                ev.set()
            if getattr(self, "_stopping", False):
                self._endpoint_mapping_writers.pop((family, local_port), None)
                return
            if self._endpoint_mapping_writers.get((family, local_port)) == (reader, writer):
                LOG.warning(
                    "%s endpoint mapping lost (port=%s): %s; refreshing",
                    "IPv6" if family == socket.AF_INET6 else "IPv4",
                    local_port,
                    exc or "liveness timeout",
                )
                self._endpoint_mapping_writers.pop((family, local_port), None)
                _close_with_reset(writer)
                asyncio.create_task(self._refresh_endpoint_mapping(family, local_port))

    async def _endpoint_mapping_loop(self) -> None:
        """Keep NAT state entries active and refresh endpoint mappings if they close."""
        tasks: dict[tuple[socket.AddressFamily, int, int], asyncio.Task] = {}
        try:
            while True:
                current: dict[tuple[socket.AddressFamily, int, int], tuple[asyncio.StreamReader, asyncio.StreamWriter]] = {}
                for (family, local_port), (reader, writer) in list(self._endpoint_mapping_writers.items()):
                    key = (family, local_port, id(writer))
                    current[key] = (reader, writer)
                    existing = tasks.get(key)
                    if existing is None or existing.done():
                        tasks[key] = asyncio.create_task(
                            self._maintain_endpoint_mapping(family, local_port, reader, writer)
                        )
                for key in list(tasks):
                    if key not in current:
                        task = tasks.pop(key)
                        if not task.done():
                            task.cancel()
                await asyncio.sleep(1)
        except asyncio.CancelledError:
            for task in tasks.values():
                task.cancel()
            await asyncio.gather(*tasks.values(), return_exceptions=True)
            raise

    async def _refresh_endpoint_mapping(self, family: socket.AddressFamily, local_port: int | None = None) -> None:
        if not self._coordinator_writer or self._coordinator_writer.is_closing():
            return
        observed = await self._query_observed_endpoint(family, bind_port=local_port)
        if not observed:
            return
        address, port = observed
        effective_port = local_port if local_port is not None else self.config.direct_port
        if family == socket.AF_INET:
            self._registered_ipv4 = address
            if effective_port == self.config.direct_port or self._registered_port_ipv4 is None:
                self._registered_port_ipv4 = port
            self._ipv4_port_pool = self._upsert_port_pool(
                self._ipv4_port_pool,
                effective_port,
                port,
            )
        else:
            self._registered_ipv6 = address
            if effective_port == self.config.direct_port or self._registered_port_ipv6 is None:
                self._registered_port_ipv6 = port
            self._ipv6_port_pool = self._upsert_port_pool(
                self._ipv6_port_pool,
                effective_port,
                port,
            )
        LOG.info(
            "Refreshed endpoint mapping %s (local_port=%s): %s:%s",
            "IPv6" if family == socket.AF_INET6 else "IPv4",
            effective_port,
            address,
            port,
        )
        overlay_ipv4, overlay_ipv6 = self._registration_overlays()
        ipv4_csv, ipv6_csv = self._register_address_fields()
        try:
            self._coordinator_writer.write(ControlMessage("REGISTER", {
                "Peer-ID": self.config.peer_id,
                "Device-Name": self.store.metadata("device_name", self.config.peer_id),
                "IPv4": ipv4_csv,
                "IPv6": ipv6_csv,
                "Mapped-IPv4-Port": str(self._registered_port_ipv4 or ""),
                "Mapped-IPv6-Port": str(self._registered_port_ipv6 or ""),
                "Local-IPv4": self._direct_bind_ipv4 or "",
                "Local-IPv4-Prefix": str(discover_ipv4_prefix(self._direct_bind_ipv4) or ""),
                "Local-IPv6": (self._direct_bind_ipv6 or "") if self._registered_ipv6 else "",
                "Port": str(self.config.direct_port),
                "Role": self._registration_role(),
                "Platform": "Linux",
                "Overlay-IPv4": overlay_ipv4,
                "Overlay-IPv6": overlay_ipv6,
                "IPv4-Connect-Ms": str(self._ipv4_connect_ms or ""),
                "IPv4-Port-Pool": self._format_port_pool(self._ipv4_port_pool),
                "IPv6-Port-Pool": self._format_port_pool(self._ipv6_port_pool),
                "IPv4-Port-Guesses": self._port_guesses_header(self._ipv4_port_pool),
                "IPv6-Port-Guesses": self._port_guesses_header(self._ipv6_port_pool),
                "IPv4-Mapping": getattr(self, "_ipv4_mapping", "") or classify_mapping(self._ipv4_port_pool),
                "IPv6-Mapping": getattr(self, "_ipv6_mapping", "") or classify_mapping(self._ipv6_port_pool),
            }).encode())
            await self._coordinator_writer.drain()
        except (ConnectionError, OSError):
            pass

    async def _rotate_direct_port(self, family: socket.AddressFamily, reason: str) -> None:
        async with self._port_rotate_lock:
            now = time.monotonic()
            if (now - self._last_port_rotate_at.get(family, 0.0)) < 2.0:
                return
            if not self._coordinator_writer or self._coordinator_writer.is_closing():
                return
            old_port = self._direct_port_for(family)
            old_candidate = self._direct_candidates.pop((family, old_port), None)
            if old_candidate is not None:
                try:
                    old_candidate.close()
                except OSError:
                    pass
            if family == socket.AF_INET6:
                bind_addr = self._direct_bind_ipv6 or "::"
                address = self._registered_ipv6 or ""
                port = self._registered_port_ipv6 or 0
            else:
                bind_addr = self._direct_bind_ipv4 or "0.0.0.0"
                address = self._registered_ipv4 or ""
                port = self._registered_port_ipv4 or 0
            new_port = self._direct_port_for(family)
            pool = self._ipv6_port_pool if family == socket.AF_INET6 else self._ipv4_port_pool
            matched_public = next((pp for lp, pp in pool if lp == new_port), 0)
            if matched_public:
                port = matched_public
                if family == socket.AF_INET6:
                    self._registered_port_ipv6 = matched_public
                else:
                    self._registered_port_ipv4 = matched_public
            pool_listeners = getattr(self, "_pool_listeners", None)
            if pool_listeners is None:
                pool_listeners = {}
                self._pool_listeners = pool_listeners
            if (family, new_port) not in pool_listeners:
                listener = await asyncio.start_server(
                    self._accept_direct, bind_addr, new_port,
                    family=family, reuse_port=True,
                    limit=DIRECT_STREAM_BUFFER_LIMIT,
                )
                pool_listeners[(family, new_port)] = listener
                self._family_listeners[family] = listener
                self._listeners.append(listener)
            else:
                self._family_listeners[family] = pool_listeners[(family, new_port)]
            self._prepare_direct_candidates(family, new_port)
            self._last_port_rotate_at[family] = time.monotonic()
            LOG.info(
                "Rotated %s direct port local=%s:%s public=%s:%s reason=%s",
                "IPv6" if family == socket.AF_INET6 else "IPv4",
                bind_addr,
                new_port,
                address,
                port,
                reason,
            )
            overlay_ipv4, overlay_ipv6 = self._registration_overlays()
            ipv4_csv, ipv6_csv = self._register_address_fields()
            try:
                self._coordinator_writer.write(ControlMessage("REGISTER", {
                    "Peer-ID": self.config.peer_id,
                    "Device-Name": self.store.metadata("device_name", self.config.peer_id),
                    "IPv4": ipv4_csv,
                    "IPv6": ipv6_csv,
                    "Mapped-IPv4-Port": str(self._registered_port_ipv4 or ""),
                    "Mapped-IPv6-Port": str(self._registered_port_ipv6 or ""),
                    "Local-IPv4": self._direct_bind_ipv4 or "",
                    "Local-IPv4-Prefix": str(discover_ipv4_prefix(self._direct_bind_ipv4) or ""),
                    "Local-IPv6": (self._direct_bind_ipv6 or "") if self._registered_ipv6 else "",
                    "Port": str(self.config.direct_port),
                    "Role": self._registration_role(),
                    "Platform": "Linux",
                    "Overlay-IPv4": overlay_ipv4,
                    "Overlay-IPv6": overlay_ipv6,
                    "IPv4-Connect-Ms": str(self._ipv4_connect_ms or ""),
                    "IPv4-Port-Pool": self._format_port_pool(self._ipv4_port_pool),
                    "IPv6-Port-Pool": self._format_port_pool(self._ipv6_port_pool),
                    "IPv4-Port-Guesses": self._port_guesses_header(self._ipv4_port_pool),
                    "IPv6-Port-Guesses": self._port_guesses_header(self._ipv6_port_pool),
                    "IPv4-Mapping": getattr(self, "_ipv4_mapping", "") or classify_mapping(self._ipv4_port_pool),
                    "IPv6-Mapping": getattr(self, "_ipv6_mapping", "") or classify_mapping(self._ipv6_port_pool),
                }).encode())
                await self._coordinator_writer.drain()
            except (ConnectionError, OSError):
                pass

    async def _close_endpoint_mapping_writers(self) -> None:
        entries = list(self._endpoint_mapping_writers.values())
        self._endpoint_mapping_writers.clear()
        writers = [writer for _, writer in entries]
        for writer in writers:
            _close_with_reset(writer)
        if writers:
            await asyncio.gather(
                *(writer.wait_closed() for writer in writers),
                return_exceptions=True,
            )

    async def _open_coordinator_connection(self, bind_port: int | None = None):
        """Use the requested local TCP control port (starts on :7444, then migrates to Control-Port)."""
        pending = getattr(self, "_pending_coordinator_connection", None)
        if pending is not None and bind_port in (None, self.config.direct_port):
            self._pending_coordinator_connection = None
            return pending
        effective_port = self.config.direct_port if bind_port is None else bind_port
        loop = asyncio.get_running_loop()
        results = await self._resolve_coordinator_endpoints()
        # Enforce TCPeer's no-IPv4-fallback policy: whenever this host has a
        # usable local IPv6 address and the coordinator resolves to IPv6, only
        # attempt IPv6 and never fall back to IPv4 on temporary failures.
        if not self._direct_bind_ipv6:
            _, discovered_v6 = self._discover_effective_direct_addresses(self._direct_bind_ipv4, None)
            if discovered_v6:
                self._direct_bind_ipv6 = discovered_v6
        has_coord_ipv6 = any(candidate_family == socket.AF_INET6 for candidate_family, *_ in results)
        self._coordinator_has_ipv6 = has_coord_ipv6
        if self._direct_bind_ipv6 and has_coord_ipv6:
            preferred = [socket.AF_INET6]
        else:
            preferred = [socket.AF_INET6, socket.AF_INET]
        last_error: OSError | None = None
        for family in preferred:
            local_address = self._direct_bind_ipv6 if family == socket.AF_INET6 else self._direct_bind_ipv4
            local_address = local_address or ("::" if family == socket.AF_INET6 else "0.0.0.0")
            for candidate_family, socktype, protocol, _name, address in results:
                if candidate_family != family:
                    continue
                sock = socket.socket(candidate_family, socktype, protocol)
                set_ipv6_prefer_public(sock)
                sock.setblocking(False)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if hasattr(socket, "SO_REUSEPORT"):
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                try:
                    sock.bind((local_address, effective_port))
                    await loop.sock_connect(sock, address)
                    selected_address = str(sock.getsockname()[0]).split("%", 1)[0]
                    if family == socket.AF_INET6 and is_usable_ipv6(selected_address):
                        self._direct_bind_ipv6 = selected_address
                        LOG.info("Automatically selected local IPv6 bind address %s", selected_address)
                    elif family == socket.AF_INET and selected_address != "0.0.0.0":
                        self._direct_bind_ipv4 = selected_address
                        self._registered_ipv4 = public_address(selected_address)
                    reader, writer = await asyncio.open_connection(sock=sock)
                    transport_socket = writer.get_extra_info("socket")
                    if transport_socket is not None:
                        transport_socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 0)
                    return reader, writer
                except OSError as exc:
                    last_error = exc
                    sock.close()
        raise ConnectionError("cannot establish the TCP coordinator connection") from last_error

    async def _connect_direct(self, message: ControlMessage) -> None:
        family_text = message.get("Family")
        family = socket.AF_INET6 if family_text == "IPv6" else socket.AF_INET
        local_address = self._direct_bind_ipv6 if family == socket.AF_INET6 else self._direct_bind_ipv4
        if not local_address:
            local_address = "::" if family == socket.AF_INET6 else "0.0.0.0"
        remote = Endpoint(message.get("Address") or "", int(message.get("Port") or 0), family)
        self._prepare_remote_route(remote.address, family)
        local_port = int(message.get("Local-Port") or self._direct_port_for(family))
        local = Endpoint(local_address, local_port, family)
        start_ms_raw = message.get("Start-Ms")
        start_after_ms = int(message.get("Start-After-Ms") or 400)
        if start_ms_raw and self._coord_clock_offset_ms is not None:
            try:
                target_local_ms = int(start_ms_raw) - self._coord_clock_offset_ms
                delay = max(0.0, min(2.0, (target_local_ms - int(time.time() * 1000)) / 1000.0))
            except ValueError:
                delay = start_after_ms / 1000
        else:
            delay = start_after_ms / 1000
        if delay > 0:
            await asyncio.sleep(delay)
        peer_id = message.get("Peer-ID") or "unknown"
        self._direct_target_endpoints[(remote.address, remote.port)] = peer_id
        peer_session = message.get("Peer-Session") or ""
        attempt = self._next_direct_attempt()
        writer = None
        handed_off = False
        try:
            candidate = self._direct_candidates.pop((family, local_port), None)
            # Keep the next simultaneous-open attempt pre-bound. Previously
            # the one startup candidate was consumed permanently, so only a
            # process restart restored the original socket state.
            self._prepare_direct_candidates(family, local_port)
            LOG.info(
                "direct-connect attempt ts=%.6f peer_id=%s family=%s attempt=%s initiated=yes local=%s:%s remote=%s:%s candidate_fd=%s",
                time.time(),
                peer_id,
                "tcp6" if family == socket.AF_INET6 else "tcp4",
                attempt,
                local.address,
                local.port,
                remote.address,
                remote.port,
                candidate.fileno() if candidate is not None else None,
            )
            port_guesses = (
                tuple(p for p in parse_port_guesses(message.get("Port-Guesses")) if p != remote.port)
                if message.get("Path") != "Local"
                else ()
            )
            if port_guesses:
                LOG.info(
                    "EDM Port-Guesses for %s: %s (probing concurrently with exact port %s using local_port=%s)",
                    peer_id, ",".join(map(str, port_guesses)), remote.port, local.port,
                )

                async def _try_exact():
                    try:
                        r, w = await asyncio.wait_for(
                            DirectConnector().connect(
                                local, remote, family, prebound_socket=candidate, peer_id=peer_id, attempt=attempt,
                            ),
                            timeout=12.0,
                        )
                        return remote, (r, w)
                    except Exception:
                        return None

                guess_stats = {"timeout": 0, "refused": 0, "bind": 0, "other": 0}
                refused_ports: list[int] = []

                async def _try_guess(guess_port: int):
                    loop = asyncio.get_running_loop()
                    deadline = loop.time() + 4.0
                    for _retry in range(4):
                        remaining = deadline - loop.time()
                        if remaining <= 0.05:
                            break
                        sock = socket.socket(family, socket.SOCK_STREAM)
                        sock.setblocking(False)
                        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                        if hasattr(socket, "SO_REUSEPORT"):
                            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                        try:
                            sock.bind((local.address, local.port))
                        except OSError:
                            guess_stats["bind"] += 1
                            sock.close()
                            return None
                        try:
                            target_addr = (remote.address, guess_port)
                            await asyncio.wait_for(loop.sock_connect(sock, target_addr), timeout=remaining)
                            conn = await asyncio.open_connection(sock=sock)
                            # asyncio enables TCP_NODELAY inside open_connection; restore Nagle after creating the transport.
                            transport_socket = conn[1].get_extra_info("socket")
                            if transport_socket is not None:
                                transport_socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 0)
                            return Endpoint(remote.address, guess_port, family), conn
                        except asyncio.TimeoutError:
                            guess_stats["timeout"] += 1
                            sock.close()
                            return None
                        except ConnectionRefusedError:
                            guess_stats["refused"] += 1
                            if guess_port not in refused_ports:
                                refused_ports.append(guess_port)
                            sock.close()
                            if _retry < 3 and (deadline - loop.time()) > 0.35:
                                await asyncio.sleep(0.25)
                                continue
                            return None
                        except Exception:
                            guess_stats["other"] += 1
                            sock.close()
                            return None
                    return None

                # Race the exact port and all EDM predicted ports concurrently using the
                # SAME local port so Simultaneous-Open SYNs cross inside the active window.
                active_edm = getattr(self, "_active_edm_peers", None)
                if active_edm is None:
                    active_edm = set()
                    self._active_edm_peers = active_edm
                active_edm.add(peer_id)
                tasks = [asyncio.create_task(_try_exact())]
                tasks.extend(asyncio.create_task(_try_guess(gp)) for gp in port_guesses)
                winner = None
                try:
                    for fut in asyncio.as_completed(tasks):
                        res = await fut
                        if res is not None:
                            winner = res
                            break
                finally:
                    active_edm.discard(peer_id)
                    for t in tasks:
                        if not t.done():
                            t.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)
                if winner is None:
                    LOG.info(
                        "EDM guess summary for %s: total=%d timeout=%d refused=%d bind_err=%d other=%d refused_ports=%s",
                        peer_id, len(port_guesses),
                        guess_stats["timeout"], guess_stats["refused"],
                        guess_stats["bind"], guess_stats["other"],
                        refused_ports[:8],
                    )
                    raise DirectConnectionError("exact port and all EDM predicted ports failed")
                winner_remote, (reader, writer) = winner
                if winner_remote.port != remote.port:
                    LOG.info("EDM predicted port %s succeeded for %s!", winner_remote.port, peer_id)
                remote = winner_remote
            else:
                reader, writer = await DirectConnector().connect(
                    local, remote, family, prebound_socket=candidate, peer_id=peer_id, attempt=attempt,
                )
            reader, writer, _kem_peer_id = await pq_handshake_p2p_async(
                reader,
                writer,
                self.config.peer_id,
                self.config.secret,
                read_control_fn=read_control,
                control_msg_cls=ControlMessage,
                timeout=CONTROL_REPLY_TIMEOUT_SECONDS,
            )
            writer.write(ControlMessage("AUTH", {
                "Peer-ID": self.config.peer_id,
                "Password": self.config.secret,
            }).encode())
            await writer.drain()
            peer_info = await asyncio.wait_for(read_control(reader), timeout=CONTROL_REPLY_TIMEOUT_SECONDS)
            if peer_info.command != "AUTH":
                raise ProtocolError("invalid direct peer handshake")
            remote_peer_id = peer_info.get("Peer-ID") or ""
            if remote_peer_id and remote_peer_id != peer_id:
                raise ProtocolError(f"direct peer identity mismatch: expected {peer_id}, got {remote_peer_id}")
            peer_password = peer_info.get("Password") or ""
            if not hmac.compare_digest(peer_password.encode("utf-8"), self.config.secret.encode("utf-8")):
                raise ProtocolError("direct peer authentication failed")
            handed_off = True
            await self._adopt_direct(
                reader,
                writer,
                peer_id,
                family,
                format_endpoint_address(remote.address, remote.port),
                initiated=True,
                attempt=attempt,
                peer_session=peer_session,
            )
        except asyncio.CancelledError:
            LOG.info(
                "direct-connect cancelled ts=%.6f peer_id=%s family=%s attempt=%s initiated=yes",
                time.time(),
                peer_id,
                "tcp6" if family == socket.AF_INET6 else "tcp4",
                attempt,
            )
            raise
        except DirectConnectionError as exc:
            if peer_id not in self.direct_writers:
                self.store.update_peer(peer_id, transport="-", endpoint=None)
            # A failed path to one peer must not tear down the shared control
            # plane. Closing it here cancelled coordination for every other
            # peer and caused the failed peer's new control session to replace
            # an otherwise valid in-flight simultaneous-open attempt.
            LOG.warning(
                "direct-connect exhausted peer_id=%s; keeping coordinator control session",
                peer_id,
            )
            await self._notify_punch_failed(peer_id, str(exc))
            raise
        finally:
            # A connector can be cancelled after connect() succeeds but before
            # the stream is handed to _adopt_direct().  In that window the raw
            # socket is owned by StreamWriter, so DirectConnector cannot close
            # it for us.
            if writer is not None and not handed_off:
                _close_with_reset(writer)
                await asyncio.gather(writer.wait_closed(), return_exceptions=True)

    def _prepare_remote_route(self, address: str, family: socket.AddressFamily) -> None:
        """Hook used by full-tunnel clients to keep outer TCP off their TUN."""

    def _incoming_direct_wins(
        self,
        peer_id: str,
        current_key: tuple[str, str],
        incoming_key: tuple[str, str],
    ) -> bool:
        """Arbitrate duplicates only until the selected stream carries data."""
        return peer_id not in self._direct_owner_committed and incoming_key < current_key

    def _prepare_owner_for_peer_session(self, peer_id: str, peer_session: str) -> bool:
        """Retire a black-holed owner when the remote control session changed."""
        current_writer = self.direct_writers.get(peer_id)
        if current_writer is None:
            return True
        owner_session = self._direct_owner_peer_sessions.get(peer_id, "")
        if not peer_session or peer_session == owner_session:
            LOG.info(
                "direct-connect ignore-duplicate ts=%.6f peer_id=%s fd=%s reason=direct-owner-active",
                time.time(), peer_id, self._socket_fd(current_writer),
            )
            return False

        # The remote peer re-registered through a new control session, but its
        # old data socket may be black-holed and unable to deliver FIN/RST.
        # Remove only this exact owner. Its finally block is token-guarded and
        # therefore cannot remove a subsequently adopted replacement.
        LOG.info(
            "direct-connect retire-stale-owner ts=%.6f peer_id=%s fd=%s old_session=%s new_session=%s reason=remote-control-session-changed",
            time.time(), peer_id, self._socket_fd(current_writer),
            owner_session or "unknown", peer_session,
        )
        if self.direct_writers.get(peer_id) is current_writer:
            self.direct_writers.pop(peer_id, None)
            self._direct_owner_tokens.pop(peer_id, None)
            self._direct_owner_keys.pop(peer_id, None)
            self._direct_owner_peer_sessions.pop(peer_id, None)
            self._direct_owner_committed.discard(peer_id)
            if getattr(self, "store", None) is not None:
                self.store.update_peer(peer_id, transport="-", endpoint=None)
        _close_with_reset(current_writer)
        return True

    async def _notify_punch_success(self, peer_id: str) -> None:
        """Notify the coordinator that direct punch succeeded to release busy lease early."""
        writer = self._coordinator_writer
        if writer is not None and not writer.is_closing():
            try:
                writer.write(ControlMessage("PUNCH-SUCCESS", {"Peer-ID": peer_id}).encode())
                await writer.drain()
                LOG.info("Notified coordinator of punch success for peer %s", peer_id)
            except Exception as exc:
                LOG.warning("Failed to notify coordinator of punch success for %s: %s", peer_id, exc)

    async def _notify_punch_failed(self, peer_id: str, reason: str = "") -> None:
        """Notify the coordinator that direct punch failed to release busy lease early."""
        writer = self._coordinator_writer
        if writer is not None and not writer.is_closing():
            fields = {"Peer-ID": peer_id}
            if reason:
                fields["Reason"] = reason.replace("\r", " ").replace("\n", " ")[:240]
            try:
                writer.write(ControlMessage("PUNCH-FAILED", fields).encode())
                await writer.drain()
                LOG.info("Notified coordinator of punch failure for peer %s (%s)", peer_id, reason or "no reason")
            except Exception as exc:
                LOG.warning("Failed to notify coordinator of punch failure for %s: %s", peer_id, exc)

    async def _notify_connection_died(self, peer_id: str, reason: str = "") -> None:
        """Notify the coordinator that an established direct connection died unexpectedly."""
        writer = self._coordinator_writer
        if writer is not None and not writer.is_closing():
            fields = {"Peer-ID": peer_id}
            if reason:
                fields["Reason"] = reason.replace("\r", " ").replace("\n", " ")[:240]
            try:
                writer.write(ControlMessage("CONNECTION-DIED!!", fields).encode())
                await writer.drain()
                LOG.info("Sent CONNECTION-DIED!! for peer %s (%s)", peer_id, reason or "no reason")
            except Exception as exc:
                LOG.warning("Failed to send CONNECTION-DIED!! for %s: %s", peer_id, exc)

    async def _adopt_direct(
        self,
        reader,
        writer,
        peer_id: str,
        family: socket.AddressFamily,
        endpoint: str,
        *,
        initiated: bool,
        attempt: int,
        peer_session: str = "",
    ) -> None:
        token = str(uuid.uuid4())
        connection_key = self._connection_key(writer)
        replaced_writer = None
        replaced_peer_id = None
        packet_count = 0
        losing_connect_task = None

        async with self._direct_adoption_lock:
            current_writer = self.direct_writers.get(peer_id)
            current_key = self._direct_owner_keys.get(peer_id)
            if current_writer is not None and current_key is not None:
                owner_committed = peer_id in self._direct_owner_committed
                if not self._incoming_direct_wins(peer_id, current_key, connection_key):
                    LOG.info(
                        "direct-adopt loser-close ts=%.6f peer_id=%s family=%s attempt=%s initiated=%s fd=%s local=%s remote=%s winner_key=%s loser_key=%s reason=%s",
                        time.time(),
                        peer_id,
                        "tcp6" if family == socket.AF_INET6 else "tcp4",
                        attempt,
                        "yes" if initiated else "no",
                        self._socket_fd(writer),
                        self._sockname_text(writer),
                        self._peername_text(writer),
                        current_key,
                        connection_key,
                        "current-owner-has-data" if owner_committed else "deterministic-arbitration",
                    )
                    _close_with_reset(writer)
                    await asyncio.gather(writer.wait_closed(), return_exceptions=True)
                    return
            replaced_writer = current_writer
            replaced_peer_id = peer_id if current_writer is not None else None
            self.direct_writers[peer_id] = writer
            self._direct_owner_tokens[peer_id] = token
            self._direct_owner_keys[peer_id] = connection_key
            self._direct_owner_peer_sessions[peer_id] = peer_session
            self._direct_owner_committed.discard(peer_id)
            losing_connect_task = self._competing_direct_connect_task(
                peer_id, asyncio.current_task(),
            )

        if losing_connect_task is not None:
            LOG.info(
                "direct-connect cancel-loser ts=%.6f peer_id=%s family=%s attempt=%s initiated=%s reason=direct-stream-adopted",
                time.time(),
                peer_id,
                "tcp6" if family == socket.AF_INET6 else "tcp4",
                attempt,
                "yes" if initiated else "no",
            )
            losing_connect_task.cancel()

        if replaced_writer is not None and replaced_writer is not writer:
            LOG.info(
                "direct-adopt replace-close ts=%.6f old_peer_id=%s new_peer_id=%s attempt=%s reason=replaced-by-new-direct fd=%s",
                time.time(),
                replaced_peer_id,
                peer_id,
                attempt,
                self._socket_fd(replaced_writer),
            )
            _close_with_reset(replaced_writer)

        label = "TCP6 Direct" if family == socket.AF_INET6 else "TCP4 Direct"
        self.store.update_peer(peer_id, online=1, transport=label, endpoint=endpoint, connected_at=int(time.time()))
        await self._notify_punch_success(peer_id)
        session_id = str(uuid.uuid4())
        started_at = int(time.time())
        established_at = time.monotonic()
        last_data_plane_rx = established_at
        last_data_plane_pong = established_at

        def mark_data_plane_rx() -> None:
            nonlocal last_data_plane_rx
            last_data_plane_rx = time.monotonic()

        def mark_data_plane_pong() -> None:
            nonlocal last_data_plane_pong
            last_data_plane_pong = time.monotonic()

        def handle_tpp(command: str, identifier: int, timestamp_ns: int) -> None:
            if command != "TPP-PONG":
                return
            future = self._pending_tpp_pings.get(identifier)
            if future is not None and not future.done():
                future.set_result(timestamp_ns)

        async def handle_addr_control(control: ControlMessage) -> None:
            if control.command == "TPAP-REPLY":
                handler = getattr(self, "_handle_addr_info", None)
                if handler is not None:
                    await handler(control, peer_id=peer_id)
                return
            if control.command != "TPAP-GET":
                return
            ip_proto = (control.get("IP-Protocol") or "").strip().lower()
            if ip_proto not in {"ipv4", "ipv6"}:
                return
            assignment = self._assignment_for_peer(peer_id)
            mode = (control.get("Mode") or "initial").strip().lower()
            reason = "refresh" if mode == "refresh" else "initial"
            response = (
                encode_tpap_reply_ipv4(assignment, reason=reason)
                if ip_proto == "ipv4"
                else encode_tpap_reply_ipv6(assignment, reason=reason)
            )
            writer.write(response)
            await writer.drain()
            self._add_bytes(peer_id, "tx_bytes", len(response))
            self.store.update_peer(
                peer_id,
                overlay_ipv4=str(assignment.ipv4),
                overlay_ipv6=str(assignment.ipv6),
            )
            self._load_overlay_peer_index()

        async def handle_bye_control(control: ControlMessage) -> None:
            if control.command == "BYE!":
                self._direct_bye_received.add(writer)
                try:
                    ack = ControlMessage("BYE-ACK", {}).encode()
                    writer.write(ack)
                    await writer.drain()
                    self._add_bytes(peer_id, "tx_bytes", len(ack))
                except (ConnectionError, OSError):
                    pass
                _close_with_reset(writer)
            elif control.command == "BYE-ACK":
                ev = self._direct_bye_ack_events.get(writer)
                if ev is not None:
                    ev.set()

        async def data_plane_liveness() -> None:
            # Verify the newly established path 4 times with IS-TCP-ALIVE?
            # so any immediate or delayed CGNAT RST/stale mapping drops fast.
            consecutive_misses = 0
            for attempt in range(1, 5):
                probe_sent_at = time.monotonic()
                try:
                    writer.write(encode_data_plane_control("IS-TCP-ALIVE?"))
                    await writer.drain()
                except (ConnectionError, OSError) as exc:
                    LOG.warning(
                        "data-plane IS-TCP-ALIVE? send failed on probe %d/4 peer_id=%s reason=%s; closing direct stream",
                        attempt,
                        peer_id,
                        exc,
                    )
                    _close_with_reset(writer)
                    return
                await asyncio.sleep(2)
                if max(last_data_plane_pong, last_data_plane_rx) < probe_sent_at:
                    consecutive_misses += 1
                    if consecutive_misses >= 3:
                        LOG.warning(
                            "data-plane IS-TCP-ALIVE? timeout on probe %d/4 peer_id=%s (%d consecutive misses); closing stale/CGNAT-reset socket",
                            attempt,
                            peer_id,
                            consecutive_misses,
                        )
                        _close_with_reset(writer)
                        return
                    LOG.warning(
                        "data-plane IS-TCP-ALIVE? delayed on probe %d/4 peer_id=%s (%d/3); keeping socket alive",
                        attempt,
                        peer_id,
                        consecutive_misses,
                    )
                else:
                    consecutive_misses = 0
            while True:
                await asyncio.sleep(1)
                if time.monotonic() - last_data_plane_pong >= 45:
                    probe_started_after = last_data_plane_pong
                    LOG.warning(
                        "data-plane PONG missing peer_id=%s; sending final liveness probe",
                        peer_id,
                    )
                    try:
                        writer.write(encode_data_plane_control("PING"))
                        await writer.drain()
                    except (ConnectionError, OSError) as exc:
                        LOG.warning(
                            "data-plane final liveness probe failed peer_id=%s reason=%s; closing direct stream",
                            peer_id,
                            exc,
                        )
                        _close_with_reset(writer)
                        return
                    await asyncio.sleep(10)
                    if last_data_plane_pong <= probe_started_after:
                        LOG.warning(
                            "data-plane PONG timeout after final probe peer_id=%s; closing direct stream",
                            peer_id,
                        )
                        _close_with_reset(writer)
                        return
                    LOG.info("data-plane liveness recovered peer_id=%s", peer_id)

        async def data_plane_keepalive() -> None:
            while True:
                await asyncio.sleep(15)
                writer.write(encode_data_plane_control("PING"))
                await writer.drain()

        liveness_task = asyncio.create_task(data_plane_liveness())
        keepalive_task = asyncio.create_task(data_plane_keepalive())
        self.store.start_session(
            session_id,
            peer_id,
            6 if family == socket.AF_INET6 else 4,
            endpoint,
            started_at,
        )
        try:
            await self._before_direct_data(reader, writer, peer_id)
            while True:
                packet = await read_data(
                    reader,
                    writer,
                    mark_data_plane_rx,
                    handle_tpp,
                    pong=mark_data_plane_pong,
                    addr_control=handle_addr_control,
                    bye_control=handle_bye_control,
                )
                packet_count += 1
                if packet_count == 1:
                    async with self._direct_adoption_lock:
                        if (
                            self.direct_writers.get(peer_id) is writer
                            and self._direct_owner_tokens.get(peer_id) == token
                        ):
                            self._direct_owner_committed.add(peer_id)
                            LOG.info(
                                "direct-adopt owner-committed ts=%.6f peer_id=%s family=%s attempt=%s initiated=%s fd=%s local=%s remote=%s reason=first-data",
                                time.time(),
                                peer_id,
                                "tcp6" if family == socket.AF_INET6 else "tcp4",
                                attempt,
                                "yes" if initiated else "no",
                                self._socket_fd(writer),
                                self._sockname_text(writer),
                                self._peername_text(writer),
                            )
                self._add_bytes(peer_id, "rx_bytes", len(packet))
                await self._handle_peer_packet(packet, writer, peer_id)
                # StreamReader and the writable TUN can both complete without
                # suspending while a large burst is buffered. Yield at the
                # same cadence as the TUN->socket path so reverse traffic,
                # keepalives, and other peers are not processed in long gaps.
                if packet_count % 32 == 0:
                    await asyncio.sleep(0)
        except ProtocolError as exc:
            if "connection closed while reading IP version or TPCP" in str(exc):
                LOG.info(
                    "direct-adopt eof ts=%.6f peer_id=%s family=%s attempt=%s initiated=%s fd=%s local=%s remote=%s packets=%s reason=%s",
                    time.time(),
                    peer_id,
                    "tcp6" if family == socket.AF_INET6 else "tcp4",
                    attempt,
                    "yes" if initiated else "no",
                    self._socket_fd(writer),
                    self._sockname_text(writer),
                    self._peername_text(writer),
                    packet_count,
                    exc,
                )
                return
            raise
        finally:
            liveness_task.cancel()
            keepalive_task.cancel()
            await asyncio.gather(liveness_task, keepalive_task, return_exceptions=True)
            released_owner = False
            if (
                self.direct_writers.get(peer_id) is writer
                and self._direct_owner_tokens.get(peer_id) == token
            ):
                self.direct_writers.pop(peer_id, None)
                self._direct_owner_tokens.pop(peer_id, None)
                self._direct_owner_keys.pop(peer_id, None)
                self._direct_owner_peer_sessions.pop(peer_id, None)
                self._direct_owner_committed.discard(peer_id)
                self.store.update_peer(peer_id, transport="-", endpoint=None)
                released_owner = True
            if released_owner:
                clean_bye = writer in self._direct_bye_received or getattr(self, "_stopping", False)
                self._direct_bye_received.discard(writer)
                self._direct_bye_ack_events.pop(writer, None)
                if not clean_bye:
                    rotate_reason = "early-close" if (time.monotonic() - established_at < 15.0) else "reset-or-drop"
                    # Remember the endpoint that suffered a drop/RST so the next
                    # punch also retries that port concurrently.
                    peer_sock_addr = writer.get_extra_info("peername")
                    if peer_sock_addr and len(peer_sock_addr) >= 2:
                        rst_map = getattr(self, "_last_rst_endpoints", None)
                        if rst_map is None:
                            rst_map = {}
                            self._last_rst_endpoints = rst_map
                        rst_map[peer_id] = (str(peer_sock_addr[0]).split("%", 1)[0], int(peer_sock_addr[1]), family)
                    # Release the old direct-connect slot BEFORE notifying the coordinator
                    # with CONNECTION-DIED!! so the immediate follow-up PUNCH-GO (often ~0.3s
                    # later) is never dropped as ignore-duplicate (attempt-already-active).
                    prev_task = self._direct_connect_tasks.pop(peer_id, None)
                    self._direct_connect_peer_sessions.pop(peer_id, None)
                    if prev_task is not None and not prev_task.done() and prev_task is not asyncio.current_task():
                        prev_task.cancel()
                    await self._notify_connection_died(peer_id, rotate_reason)
                    self._advance_port_pool_offset(family, rotate_reason)
                    await self._rotate_direct_port(family, rotate_reason)
                await self._after_direct_data(peer_id)
            self.store.end_session(session_id, int(time.time()))
            LOG.info(
                "direct-adopt close ts=%.6f peer_id=%s family=%s attempt=%s initiated=%s fd=%s local=%s remote=%s packets=%s reason=stream-ended",
                time.time(),
                peer_id,
                "tcp6" if family == socket.AF_INET6 else "tcp4",
                attempt,
                "yes" if initiated else "no",
                self._socket_fd(writer),
                self._sockname_text(writer),
                self._peername_text(writer),
                packet_count,
            )
            _close_with_reset(writer)

    async def _before_direct_data(self, reader, writer, peer_id: str) -> None:
        """Hook for clients (and secondary Exit Nodes) that must negotiate overlay addresses first."""
        if peer_id == self._primary_exit_peer_id:
            msg = encode_get_addr(self.config.peer_id) if self._secondary_exit_assigned else encode_addr_req(self.config.peer_id)
            writer.write(msg)
            await writer.drain()

    async def _after_direct_data(self, peer_id: str) -> None:
        """Hook called when the owning direct stream has disconnected."""

    def _add_bytes(self, peer_id: str, column: str, amount: int) -> None:
        if column not in {"rx_bytes", "tx_bytes"}:
            raise ValueError("invalid counter")
        key = (peer_id, column)
        self._byte_counters[key] = self._byte_counters.get(key, 0) + amount

    def _flush_byte_counters(self) -> None:
        pending, self._byte_counters = self._byte_counters, {}
        if not pending:
            return
        self.store.increment_peer_counters(pending)

    async def _statistics_loop(self) -> None:
        while True:
            await asyncio.sleep(1)
            self._flush_byte_counters()

    def _next_direct_attempt(self) -> int:
        self._direct_attempt_counter += 1
        return self._direct_attempt_counter

    def _clear_direct_connect_task(self, peer_id: str, task: asyncio.Task) -> None:
        if self._direct_connect_tasks.get(peer_id) is task:
            self._direct_connect_tasks.pop(peer_id, None)
            self._direct_connect_peer_sessions.pop(peer_id, None)
        if task.cancelled():
            return
        try:
            error = task.exception()
        except asyncio.CancelledError:
            return
        if error is not None:
            LOG.warning(
                "direct-connect task ended ts=%.6f peer_id=%s reason=%s",
                time.time(), peer_id, error,
            )

    async def _prepare_connect_attempt_for_peer_session(
        self, peer_id: str, peer_session: str,
    ) -> bool:
        """Replace an in-flight attempt only for a newer remote session."""
        previous = self._direct_connect_tasks.get(peer_id)
        if previous is None or previous.done():
            return True
        previous_session = self._direct_connect_peer_sessions.get(peer_id, "")
        if not peer_session or peer_session == previous_session:
            LOG.info(
                "direct-connect ignore-duplicate ts=%.6f peer_id=%s reason=attempt-already-active",
                time.time(), peer_id,
            )
            return False
        LOG.info(
            "direct-connect replace-attempt ts=%.6f peer_id=%s old_session=%s new_session=%s reason=remote-control-session-changed",
            time.time(), peer_id, previous_session or "unknown", peer_session,
        )
        previous.cancel()
        await asyncio.gather(previous, return_exceptions=True)
        if self._direct_connect_tasks.get(peer_id) is previous:
            self._direct_connect_tasks.pop(peer_id, None)
            self._direct_connect_peer_sessions.pop(peer_id, None)
        return True

    def _competing_direct_connect_task(
        self, peer_id: str, current_task: asyncio.Task | None,
    ) -> asyncio.Task | None:
        """Return only a live connector that did not adopt this stream."""
        task = self._direct_connect_tasks.get(peer_id)
        if task is None or task is current_task or task.done():
            return None
        return task

    @staticmethod
    def _socket_fd(writer) -> int | None:
        sock = writer.get_extra_info("socket")
        if sock is None:
            return None
        try:
            return sock.fileno()
        except OSError:
            return None

    @staticmethod
    def _sockname_text(writer) -> str:
        try:
            return str(writer.get_extra_info("sockname"))
        except OSError:
            return "unknown"

    @staticmethod
    def _peername_text(writer) -> str:
        try:
            return str(writer.get_extra_info("peername"))
        except OSError:
            return "unknown"

    def _connection_key(self, writer) -> tuple[str, str]:
        local = self._sockname_text(writer)
        remote = self._peername_text(writer)
        return tuple(sorted((local, remote)))

    @staticmethod
    async def _write_data(writer, packet: bytes) -> None:
        writer.write(encode_data(packet))
        transport = writer.transport
        if transport is not None and transport.get_write_buffer_size() >= 256 * 1024:
            await writer.drain()

    async def _start_admin_listener(self) -> None:
        admin_socket = self.config.effective_admin_socket("server-admin.sock")
        admin_socket.parent.mkdir(parents=True, exist_ok=True)
        admin_socket.unlink(missing_ok=True)

        listener = await asyncio.start_unix_server(
            self._handle_admin_client,
            path=admin_socket,
        )
        admin_socket.chmod(0o660)
        self._listeners.append(listener)
        LOG.info("Server admin socket listening on %s", admin_socket)

    async def _handle_admin_client(self, reader, writer) -> None:
        try:
            line = (
                await asyncio.wait_for(reader.readline(), timeout=5)
            ).decode("ascii").strip()

            if line.startswith("RENAME "):
                display_name = line[7:].strip()
                if not (1 <= len(display_name) <= 64) or any(
                    not 32 <= ord(char) <= 126 for char in display_name
                ):
                    writer.write(b"ERROR device name must contain 1-64 printable ASCII characters\n")
                    await writer.drain()
                    return
                self.store.set_metadata("device_name", display_name)
                coordinator = self._coordinator_writer
                if coordinator is not None and not coordinator.is_closing():
                    coordinator.write(ControlMessage("RENAME-DEVICE", {
                        "Device-Name": display_name,
                    }).encode())
                    await coordinator.drain()
                writer.write(f"OK renamed to {display_name}\n".encode("ascii"))
                await writer.drain()
                return

            parts = line.split()
            if len(parts) != 2 or parts[0] != "PING":
                writer.write(b"ERROR expected: PING <peer-id> or RENAME <device-name>\n")
                await writer.drain()
                return

            peer_id = parts[1]

            if any(ord(char) > 127 for char in peer_id):
                writer.write(b"ERROR invalid peer-id\n")
                await writer.drain()
                return

            direct_writer = self.direct_writers.get(peer_id)
            if direct_writer is None:
                writer.write(
                    f"ERROR peer {peer_id} is not directly connected\n".encode("ascii")
                )
                await writer.drain()
                return

            sequence = 0
            while True:
                sequence += 1
                identifier = (
                    ((os.getpid() & 0xffffffff) << 32)
                    | (uuid.uuid4().int & 0xffffffff)
                )
                sent_ns = time.monotonic_ns()

                future = asyncio.get_running_loop().create_future()
                self._pending_tpp_pings[identifier] = future

                message = encode_tpp_control("TPP-PING", identifier, sent_ns)
                direct_writer.write(message)
                await direct_writer.drain()
                self._add_bytes(peer_id, "tx_bytes", len(message))

                try:
                    await asyncio.wait_for(future, timeout=3.0)
                except asyncio.TimeoutError:
                    writer.write(
                        f"timeout from {peer_id}: seq={sequence}\n".encode("ascii")
                    )
                else:
                    elapsed = (time.monotonic_ns() - sent_ns) / 1_000_000
                    writer.write(
                        f"reply from {peer_id}: seq={sequence} "
                        f"time={elapsed:.1f} ms\n".encode("ascii")
                    )
                finally:
                    self._pending_tpp_pings.pop(identifier, None)

                await writer.drain()

                await asyncio.sleep(1.0)

        except (TimeoutError, UnicodeError, ConnectionError, asyncio.CancelledError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (BrokenPipeError, ConnectionError):
                pass

    def _track_tcp_flow(self, peer_id: str, packet: bytes, *, outbound: bool) -> None:
        parsed = parse_tcp_flow(packet)
        if parsed is None:
            return
        version, src_ip, src_port, dst_ip, dst_port, seq, ack, flags, payload_len = parsed
        all_flows = getattr(self, "_active_tcp_flows", None)
        if all_flows is None:
            all_flows = {}
            self._active_tcp_flows = all_flows
        flows = all_flows.get(peer_id)
        if outbound:
            flow_key = (version, src_ip, src_port, dst_ip, dst_port)
            if flags & 0x04:
                if flows is not None:
                    flows.pop(flow_key, None)
                return
            if not (flags & 0x10):
                return
            rst_seq = ack
        else:
            flow_key = (version, dst_ip, dst_port, src_ip, src_port)
            if flags & 0x04:
                if flows is not None:
                    flows.pop(flow_key, None)
                return
            seg_len = payload_len + (1 if (flags & 0x03) else 0)
            rst_seq = (seq + seg_len) & 0xFFFFFFFF
        if flows is None:
            flows = {}
            all_flows[peer_id] = flows
        elif flow_key not in flows and len(flows) >= 256:
            flows.pop(next(iter(flows)))
        flows[flow_key] = rst_seq

    def _schedule_reset_peer_tcp_flows(self, peer_id: str) -> None:
        if not getattr(self, "_active_tcp_flows", {}).get(peer_id):
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        loop.create_task(self._reset_peer_tcp_flows(peer_id))

    async def _reset_peer_tcp_flows(self, peer_id: str) -> None:
        all_flows = getattr(self, "_active_tcp_flows", None)
        if not all_flows:
            return
        flows = all_flows.pop(peer_id, None)
        if not flows:
            return
        for (version, local_ip, local_port, remote_ip, remote_port), rst_seq in flows.items():
            rst = build_tcp_reset_for_flow(
                version, local_ip, local_port, remote_ip, remote_port, rst_seq,
            )
            try:
                await self._write_tun(rst, peer_id)
            except Exception as exc:
                LOG.debug("Could not write disconnect TCP reset to TUN for %s: %s", peer_id, exc)

    def _local_ipv6_for_prefix(self, prefix_bytes: bytes) -> ipaddress.IPv6Address | None:
        if self._active_server_ipv6.packed[:8] == prefix_bytes:
            return self._active_server_ipv6
        sec = getattr(self, "_secondary_exit_assignment", None)
        if sec is not None and sec.ipv6.packed[:8] == prefix_bytes:
            return sec.ipv6
        return None

    def _local_ipv4_for_subnet(self, dst_bytes: bytes) -> ipaddress.IPv4Address | None:
        dst_ip = ipaddress.IPv4Address(dst_bytes)
        if dst_ip in self.config.ipv4_subnet:
            return self._active_server_ipv4
        sec = getattr(self, "_secondary_exit_assignment", None)
        if sec is not None:
            sec_net = ipaddress.IPv4Network(f"{sec.ipv4}/{sec.ipv4_prefix}", strict=False)
            if dst_ip in sec_net:
                return sec.ipv4
        return None

    def _active_ipv4_subnets(self) -> tuple[ipaddress.IPv4Network, ...]:
        nets: list[ipaddress.IPv4Network] = []
        subnet = getattr(getattr(self, "config", None), "ipv4_subnet", None)
        if subnet is not None:
            nets.append(subnet)
        sec = getattr(self, "_secondary_exit_assignment", None)
        if sec is not None:
            nets.append(ipaddress.IPv4Network(f"{sec.ipv4}/{sec.ipv4_prefix}", strict=False))
        return tuple(nets)

    async def _handle_multicast_peer_packet(
        self, packet: bytes, peer_id: str, *, local_deliver,
    ) -> bool:
        if not is_allpeers_packet(packet, ipv4_subnets=self._active_ipv4_subnets()):
            return False
        dedup = getattr(self, "_multicast_dedup", None)
        if dedup is None:
            dedup = PdMulticastDeduper()
            self._multicast_dedup = dedup
        if dedup.seen_or_add(packet):
            return True
        if (packet[0] >> 4) == 4:
            local_ip4 = self._local_ipv4_for_subnet(packet[16:20])
            if local_ip4 is not None:
                await local_deliver(rewrite_ipv4_destination(packet, local_ip4))
        else:
            local_ip6 = self._local_ipv6_for_prefix(packet[24:32])
            if local_ip6 is not None:
                await local_deliver(rewrite_ipv6_destination(packet, local_ip6))
        return True

    async def _tun_loop(self) -> None:
        immediate_packets = 0
        while True:
            packet = await self._read_tun()
            if is_allpeers_packet(packet, ipv4_subnets=self._active_ipv4_subnets()):
                dedup = getattr(self, "_multicast_dedup", None)
                if dedup is None:
                    dedup = PdMulticastDeduper()
                    self._multicast_dedup = dedup
                dedup.seen_or_add(packet)
                for target_id, target_writer in list(self.direct_writers.items()):
                    self._queue_peer_data(target_id, target_writer, packet)
                immediate_packets += 1
                if immediate_packets >= 32:
                    immediate_packets = 0
                    await asyncio.sleep(0)
                continue
            peer_id = self._peer_for_packet(packet)
            writer = self.direct_writers.get(peer_id) if peer_id else None
            if writer is not None and peer_id is not None:
                self._track_tcp_flow(peer_id, packet, outbound=True)
                self._queue_peer_data(peer_id, writer, packet)
            else:
                dest_peer = self._destination_peer(packet)
                if (
                    (
                        (dest_peer is not None and dest_peer not in self.direct_writers)
                        or self._is_overlay_destination(packet)
                    )
                    and not is_tcp_syn(packet)
                ):
                    rst = build_tcp_reset(packet)
                    if rst is not None:
                        try:
                            await self._write_tun(rst, dest_peer or "")
                        except Exception as exc:
                            LOG.debug("Could not write TCP reset to TUN: %s", exc)
            # _read_tun() returns without awaiting while the non-blocking TUN
            # remains readable. During a sustained download that can starve
            # direct-stream RX and its liveness callbacks until an otherwise
            # healthy connection is closed for a false timeout. Keep short
            # write bursts, then cooperatively run ACK/PONG and other peers.
            immediate_packets += 1
            if immediate_packets >= 32:
                immediate_packets = 0
                await asyncio.sleep(0)

    def _queue_peer_data(self, peer_id: str, writer, packet: bytes) -> None:
        """Batch TUN output without allowing one peer to block the reader."""
        queue = self._peer_send_queues.get(peer_id)
        task = self._peer_send_tasks.get(peer_id)
        if queue is None or task is None or task.done():
            queue = asyncio.Queue(maxsize=2048)
            self._peer_send_queues[peer_id] = queue
            task = asyncio.create_task(
                self._peer_send_loop(peer_id, queue), name=f"direct-send:{peer_id}",
            )
            self._peer_send_tasks[peer_id] = task
        try:
            queue.put_nowait((writer, packet))
        except asyncio.QueueFull:
            LOG.warning(
                "direct-send queue-full peer_id=%s fd=%s reason=peer-backpressure packet-dropped",
                peer_id, self._socket_fd(writer),
            )

    async def _peer_send_loop(
        self, peer_id: str, queue: asyncio.Queue[tuple[object, bytes]],
    ) -> None:
        try:
            while True:
                writer, packet = await queue.get()
                if self.direct_writers.get(peer_id) is not writer:
                    continue
                packets = [packet]
                batch_bytes = len(packet)
                # A short bounded delay lets adjacent raw IP packets share a
                # TCP write/TSO batch. Their own headers still delimit them.
                await asyncio.sleep(0)
                while batch_bytes < DIRECT_BATCH_BYTES:
                    try:
                        queued_writer, queued_packet = queue.get_nowait()
                    except asyncio.QueueEmpty:
                        break
                    if queued_writer is not writer:
                        continue
                    packets.append(queued_packet)
                    batch_bytes += len(queued_packet)
                if self.direct_writers.get(peer_id) is not writer:
                    continue
                try:
                    writer.write(b"".join(encode_data(item) for item in packets))
                    transport = writer.transport
                    if transport is not None and transport.get_write_buffer_size() >= 256 * 1024:
                        await writer.drain()
                except (ConnectionError, OSError) as exc:
                    await self._discard_direct_writer(
                        peer_id, writer, f"queued-write-failed: {exc}",
                    )
                    continue
                self._add_bytes(peer_id, "tx_bytes", batch_bytes)
        finally:
            if self._peer_send_tasks.get(peer_id) is asyncio.current_task():
                self._peer_send_tasks.pop(peer_id, None)
                self._peer_send_queues.pop(peer_id, None)

    async def _discard_direct_writer(self, peer_id: str, writer, reason: str) -> bool:
        """Release *writer* without ever evicting a newer direct owner."""
        released_owner = False
        async with self._direct_adoption_lock:
            if self.direct_writers.get(peer_id) is writer:
                self.direct_writers.pop(peer_id, None)
                self._direct_owner_tokens.pop(peer_id, None)
                self._direct_owner_keys.pop(peer_id, None)
                self._direct_owner_committed.discard(peer_id)
                self.store.update_peer(peer_id, transport="-", endpoint=None)
                released_owner = True
        LOG.info(
            "direct-write close ts=%.6f peer_id=%s fd=%s local=%s remote=%s owner=%s reason=%s",
            time.time(), peer_id, self._socket_fd(writer),
            self._sockname_text(writer), self._peername_text(writer),
            "yes" if released_owner else "no", reason,
        )
        _close_with_reset(writer)
        await asyncio.gather(writer.wait_closed(), return_exceptions=True)
        if released_owner:
            await self._after_direct_data(peer_id)
        return released_owner

    async def _read_tun(self) -> bytes:
        if self.tun.fd is None:
            raise RuntimeError("TUN interface is closed")
        loop = asyncio.get_running_loop()
        while True:
            try:
                return os.read(self.tun.fd, 65535)
            except BlockingIOError:
                ready = loop.create_future()
                def mark_ready() -> None:
                    if not ready.done():
                        ready.set_result(None)
                loop.add_reader(self.tun.fd, mark_ready)
                try:
                    await ready
                finally:
                    loop.remove_reader(self.tun.fd)

    async def _handle_peer_packet(self, packet: bytes, writer, peer_id: str) -> None:
        if await self._handle_multicast_peer_packet(
            packet,
            peer_id,
            local_deliver=lambda local_pkt: self._write_tun(local_pkt, peer_id),
        ):
            return
        destination_peer = self._peer_for_packet(packet)
        destination_writer = self.direct_writers.get(destination_peer) if destination_peer else None
        if destination_writer is not None and destination_peer != peer_id:
            LOG.debug(
                "Dropping peer-to-peer packet received through %s for %s; direct-only policy forbids Exit Node relay",
                peer_id,
                destination_peer,
            )
            return
        if (
            destination_peer is None
            and self._is_overlay_destination(packet)
            and not self._is_local_server_destination(packet)
        ):
            return
        self._queue_tun_packet(peer_id, packet)

    def _queue_tun_packet(self, peer_id: str, packet: bytes) -> None:
        """Keep a temporarily full TUN from killing an otherwise healthy peer."""
        # The normal case is a writable TUN. Avoid one Queue allocation and a
        # second event-loop task switch for every packet; at high packet rates
        # that serialization materially limits Android -> Exit Node upload.
        # Once backpressure exists, preserve ordering by keeping all following
        # packets on the existing queue until it drains.
        if self.tun.fd is None:
            raise RuntimeError("TUN interface is closed")
        self._track_tcp_flow(peer_id, packet, outbound=False)
        if self._tun_receive_queue.empty():
            try:
                written = os.write(self.tun.fd, packet)
                if written != len(packet):
                    raise OSError(f"partial TUN write: {written}/{len(packet)}")
                return
            except BlockingIOError:
                pass
        try:
            self._tun_receive_queue.put_nowait((peer_id, packet))
        except asyncio.QueueFull:
            LOG.warning(
                "tun-receive queue-full peer_id=%s reason=kernel-backpressure packet-dropped",
                peer_id,
            )

    async def _tun_receive_loop(self) -> None:
        while True:
            peer_id, packet = await self._tun_receive_queue.get()
            await self._write_tun(packet, peer_id)

    async def _write_tun(self, packet: bytes, peer_id: str) -> None:
        if self.tun.fd is None:
            raise RuntimeError("TUN interface is closed")
        loop = asyncio.get_running_loop()
        while True:
            try:
                os.write(self.tun.fd, packet)
                return
            except BlockingIOError:
                ready = loop.create_future()

                def mark_ready() -> None:
                    if not ready.done():
                        ready.set_result(None)

                loop.add_writer(self.tun.fd, mark_ready)
                try:
                    await ready
                finally:
                    loop.remove_writer(self.tun.fd)

    def _peer_for_packet(self, packet: bytes) -> str | None:
        """Return the directly connected peer owning the packet destination."""
        if not packet:
            return None
        version = packet[0] >> 4
        if version == 4 and len(packet) >= 20:
            destination = packet[16:20]
        elif version == 6 and len(packet) >= 40:
            destination = packet[24:40]
        else:
            return None
        indexed_peer = self._overlay_peer_index.get(destination)
        if indexed_peer in self.direct_writers:
            return indexed_peer
        if self.config.target_peer in self.direct_writers:
            return self.config.target_peer
        return None

    def _destination_peer(self, packet: bytes) -> str | None:
        """Return the peer owning the packet destination, connected or not."""
        if not packet:
            return None
        version = packet[0] >> 4
        if version == 4 and len(packet) >= 20:
            destination = packet[16:20]
        elif version == 6 and len(packet) >= 40:
            destination = packet[24:40]
        else:
            return None
        indexed_peer = self._overlay_peer_index.get(destination)
        if indexed_peer is not None:
            return indexed_peer
        if self.config.target_peer:
            return self.config.target_peer
        return None

    def _is_local_server_destination(self, packet: bytes) -> bool:
        if not packet:
            return False
        version = packet[0] >> 4
        if version == 4 and len(packet) >= 20:
            dst = ipaddress.IPv4Address(packet[16:20])
            if dst == getattr(self, "_active_server_ipv4", None):
                return True
            sec = getattr(self, "_secondary_exit_assignment", None)
            return sec is not None and dst == sec.ipv4
        if version == 6 and len(packet) >= 40:
            dst = ipaddress.IPv6Address(packet[24:40])
            if dst == getattr(self, "_active_server_ipv6", None):
                return True
            sec = getattr(self, "_secondary_exit_assignment", None)
            return sec is not None and dst == sec.ipv6
        return False

    def _is_overlay_destination(self, packet: bytes) -> bool:
        """Return whether *packet* is addressed to an IP inside our overlay networks."""
        if not packet:
            return False
        version = packet[0] >> 4
        if version == 4 and len(packet) >= 20:
            destination = ipaddress.IPv4Address(packet[16:20])
            subnet = getattr(self.config, "ipv4_subnet", None)
            return subnet is not None and destination in subnet
        elif version == 6 and len(packet) >= 40:
            destination = ipaddress.IPv6Address(packet[24:40])
            prefix = getattr(self, "_active_ipv6_prefix", None) or getattr(self.config, "ipv6_prefix", None)
            return prefix is not None and destination in prefix
        return False

    async def _configure_initial_ipv6(self) -> None:
        interface = discover_ipv6_upstream({self.config.tun_name})
        self._pd_interface = interface

        if interface is None:
            LOG.warning("No IPv6 upstream interface found; using NAPT66 fallback")
            self._use_ipv6_fallback()
            return

        delegated = await PrefixDelegationClient(interface).acquire()
        if delegated is None:
            self._pd_delegated = None
            LOG.info(
                "Upstream %s provided no DHCPv6-PD; using NAPT66 fallback",
                interface,
            )
            self._use_ipv6_fallback()
            return

        subnet = slaac_subnet(delegated.prefix)
        if subnet is None:
            self._pd_delegated = None
            LOG.warning(
                "Delegated prefix %s is narrower than /64; using NAPT66 fallback",
                delegated.prefix,
            )
            self._use_ipv6_fallback()
            return

        self._pd_delegated = delegated
        self._active_ipv6_prefix = subnet
        self._active_server_ipv6 = router_address(subnet)
        self._pd_active = True
        self._pd_consecutive_failures = 0
        self.exit_node.nat66_enabled = False
        self.exit_node.ipv6_overlay_prefix = subnet
        self.exit_node.ipv6_overlay_address = self._active_server_ipv6

        LOG.info(
            "Using delegated IPv6 prefix %s for TCPeer SLAAC; NAT66 disabled",
            subnet,
        )

    def _use_ipv6_fallback(self) -> None:
        self._active_ipv6_prefix = self.config.ipv6_prefix
        self._active_server_ipv6 = self.config.server_ipv6
        self._pd_active = False
        self._pd_delegated = None
        self._pd_consecutive_failures = 0
        self.exit_node.nat66_enabled = self.config.nat66
        self.exit_node.ipv6_overlay_prefix = self.config.ipv6_prefix
        self.exit_node.ipv6_overlay_address = self._active_server_ipv6

    async def _pd_loop(self) -> None:
        max_consecutive_failures = 3
        while True:
            await asyncio.sleep(15)
            await self._refresh_pd_once(max_consecutive_failures)

    async def _refresh_pd_once(self, max_consecutive_failures: int = 3) -> None:
        interface = discover_ipv6_upstream({self.tun.name})
        if interface is None:
            if self._pd_active:
                LOG.warning("IPv6 upstream disappeared; enabling NAPT66 fallback")
                await self._switch_to_ipv6_fallback()
            return

        delegated = await PrefixDelegationClient(interface).refresh(getattr(self, "_pd_delegated", None))
        subnet = slaac_subnet(delegated.prefix) if delegated else None

        if subnet is None:
            if self._pd_active:
                self._pd_consecutive_failures += 1
                if self._pd_consecutive_failures < max_consecutive_failures:
                    LOG.warning(
                        "DHCPv6-PD renewal failed (%d/%d); keeping delegated prefix %s",
                        self._pd_consecutive_failures,
                        max_consecutive_failures,
                        self._active_ipv6_prefix,
                    )
                    return
                LOG.warning(
                    "DHCPv6-PD is no longer available after %d consecutive failures; enabling NAPT66 fallback",
                    self._pd_consecutive_failures,
                )
                await self._switch_to_ipv6_fallback()
            return

        self._pd_consecutive_failures = 0
        self._pd_delegated = delegated

        if self._pd_active and subnet == self._active_ipv6_prefix:
            return

        LOG.info("Switching TCPeer SLAAC to delegated prefix %s", subnet)

        self._active_ipv6_prefix = subnet
        self._active_server_ipv6 = router_address(subnet)
        self._pd_active = True
        self._pd_interface = interface

        self.tun.configure(
            str(self._active_server_ipv4),
            self.config.ipv4_subnet.prefixlen,
            str(self._active_server_ipv6),
            self._active_ipv6_prefix.prefixlen,
        )

        self.exit_node.nat66_enabled = False
        self.exit_node.ipv6_overlay_prefix = subnet
        self.exit_node.ipv6_overlay_address = self._active_server_ipv6
        self.exit_node.apply()

        await self._announce_overlay_update()
        await self._broadcast_addr_info()

    async def _switch_to_ipv6_fallback(self) -> None:
        self._use_ipv6_fallback()

        self.tun.configure(
            str(self._active_server_ipv4),
            self.config.ipv4_subnet.prefixlen,
            str(self._active_server_ipv6),
            self._active_ipv6_prefix.prefixlen,
        )

        self.exit_node.apply()

        await self._announce_overlay_update()
        await self._broadcast_addr_info()

    async def _graceful_bye_all(self, timeout: float = 15.0) -> None:
        self._stopping = True
        waits: list[asyncio.Future | asyncio.Task] = []
        bye_payload = ControlMessage("BYE!", {}).encode()

        for peer_id, writer in list(self.direct_writers.items()):
            if writer is None or getattr(writer, "is_closing", lambda: False)():
                continue
            ev = asyncio.Event()
            self._direct_bye_ack_events[writer] = ev
            try:
                writer.write(bye_payload)
                await writer.drain()
                waits.append(asyncio.create_task(ev.wait()))
            except (ConnectionError, OSError):
                self._direct_bye_ack_events.pop(writer, None)

        coord_writer = getattr(self, "_coordinator_writer", None)
        if coord_writer is not None and not getattr(coord_writer, "is_closing", lambda: False)():
            coord_ev = asyncio.Event()
            self._coord_bye_ack_event = coord_ev
            try:
                coord_writer.write(bye_payload)
                await coord_writer.drain()
                waits.append(asyncio.create_task(coord_ev.wait()))
            except (ConnectionError, OSError):
                self._coord_bye_ack_event = None

        mapping_events = getattr(self, "_mapping_bye_ack_events", None)
        if mapping_events is None:
            mapping_events = {}
            self._mapping_bye_ack_events = mapping_events
        mapping_writers = [w for _, w in list(getattr(self, "_endpoint_mapping_writers", {}).values())]
        for writer in mapping_writers:
            if writer is None or getattr(writer, "is_closing", lambda: False)():
                continue
            ev = asyncio.Event()
            mapping_events[writer] = ev
            try:
                writer.write(bye_payload)
                await writer.drain()
                waits.append(asyncio.create_task(ev.wait()))
            except (ConnectionError, OSError):
                mapping_events.pop(writer, None)

        if waits:
            try:
                await asyncio.wait_for(asyncio.gather(*waits, return_exceptions=True), timeout=timeout)
            except asyncio.TimeoutError:
                pass
            for task in waits:
                if not task.done():
                    task.cancel()

        for writer in list(self.direct_writers.values()):
            _close_with_reset(writer)
        if coord_writer is not None:
            _close_with_reset(coord_writer)
        for writer in mapping_writers:
            _close_with_reset(writer)

    async def _config_reload_loop(self) -> None:
        while True:
            await asyncio.sleep(15)
            await self._reload_config_once()

    async def _reload_config_once(self) -> None:
        config_path = getattr(self, "_config_path", None)
        if config_path is None:
            return
        try:
            new_config = ServerConfig.from_file(config_path)
        except (OSError, ConfigurationError) as exc:
            LOG.warning("Config reload failed for %s: %s", config_path, exc)
            return
        old_config = self.config
        ipv4_changed = (
            new_config.ipv4_subnet != old_config.ipv4_subnet
            or new_config.server_ipv4 != old_config.server_ipv4
            or new_config.pool_start != old_config.pool_start
            or new_config.pool_end != old_config.pool_end
        )
        ipv6_fallback_changed = (
            not self._pd_active
            and (
                new_config.ipv6_prefix != old_config.ipv6_prefix
                or new_config.server_ipv6 != old_config.server_ipv6
            )
        )
        policy_changed = (
            new_config.exit_node_enabled != old_config.exit_node_enabled
            or new_config.nat44 != old_config.nat44
            or new_config.nat66 != old_config.nat66
            or new_config.software_flow_offload != old_config.software_flow_offload
            or new_config.dns != old_config.dns
        )
        if not (ipv4_changed or ipv6_fallback_changed or policy_changed):
            return

        self.config = new_config
        self.dns = new_config.dns or discover_upstream_dns({new_config.tun_name})
        if ipv4_changed:
            old_v4_prefix = old_config.ipv4_subnet.prefixlen
            old_server_v4 = self._active_server_ipv4
            self._active_server_ipv4 = new_config.server_ipv4
            if old_server_v4 != new_config.server_ipv4 or old_v4_prefix != new_config.ipv4_subnet.prefixlen:
                self.tun.remove_address(str(old_server_v4), old_v4_prefix)
            new_assigned_v4: dict[str, ipaddress.IPv4Address] = {}
            for pid, existing_v4 in list(self._assigned_peer_ipv4.items()):
                new_v4 = self._remap_or_allocate_ipv4(
                    existing_v4,
                    set(new_assigned_v4.values()),
                    old_prefixlen=old_v4_prefix,
                )
                new_assigned_v4[pid] = new_v4
            self._assigned_peer_ipv4 = new_assigned_v4
            self.exit_node.config = new_config

        if ipv6_fallback_changed:
            old_server_v6 = self._active_server_ipv6
            old_v6_prefix = self._active_ipv6_prefix.prefixlen
            self._active_ipv6_prefix = new_config.ipv6_prefix
            self._active_server_ipv6 = new_config.server_ipv6
            self.tun.remove_address(str(old_server_v6), old_v6_prefix)
            self.exit_node.ipv6_overlay_prefix = new_config.ipv6_prefix
            self.exit_node.ipv6_overlay_address = self._active_server_ipv6

        if ipv4_changed or ipv6_fallback_changed:
            self.tun.configure(
                str(self._active_server_ipv4),
                new_config.ipv4_subnet.prefixlen,
                str(self._active_server_ipv6),
                self._active_ipv6_prefix.prefixlen,
            )

        if policy_changed or ipv4_changed or ipv6_fallback_changed:
            self.exit_node.config = new_config
            self.exit_node.nat66_enabled = False if self._pd_active else new_config.nat66
            self.exit_node.apply()
            await self._announce_overlay_update()
            await self._broadcast_addr_info(
                send_v4=ipv4_changed or policy_changed,
                send_v6=ipv6_fallback_changed or policy_changed,
                reason="block-change",
            )
            LOG.info("Applied updated server config from %s", config_path)

    async def _broadcast_addr_info(
        self,
        *,
        send_v4: bool = True,
        send_v6: bool = True,
        reason: str = "block-change",
    ) -> None:
        """Push updated TPAP responses to connected peers and refresh offline addresses in addresses.tpsf."""
        for peer_id in list(self._assigned_peer_iid6.keys()):
            if peer_id not in self.direct_writers:
                self._assignment_for_peer(peer_id)
        for peer_id, writer in list(self.direct_writers.items()):
            assignment = self._assignment_for_peer(peer_id)
            self.store.set_peer_address(
                peer_id,
                str(assignment.ipv4),
                str(assignment.ipv6),
                ipv4_prefix=self.config.ipv4_subnet.prefixlen,
            )
            response = b""
            if send_v6:
                response += encode_tpap_reply_ipv6(assignment, reason=reason)
            if send_v4:
                response += encode_tpap_reply_ipv4(assignment, reason=reason)
            if not response:
                continue
            try:
                writer.write(response)
                await writer.drain()
                self._add_bytes(peer_id, "tx_bytes", len(response))
                self.store.update_peer(
                    peer_id,
                    overlay_ipv4=str(assignment.ipv4),
                    overlay_ipv6=str(assignment.ipv6),
                )
            except (ConnectionError, OSError):
                LOG.debug("TPAP broadcast failed for peer %s", peer_id, exc_info=True)
        self._load_overlay_peer_index()

    async def _announce_overlay_update(self) -> None:
        """Publish the effective server addresses after a PD transition."""
        writer = self._coordinator_writer
        if writer is None or writer.is_closing():
            return
        writer.write(ControlMessage("OVERLAY-UPDATE", {
            "Overlay-IPv4": str(self._active_server_ipv4),
            "Overlay-IPv6": str(self._active_server_ipv6),
        }).encode())
        await writer.drain()
        LOG.info(
            "Published updated PeerNet addresses IPv4=%s IPv6=%s",
            self._active_server_ipv4,
            self._active_server_ipv6,
        )

    @staticmethod
    def _random_ipv6_iid(used: set[int]) -> int:
        allpeers_iid = int.from_bytes(PD_MULTICAST_IID, "big")
        while True:
            hextets = [secrets.randbelow(0xFFFF) + 1 for _ in range(4)]
            iid = (hextets[0] << 48) | (hextets[1] << 32) | (hextets[2] << 16) | hextets[3]
            if ((iid >> 24) & 0xFFFF) != 0xFFFE and iid not in {0, 1, allpeers_iid} and iid not in used:
                return iid

    def _is_valid_peer_ipv4(
        self,
        addr: ipaddress.IPv4Address,
        used: set[ipaddress.IPv4Address],
    ) -> bool:
        server_ipv4 = getattr(self, "_active_server_ipv4", None)
        if server_ipv4 is None:
            server_ipv4 = getattr(self.config, "server_ipv4", None)
        return (
            addr in self.config.ipv4_subnet
            and addr != self.config.ipv4_subnet.network_address
            and addr != self.config.ipv4_subnet.broadcast_address
            and addr != server_ipv4
            and addr not in used
        )

    def _remap_or_allocate_ipv4(
        self,
        existing: ipaddress.IPv4Address,
        used: set[ipaddress.IPv4Address],
        *,
        old_prefixlen: int | None = None,
    ) -> ipaddress.IPv4Address:
        if (
            (old_prefixlen is None or old_prefixlen == self.config.ipv4_subnet.prefixlen)
            and self._is_valid_peer_ipv4(existing, used)
        ):
            return existing
        return self._random_ipv4_host(used)

    def _random_ipv4_host(self, used: set[ipaddress.IPv4Address]) -> ipaddress.IPv4Address:
        start = int(self.config.pool_start)
        end = int(self.config.pool_end)
        span = end - start + 1
        for _ in range(min(span * 2, 512)):
            candidate = ipaddress.IPv4Address(start + secrets.randbelow(span))
            if self._is_valid_peer_ipv4(candidate, used):
                return candidate
        for raw in range(start, end + 1):
            candidate = ipaddress.IPv4Address(raw)
            if self._is_valid_peer_ipv4(candidate, used):
                return candidate
        raise RuntimeError("No free IPv4 addresses available in configured pool")

    def _assignment_for_peer(self, peer_id: str) -> PeerAddressAssignment:
        used_v4 = {addr for pid, addr in self._assigned_peer_ipv4.items() if pid != peer_id}
        ipv4 = self._assigned_peer_ipv4.get(peer_id)
        if ipv4 is None:
            ipv4 = self._random_ipv4_host(used_v4)
            self._assigned_peer_ipv4[peer_id] = ipv4
        elif not self._is_valid_peer_ipv4(ipv4, used_v4):
            ipv4 = self._remap_or_allocate_ipv4(ipv4, used_v4)
            self._assigned_peer_ipv4[peer_id] = ipv4
        iid6 = self._assigned_peer_iid6.get(peer_id)
        if iid6 is None:
            used_v6 = set(self._assigned_peer_iid6.values())
            iid6 = self._random_ipv6_iid(used_v6)
            self._assigned_peer_iid6[peer_id] = iid6
            changed = True
        ipv6 = ipaddress.IPv6Address(int(self._active_ipv6_prefix.network_address) | iid6)
        self.store.set_peer_address(
            peer_id,
            str(ipv4),
            str(ipv6),
            ipv4_prefix=self.config.ipv4_subnet.prefixlen,
        )
        dns_v4: tuple[str, ...] = ()
        dns_v6: tuple[str, ...] = ()
        if self.config.exit_node_enabled:
            dns_v4 = tuple(addr for addr in self.dns if ipaddress.ip_address(addr).version == 4)
            dns_v6 = tuple(addr for addr in self.dns if ipaddress.ip_address(addr).version == 6)
        return PeerAddressAssignment(
            ipv4=ipv4,
            ipv4_prefix=self.config.ipv4_subnet.prefixlen,
            ipv4_gateway=self._active_server_ipv4,
            ipv6=ipv6,
            ipv6_prefix=self._active_ipv6_prefix.prefixlen,
            ipv6_gateway=self._active_server_ipv6,
            ipv6_network=self._active_ipv6_prefix,
            dns_ipv4=dns_v4,
            dns_ipv6=dns_v6,
            default_route=self.config.exit_node_enabled,
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run the TCPeer stateful VPN server")
    parser.add_argument("--config", default="/etc/tcppeer/server.toml")
    return parser


def main() -> None:
    args = build_parser().parse_args()
    try:
        config = ServerConfig.from_file(args.config)
    except (OSError, ConfigurationError) as exc:
        raise SystemExit(f"Configuration error: {exc}") from exc
    logging.basicConfig(level=config.log_level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        server = Server(config)
        server._config_path = Path(args.config)
        asyncio.run(server.run())
    except KeyboardInterrupt:
        LOG.info("Server stopped")


if __name__ == "__main__":
    main()
