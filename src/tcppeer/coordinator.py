"""TCPeer control-plane coordinator."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hmac
from dataclasses import asdict, dataclass, field
import logging
import ipaddress
from pathlib import Path
import signal
import socket
import secrets
import struct
import sys
import time
from typing import Any

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tcppeer.config import CoordinatorConfig, ConfigurationError
from tcppeer.coordinator_state import CoordinatorStore
from tcppeer.pq_crypto import (
    CIPHER_ALG,
    KEM_ALG,
    AesGcmCipher,
    EncryptedStreamReader,
    EncryptedStreamWriter,
    decode_b64,
    derive_session_keys,
    encode_b64,
    pq_encap,
)
from tcppeer.edm import classify_mapping, format_port_guesses, parse_port_guesses, predict_ports
from tcppeer.protocol import ControlMessage, ProtocolError, read_control
from tcppeer.transport import is_usable_ipv6

LOG = logging.getLogger("tcppeer.coordinator")

CONTROL_PONG_TIMEOUT_SECONDS = 10


@dataclass
class RegisteredPeer:
    network: str
    peer_id: str
    writer: Any
    observed_address: str
    observed_port: int
    display_name: str = ""
    declared_ipv4: str | None = None
    declared_ipv6: str | None = None
    secondary_ipv4: list[str] = field(default_factory=list)
    secondary_ipv6: list[str] = field(default_factory=list)
    mapped_ipv4_port: int | None = None
    mapped_ipv6_port: int | None = None
    local_ipv4: str | None = None
    local_ipv6: str | None = None
    local_ipv4_prefix: int | None = None
    listen_port: int | None = None
    role: str = "Client"
    platform: str = "Unknown"
    ready_for: set[str] = field(default_factory=set)
    connected_at: float = field(default_factory=time.monotonic)
    last_punch_peer: str | None = None
    ipv4_connect_ms: int | None = None
    ipv4_port_pool: list[tuple[int, int]] = field(default_factory=list)
    ipv6_port_pool: list[tuple[int, int]] = field(default_factory=list)
    ipv4_port_guesses: tuple[int, ...] = ()
    ipv6_port_guesses: tuple[int, ...] = ()
    ipv4_mapping: str = ""
    ipv6_mapping: str = ""
    ipv4_inbound_policy: str = ""
    ipv6_inbound_policy: str = ""
    ipv4_inbound_probe_ms: int | None = None
    ipv6_inbound_probe_ms: int | None = None
    ipv4_inbound_probed_target: tuple[str, int] | None = None
    ipv6_inbound_probed_target: tuple[str, int] | None = None
    registered: bool = False


@dataclass
class KnownPeer:
    network: str
    peer_id: str
    display_name: str = ""
    online: bool = True
    role: str = "Client"
    platform: str = "Unknown"
    ipv4: str = ""
    ipv6: str = ""
    overlay_ipv4: str = ""
    overlay_ipv6: str = ""
    last_seen: int = field(default_factory=lambda: int(time.time()))


def _close_with_reset(writer: asyncio.StreamWriter | None) -> None:
    if writer is None:
        return
    sock = writer.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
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


_NETLINK_SOCK_DIAG = 4
_SOCK_DIAG_BY_FAMILY = 20
_SOCK_DESTROY = 21
_NLM_F_REQUEST = 0x01
_NLM_F_ACK = 0x04
_NLM_F_DUMP = 0x300
_NLMSG_DONE = 3
_NLMSG_ERROR = 2
_TCP_SYN_RECV = 3
_SYN_RECV_MAX_AGE_SECONDS = 10.0


def _list_syn_recv_socks(port: int) -> list[tuple[int, str, int, str, int, bytes]]:
    if not hasattr(socket, "AF_NETLINK"):
        return []
    results: list[tuple[int, str, int, str, int, bytes]] = []
    for fam in (socket.AF_INET, socket.AF_INET6):
        try:
            sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, _NETLINK_SOCK_DIAG)
        except OSError:
            continue
        sock.settimeout(1.0)
        try:
            req = struct.pack("=BBBBI", fam, socket.IPPROTO_TCP, 0, 0, 1 << _TCP_SYN_RECV) + b"\x00" * 48
            nlmsg = struct.pack("=IHHII", 16 + len(req), _SOCK_DIAG_BY_FAMILY, _NLM_F_REQUEST | _NLM_F_DUMP, 1, 0) + req
            sock.send(nlmsg)
            while True:
                data = sock.recv(65536)
                off = 0
                done = False
                while off + 16 <= len(data):
                    nlmsg_len, nlmsg_type, _flags, _seq, _pid = struct.unpack_from("=IHHII", data, off)
                    if nlmsg_type in (_NLMSG_DONE, _NLMSG_ERROR):
                        done = True
                        break
                    if nlmsg_type == _SOCK_DIAG_BY_FAMILY and off + 16 + 72 <= len(data):
                        msg = data[off + 16 : off + nlmsg_len]
                        sport, dport = struct.unpack_from("!HH", msg, 4)
                        if sport == port:
                            addr_len = 4 if fam == socket.AF_INET else 16
                            saddr = socket.inet_ntop(fam, msg[8 : 8 + addr_len])
                            daddr = socket.inet_ntop(fam, msg[24 : 24 + addr_len])
                            results.append((fam, saddr, sport, daddr, dport, bytes(msg[4:52])))
                    off += (nlmsg_len + 3) & ~3
                if done:
                    break
        except OSError:
            pass
        finally:
            sock.close()
    return results


def _destroy_syn_recv_sock(fam: int, sock_id_bytes: bytes) -> int:
    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, _NETLINK_SOCK_DIAG)
    sock.settimeout(1.0)
    try:
        req = struct.pack("=BBBBI", fam, socket.IPPROTO_TCP, 0, 0, 1 << _TCP_SYN_RECV) + sock_id_bytes
        nlmsg = struct.pack("=IHHII", 16 + len(req), _SOCK_DESTROY, _NLM_F_REQUEST | _NLM_F_ACK, 2, 0) + req
        sock.send(nlmsg)
        data = sock.recv(4096)
        if len(data) >= 20:
            return int(struct.unpack_from("=i", data, 16)[0])
        return -1
    finally:
        sock.close()


class Coordinator:
    """Authenticate and synchronize peers without accepting VPN DATA."""

    def __init__(self, config: CoordinatorConfig):
        self.config = config
        self.peers: dict[tuple[str, str], RegisteredPeer] = {}
        self.known_peers: dict[tuple[str, str], KnownPeer] = {}
        self.store = CoordinatorStore(config.state_db)
        for row in self.store.load():
            known = KnownPeer(**dict(row), online=False)
            self.known_peers[(known.network, known.peer_id)] = known
        self.servers: list[asyncio.AbstractServer] = []
        self.admin_server: asyncio.AbstractServer | None = None
        self._punch_lock = asyncio.Lock()
        self._active_direct_sessions: dict[
            tuple[str, str, str], tuple[tuple[float, float], float]
        ] = {}
        self._last_local_punch: dict[
            tuple[str, str, str], tuple[tuple[float, float], float, int]
        ] = {}
        self._punch_busy_until: dict[tuple[str, str], float] = {}
        self._pool_cursor: dict[tuple[str, tuple[str, str, str]], dict[str, int]] = {}
        self._pair_candidate_cursor: dict[tuple[str, str, str], int] = {}
        self._last_pair_punch_at: dict[tuple[str, tuple[str, str, str]], float] = {}
        self._pair_punch_failures: dict[tuple[str, str, str], int] = {}
        self._recent_peer_ports: dict[tuple[str, tuple[str, str]], dict[int, float]] = {}
        self._deferred_punch_tasks: dict[
            tuple[str, str, str], asyncio.Task[None]
        ] = {}
        self._client_writers: set[asyncio.StreamWriter] = set()
        self._bye_ack_events: dict[asyncio.StreamWriter, asyncio.Event] = {}
        self._probe_port_v4: int = 0
        self._probe_port_v6: int = 0
        self._allocated_port_pools: dict[tuple[str, str], list[int]] = {}
        self._allocated_control_ports: dict[tuple[str, str], int] = {}
        self._stopping = False

    def _allocate_port_pool(
        self,
        network: str,
        peer_id: str,
        pool_size: int = 8,
        exclude: set[int] | None = None,
    ) -> list[int]:
        pools = getattr(self, "_allocated_port_pools", None)
        if pools is None:
            pools = {}
            self._allocated_port_pools = pools
        used: set[int] = set(exclude or ())
        used.add(7444)
        for k, existing in pools.items():
            if k != (network, peer_id):
                used.update(existing)
        ctrl_ports = getattr(self, "_allocated_control_ports", None) or {}
        for k, ctrl_port in ctrl_ports.items():
            if k != (network, peer_id):
                used.add(ctrl_port)
        pool: list[int] = []
        picked: set[int] = set()
        for _ in range(512):
            if len(pool) >= pool_size:
                break
            candidate = 10000 + secrets.randbelow(65535 - 10000 + 1)
            if candidate not in used and candidate not in picked:
                picked.add(candidate)
                pool.append(candidate)
        if len(pool) < pool_size:
            available = [p for p in range(10000, 65536) if p not in used and p not in picked]
            while len(pool) < pool_size:
                if not available:
                    raise RuntimeError("no free ports available in coordinator port pool (10000..65535)")
                idx = secrets.randbelow(len(available))
                candidate = available.pop(idx)
                picked.add(candidate)
                pool.append(candidate)
        return pool

    async def _handle_probe_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        if not peer:
            _close_with_reset(writer)
            return
        observed_address = str(peer[0]).split("%", 1)[0]
        observed_port = int(peer[1])
        try:
            parsed = ipaddress.ip_address(observed_address)
            if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
                observed_address = str(parsed.ipv4_mapped)
        except ValueError:
            pass
        try:
            msg = await asyncio.wait_for(read_control(reader, self.config.max_message_size), timeout=5.0)
            if msg.command == "ENDPOINT-QUERY":
                await self.send(writer, "ENDPOINT-INFO", Address=observed_address, Port=str(observed_port))
        except Exception:
            pass
        finally:
            _close_with_reset(writer)
            try:
                await writer.wait_closed()
            except Exception:
                pass

    def _probe_port_for_address(self, address: str) -> int:
        try:
            ver = ipaddress.ip_address(address.split("%", 1)[0]).version
        except ValueError:
            ver = 4
        if ver == 6 and self._probe_port_v6:
            return self._probe_port_v6
        if ver == 4 and self._probe_port_v4:
            return self._probe_port_v4
        return self._probe_port_v6 or self._probe_port_v4

    async def start(self) -> None:
        await self._start_admin_listener()
        if self.config.listen_ipv6:
            self.servers.append(await asyncio.start_server(
                self.handle_client, self.config.listen_ipv6, self.config.port,
                family=socket.AF_INET6,
            ))
            probe6 = await asyncio.start_server(
                self._handle_probe_client, self.config.listen_ipv6, 0,
                family=socket.AF_INET6,
            )
            self._probe_port_v6 = int(probe6.sockets[0].getsockname()[1])
            self.servers.append(probe6)
            LOG.info("EIM/EDM probe listener (IPv6) on port %d", self._probe_port_v6)
        if self.config.listen_ipv4:
            try:
                self.servers.append(await asyncio.start_server(
                    self.handle_client, self.config.listen_ipv4, self.config.port,
                    family=socket.AF_INET,
                ))
                probe4 = await asyncio.start_server(
                    self._handle_probe_client, self.config.listen_ipv4, 0,
                    family=socket.AF_INET,
                )
                self._probe_port_v4 = int(probe4.sockets[0].getsockname()[1])
                self.servers.append(probe4)
                LOG.info("EIM/EDM probe listener (IPv4) on port %d", self._probe_port_v4)
            except OSError:
                await self.close()
                raise

    async def serve_forever(self) -> None:
        await self.start()
        loop = asyncio.get_running_loop()
        stop_event = asyncio.Event()

        def _on_sigterm() -> None:
            stop_event.set()

        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(signal.SIGTERM, _on_sigterm)
        server_tasks = [asyncio.create_task(server.serve_forever()) for server in self.servers]
        reaper_task = asyncio.create_task(self._syn_recv_reaper_loop())
        stop_task = asyncio.create_task(stop_event.wait())
        try:
            done, pending = await asyncio.wait(
                [*server_tasks, stop_task],
                return_when=asyncio.FIRST_COMPLETED,
            )
            if stop_task not in done:
                for task in pending:
                    task.cancel()
                for task in done:
                    task.result()
        finally:
            reaper_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await reaper_task
            with contextlib.suppress(NotImplementedError):
                loop.remove_signal_handler(signal.SIGTERM)
            if not stop_task.done():
                stop_task.cancel()
            await self._graceful_bye_all(timeout=15.0)
            for task in server_tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*server_tasks, return_exceptions=True)
            await self.close()

    async def _syn_recv_reaper_loop(self) -> None:
        seen: dict[tuple[int, bytes], float] = {}
        while True:
            await asyncio.sleep(5.0)
            try:
                now = time.monotonic()
                active_keys: set[tuple[int, bytes]] = set()
                for fam, saddr, sport, daddr, dport, sock_id in _list_syn_recv_socks(self.config.port):
                    key = (fam, sock_id)
                    active_keys.add(key)
                    first_seen = seen.setdefault(key, now)
                    if now - first_seen >= _SYN_RECV_MAX_AGE_SECONDS:
                        try:
                            err = _destroy_syn_recv_sock(fam, sock_id)
                            if err == 0:
                                LOG.warning(
                                    "Destroyed stale SYN-RECV socket %s:%d <- %s:%d (age=%.1fs)",
                                    saddr, sport, daddr, dport, now - first_seen,
                                )
                            else:
                                LOG.debug(
                                    "SOCK_DESTROY failed for %s:%d <- %s:%d (err=%d)",
                                    saddr, sport, daddr, dport, err,
                                )
                        except OSError as exc:
                            LOG.debug("SOCK_DESTROY error for %s:%d <- %s:%d: %s", saddr, sport, daddr, dport, exc)
                        seen.pop(key, None)
                for key in list(seen):
                    if key not in active_keys:
                        seen.pop(key, None)
            except Exception as exc:
                LOG.debug("SYN-RECV reaper sweep failed: %s", exc)

    async def _graceful_bye_all(self, timeout: float = 15.0) -> None:
        self._stopping = True
        waits: list[asyncio.Task[bool]] = []
        bye_payload = ControlMessage("BYE!", {}).encode()
        writers = list(self._client_writers)
        for writer in writers:
            if writer is None or getattr(writer, "is_closing", lambda: False)():
                continue
            ev = asyncio.Event()
            self._bye_ack_events[writer] = ev
            try:
                writer.write(bye_payload)
                await writer.drain()
                waits.append(asyncio.create_task(ev.wait()))
            except (ConnectionError, OSError):
                self._bye_ack_events.pop(writer, None)
        if waits:
            try:
                await asyncio.wait_for(asyncio.gather(*waits, return_exceptions=True), timeout=timeout)
            except asyncio.TimeoutError:
                pass
            for task in waits:
                if not task.done():
                    task.cancel()
        for writer in writers:
            _close_with_reset(writer)

    async def close(self) -> None:
        if self.admin_server is not None:
            self.admin_server.close()
            await self.admin_server.wait_closed()
            self.admin_server = None
            self.config.effective_admin_socket().unlink(missing_ok=True)

        for server in self.servers:
            server.close()
        await asyncio.gather(*(server.wait_closed() for server in self.servers), return_exceptions=True)
        self.servers.clear()
        self.store.close()

    def _persist(self, known: KnownPeer) -> None:
        values = asdict(known)
        values.pop("online", None)
        self.store.upsert(values)

    async def send(self, writer, command: str, **fields: str) -> None:
        writer.write(ControlMessage(command, fields).encode())
        await writer.drain()

    async def handle_client(self, reader, writer) -> None:
        peer: RegisteredPeer | None = None
        is_bootstrap = False
        transport_socket = writer.get_extra_info("socket")
        if transport_socket is not None and hasattr(transport_socket, "setsockopt"):
            # asyncio enables TCP_NODELAY automatically. Keep Nagle enabled on
            # the coordinator side as well as on direct TCP connections.
            transport_socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 0)
        endpoint = writer.get_extra_info("peername") or ("unknown", 0)
        observed_address, observed_port = str(endpoint[0]), int(endpoint[1])
        try:
            parsed_observed = ipaddress.ip_address(observed_address.split("%", 1)[0])
            if isinstance(parsed_observed, ipaddress.IPv6Address) and parsed_observed.ipv4_mapped is not None:
                observed_address = str(parsed_observed.ipv4_mapped)
        except ValueError:
            pass
        self._client_writers.add(writer)
        try:
            auth = await read_control(reader, self.config.max_message_size)
            if auth.command == "ENDPOINT-QUERY":
                ep_fields = {"Address": observed_address, "Port": str(observed_port)}
                if self._probe_port_v4:
                    ep_fields["Probe-Port-IPv4"] = str(self._probe_port_v4)
                if self._probe_port_v6:
                    ep_fields["Probe-Port-IPv6"] = str(self._probe_port_v6)
                await self.send(writer, "ENDPOINT-INFO", **ep_fields)
                last_pong = time.monotonic()

                async def read_endpoint_query() -> None:
                    nonlocal last_pong
                    while True:
                        message = await read_control(reader, self.config.max_message_size)
                        if message.command == "PING":
                            await self.send(writer, "PONG", **message.fields)
                        elif message.command == "PONG":
                            last_pong = time.monotonic()
                        elif message.command == "BYE!":
                            await self.send(writer, "BYE-ACK")
                            _close_with_reset(writer)
                            return
                        elif message.command == "BYE-ACK":
                            ev = self._bye_ack_events.pop(writer, None)
                            if ev is not None:
                                ev.set()
                            return

                await self._run_with_control_liveness(writer, lambda: last_pong, read_endpoint_query(), "endpoint-query")
                return
            if auth.command != "KEM-HELLO":
                await self.send(writer, "AUTH-ERROR", Reason="X25519MLKEM768 + AES-256-GCM is required")
                return
            if (auth.get("KEM-Alg") or "") != KEM_ALG or (auth.get("Cipher") or "") != CIPHER_ALG:
                await self.send(writer, "AUTH-ERROR", Reason="unsupported KEM or cipher")
                return
            network = auth.get("Network") or ""
            peer_id = auth.get("Peer-ID") or ""
            secret = self.config.networks.get(network)
            if not peer_id or secret is None:
                await self.send(writer, "AUTH-ERROR", Reason="invalid credentials")
                return
            try:
                kem_pub = decode_b64(auth.get("KEM-Pub") or "")
                kem_ct, shared_secret = pq_encap(kem_pub)
            except Exception:
                await self.send(writer, "AUTH-ERROR", Reason="invalid KEM public key")
                return
            k_c2s, k_s2c = derive_session_keys(shared_secret, secret, kem_pub, kem_ct)
            await self.send(
                writer,
                "KEM-REPLY",
                **{
                    "KEM-Alg": KEM_ALG,
                    "KEM-CT": encode_b64(kem_ct),
                    "Cipher": CIPHER_ALG,
                },
            )
            cipher = AesGcmCipher(send_key=k_s2c, recv_key=k_c2s)
            raw_reader = reader
            raw_writer = writer
            reader = EncryptedStreamReader(reader, cipher)
            writer = EncryptedStreamWriter(writer, cipher)
            self._client_writers.discard(raw_writer)
            self._client_writers.add(writer)
            enc_auth = await read_control(reader, self.config.max_message_size)
            if enc_auth.command != "AUTH":
                await self.send(writer, "AUTH-ERROR", Reason="AUTH expected inside encrypted channel")
                return
            if (
                (enc_auth.get("Network") or "") != network
                or (enc_auth.get("Peer-ID") or "") != peer_id
                or not hmac.compare_digest((enc_auth.get("Password") or "").encode("utf-8"), secret.encode("utf-8"))
            ):
                await self.send(writer, "AUTH-ERROR", Reason="invalid credentials")
                return
            encrypted = True
            key = (network, peer_id)
            ctrl_ports = getattr(self, "_allocated_control_ports", None)
            if ctrl_ports is None:
                ctrl_ports = {}
                self._allocated_control_ports = ctrl_ports
            claimed_ctrl_raw = (enc_auth.get("Control-Port") or "").strip()
            claimed_ctrl = (
                int(claimed_ctrl_raw)
                if claimed_ctrl_raw.isdigit() and 10000 <= int(claimed_ctrl_raw) <= 65535
                else 0
            )
            if claimed_ctrl == 0:
                control_port = self._allocate_port_pool(network, peer_id, pool_size=1)[0]
                ctrl_ports[key] = control_port
                LOG.info(
                    "Bootstrap control on :7444 from %s (%s); assigned Control-Port=%d",
                    peer_id,
                    observed_address,
                    control_port,
                )
                is_bootstrap = True
                await self.send(writer, "AUTH-OK", **{"Peer-ID": peer_id})
                await self.send(
                    writer,
                    "ENDPOINT-INFO",
                    Address=observed_address,
                    Port=str(observed_port),
                    **{"Control-Port": str(control_port)},
                )
                try:
                    bye_msg = await asyncio.wait_for(read_control(reader, self.config.max_message_size), timeout=2.0)
                    if bye_msg.command == "BYE!":
                        await self.send(writer, "BYE-ACK")
                except (asyncio.TimeoutError, ConnectionError, OSError, ProtocolError, asyncio.IncompleteReadError):
                    pass
                return
            ctrl_ports[key] = claimed_ctrl
            old = self.peers.get(key)
            if old is not None:
                try:
                    await self.send(old.writer, "DISCONNECT", Reason="replaced by a new connection")
                except (ConnectionError, OSError):
                    pass
                _close_with_reset(old.writer)
            peer = RegisteredPeer(network, peer_id, writer, observed_address, observed_port)
            self.peers[key] = peer
            known = self.known_peers.get(key) or KnownPeer(network=network, peer_id=peer_id)
            # Authentication alone does not make a peer reachable. Android
            # still has to discover its mapped endpoints and send REGISTER;
            # advertising it before then lets another peer inject a
            # Punch-Request into that registration exchange.
            known.online = False
            known.last_seen = int(time.time())
            self.known_peers[key] = known
            self._persist(known)
            LOG.info(
                "Peer %s authenticated on network %s from %s Control-Port=%d (%s)",
                peer_id,
                network,
                observed_address,
                claimed_ctrl,
                f"{KEM_ALG}+{CIPHER_ALG}",
            )
            await self.send(writer, "AUTH-OK", **{"Peer-ID": peer_id})
            pool_v4 = self._allocate_port_pool(network, peer_id, exclude={claimed_ctrl})
            pool_v6 = self._allocate_port_pool(network, peer_id, exclude=set(pool_v4) | {claimed_ctrl})
            pools = getattr(self, "_allocated_port_pools", None)
            if pools is None:
                pools = {}
                self._allocated_port_pools = pools
            pools[(network, peer_id)] = [claimed_ctrl, *pool_v4, *pool_v6]
            ep_fields = {
                "Address": observed_address,
                "Port": str(observed_port),
                "Control-Port": str(claimed_ctrl),
                "Port-Pool-IPv4": ",".join(str(p) for p in pool_v4),
                "Port-Pool-IPv6": ",".join(str(p) for p in pool_v6),
            }
            if self._probe_port_v4:
                ep_fields["Probe-Port-IPv4"] = str(self._probe_port_v4)
            if self._probe_port_v6:
                ep_fields["Probe-Port-IPv6"] = str(self._probe_port_v6)
            LOG.info(
                "Assigned Port-Pool for %s: IPv4=[%s] IPv6=[%s]",
                peer_id,
                ep_fields["Port-Pool-IPv4"],
                ep_fields["Port-Pool-IPv6"],
            )
            await self.send(writer, "ENDPOINT-INFO", **ep_fields)
            last_pong = time.monotonic()

            async def read_authenticated() -> None:
                nonlocal last_pong
                while True:
                    message = await read_control(reader, self.config.max_message_size)
                    if message.command == "PONG":
                        last_pong = time.monotonic()
                    await self.handle_message(peer, message)

            await self._run_with_control_liveness(writer, lambda: last_pong, read_authenticated(), peer.peer_id)
        except (ProtocolError, asyncio.IncompleteReadError) as exc:
            if not writer.is_closing():
                try:
                    await self.send(writer, "ERROR", Reason=str(exc))
                except (ConnectionError, ProtocolError):
                    pass
        except ConnectionError:
            pass
        finally:
            self._client_writers.discard(writer)
            self._bye_ack_events.pop(writer, None)
            if peer is not None and self.peers.get((peer.network, peer.peer_id)) is peer:
                del self.peers[(peer.network, peer.peer_id)]
                if hasattr(self, "_allocated_port_pools"):
                    self._allocated_port_pools.pop((peer.network, peer.peer_id), None)
                if hasattr(self, "_allocated_control_ports"):
                    self._allocated_control_ports.pop((peer.network, peer.peer_id), None)
                self._punch_busy_until.pop((peer.network, peer.peer_id), None)
                for pair in [k for k in self._pair_candidate_cursor if k[0] == peer.network and peer.peer_id in (k[1], k[2])]:
                    self._pair_candidate_cursor.pop(pair, None)
                for pair in [k for k in self._active_direct_sessions if k[0] == peer.network and peer.peer_id in (k[1], k[2])]:
                    self._active_direct_sessions.pop(pair, None)
                for pair in [k for k in self._last_local_punch if k[0] == peer.network and peer.peer_id in (k[1], k[2])]:
                    self._last_local_punch.pop(pair, None)
                failures_map = getattr(self, "_pair_punch_failures", None)
                if failures_map is not None:
                    for pair in [k for k in failures_map if k[0] == peer.network and peer.peer_id in (k[1], k[2])]:
                        failures_map.pop(pair, None)
                last_family_map = getattr(self, "_last_pair_family", None)
                if last_family_map is not None:
                    for pair in [k for k in last_family_map if k[0] == peer.network and peer.peer_id in (k[1], k[2])]:
                        last_family_map.pop(pair, None)
                for pair in [k for k in self._deferred_punch_tasks if k[0] == peer.network and peer.peer_id in (k[1], k[2])]:
                    deferred_task = self._deferred_punch_tasks.pop(pair, None)
                    if deferred_task is not None:
                        deferred_task.cancel()
                for (other_net, _other_id), other_peer in list(self.peers.items()):
                    if other_net == peer.network:
                        other_peer.ready_for.discard(peer.peer_id)
                        if other_peer.last_punch_peer == peer.peer_id:
                            other_peer.last_punch_peer = None
                self._wake_deferred_punches(peer.network, peer.peer_id)
                known = self.known_peers.get((peer.network, peer.peer_id))
                if known is not None:
                    known.online = False
                    known.last_seen = int(time.time())
                    self._persist(known)
                LOG.info("Peer %s disconnected from network %s", peer.peer_id, peer.network)
                for (other_net, other_id), other_peer in list(self.peers.items()):
                    if other_net == peer.network and other_id != peer.peer_id and not other_peer.writer.is_closing():
                        try:
                            await self.send(other_peer.writer, "PEER-DISCONNECTED", **{"Peer-ID": peer.peer_id})
                        except (ConnectionError, OSError):
                            pass
            if is_bootstrap:
                if not writer.is_closing():
                    writer.close()
            else:
                _close_with_reset(writer)
            try:
                await writer.wait_closed()
            except ConnectionError:
                pass

    async def _run_with_control_liveness(
        self,
        writer: asyncio.StreamWriter,
        get_last_pong,
        read_coro,
        label: str,
    ) -> None:
        """Run control reader alongside 15s PING and 45s-no-PONG + 10s final probe."""
        keepalive_task = asyncio.create_task(self._control_keepalive_loop(writer))
        liveness_task = asyncio.create_task(self._control_liveness_loop(writer, get_last_pong, label))
        read_task = asyncio.create_task(read_coro)
        try:
            done, _ = await asyncio.wait(
                {read_task, liveness_task},
                return_when=asyncio.FIRST_COMPLETED,
            )
            if read_task in done:
                read_task.result()
        finally:
            for task in (keepalive_task, liveness_task, read_task):
                task.cancel()
            await asyncio.gather(keepalive_task, liveness_task, read_task, return_exceptions=True)

    async def _control_liveness_loop(
        self,
        writer: asyncio.StreamWriter,
        get_last_pong,
        label: str,
    ) -> None:
        idle_limit = float(self.config.keepalive_seconds) * 3.0
        poll_interval = min(1.0, float(self.config.keepalive_seconds))
        while not writer.is_closing():
            await asyncio.sleep(poll_interval)
            if time.monotonic() - get_last_pong() >= idle_limit:
                before_probe = get_last_pong()
                await self.send(writer, "PING")
                await asyncio.sleep(CONTROL_PONG_TIMEOUT_SECONDS)
                if get_last_pong() <= before_probe:
                    LOG.warning("Peer %s PONG timeout after final probe; closing", label)
                    _close_with_reset(writer)
                    return

    async def _control_keepalive_loop(self, writer: asyncio.StreamWriter) -> None:
        """Send periodic PINGs regardless of idleness, matching data-plane keepalive."""
        try:
            while not writer.is_closing():
                await asyncio.sleep(self.config.keepalive_seconds)
                if writer.is_closing():
                    return
                await self.send(writer, "PING")
        except (ConnectionError, OSError):
            return

    async def handle_message(self, peer: RegisteredPeer, message: ControlMessage) -> None:
        if message.command == "REGISTER":
            display_name = message.get("Device-Name") or peer.peer_id
            if not self._valid_display_name(display_name):
                await self.send(peer.writer, "ERROR", Reason="invalid device name")
                return
            peer.display_name = display_name
            clat_v4_net = ipaddress.IPv4Network("192.0.0.0/29")
            raw_ipv4_entries = []
            for e in (message.get("IPv4") or "").split(","):
                addr = e.strip()
                if not addr:
                    continue
                try:
                    parsed_v4 = ipaddress.IPv4Address(addr)
                except ipaddress.AddressValueError:
                    continue
                if parsed_v4 in clat_v4_net or parsed_v4.is_loopback or parsed_v4.is_link_local or parsed_v4.is_unspecified:
                    LOG.info("Ignoring non-routable/CLAT IPv4 %s announced by %s", addr, peer.peer_id)
                    continue
                raw_ipv4_entries.append(addr)
            raw_ipv6_entries = [e.strip().split("%", 1)[0] for e in (message.get("IPv6") or "").split(",") if e.strip()]
            peer.declared_ipv4 = raw_ipv4_entries[0] if raw_ipv4_entries else ""
            peer.declared_ipv6 = raw_ipv6_entries[0] if raw_ipv6_entries else ""
            peer.secondary_ipv4 = []
            seen_sec_ipv4: set[str] = set()
            for addr in raw_ipv4_entries[1:]:
                if addr != peer.declared_ipv4 and addr not in seen_sec_ipv4:
                    try:
                        parsed_v4 = ipaddress.IPv4Address(addr)
                    except ipaddress.AddressValueError:
                        continue
                    if not parsed_v4.is_loopback and not parsed_v4.is_link_local and not parsed_v4.is_unspecified:
                        seen_sec_ipv4.add(addr)
                        peer.secondary_ipv4.append(addr)
            peer.secondary_ipv6 = []
            seen_sec_ipv6: set[str] = set()
            for addr in raw_ipv6_entries[1:]:
                if addr != peer.declared_ipv6 and addr not in seen_sec_ipv6 and is_usable_ipv6(addr):
                    seen_sec_ipv6.add(addr)
                    peer.secondary_ipv6.append(addr)
            mapped_ipv4_port = message.get("Mapped-IPv4-Port")
            mapped_ipv6_port = message.get("Mapped-IPv6-Port")
            peer.mapped_ipv4_port = int(mapped_ipv4_port) if mapped_ipv4_port else None
            peer.mapped_ipv6_port = int(mapped_ipv6_port) if mapped_ipv6_port else None
            peer.local_ipv4 = message.get("Local-IPv4")
            peer.local_ipv6 = message.get("Local-IPv6")
            peer.local_ipv4_prefix = self._parse_ipv4_prefix(message.get("Local-IPv4-Prefix"))
            port = message.get("Port")
            peer.listen_port = int(port) if port else peer.observed_port
            peer.role = message.get("Role") or "Client"
            peer.platform = message.get("Platform") or "Unknown"

            # Align public endpoint data with the active control socket observation
            # so the registered directory address and PUNCH-GO targets always match.
            try:
                obs_ver = ipaddress.ip_address(peer.observed_address.split("%", 1)[0]).version
            except ValueError:
                obs_ver = 0

            if obs_ver == 6:
                if not is_usable_ipv6(peer.declared_ipv6):
                    peer.declared_ipv6 = peer.observed_address
                if not peer.mapped_ipv6_port:
                    peer.mapped_ipv6_port = peer.observed_port
            elif obs_ver == 4:
                peer.declared_ipv4 = peer.observed_address
                if not peer.mapped_ipv4_port:
                    peer.mapped_ipv4_port = peer.observed_port

            if not is_usable_ipv6(peer.declared_ipv6):
                peer.local_ipv6 = None
                peer.secondary_ipv6 = []

            ipv4_connect_raw = message.get("IPv4-Connect-Ms")
            if ipv4_connect_raw:
                try:
                    parsed_connect_ms = int(ipv4_connect_raw)
                    if 0 < parsed_connect_ms <= 10000:
                        peer.ipv4_connect_ms = parsed_connect_ms
                except ValueError:
                    pass
            peer.ipv4_port_pool = self._parse_port_pool(message.get("IPv4-Port-Pool"))
            peer.ipv6_port_pool = self._parse_port_pool(message.get("IPv6-Port-Pool"))
            peer.ipv4_port_guesses = parse_port_guesses(message.get("IPv4-Port-Guesses"))
            peer.ipv6_port_guesses = parse_port_guesses(message.get("IPv6-Port-Guesses"))
            peer.ipv4_mapping = (message.get("IPv4-Mapping") or "").strip().upper()
            peer.ipv6_mapping = (message.get("IPv6-Mapping") or "").strip().upper()
            for pair in [k for k in self._pair_candidate_cursor if k[0] == peer.network and peer.peer_id in (k[1], k[2])]:
                self._pair_candidate_cursor.pop(pair, None)
            failures_map = getattr(self, "_pair_punch_failures", None)
            if failures_map is not None:
                for pair in [k for k in failures_map if k[0] == peer.network and peer.peer_id in (k[1], k[2])]:
                    failures_map.pop(pair, None)

            known = self.known_peers[(peer.network, peer.peer_id)]
            known.display_name = display_name
            known.role = peer.role
            known.platform = peer.platform
            known.ipv4 = peer.declared_ipv4 or ""
            known.ipv6 = peer.declared_ipv6 or ""
            known.overlay_ipv4 = message.get("Overlay-IPv4") or known.overlay_ipv4
            known.overlay_ipv6 = message.get("Overlay-IPv6") or known.overlay_ipv6
            peer.registered = True
            known.online = True
            known.last_seen = int(time.time())
            self._persist(known)
            await self.send(peer.writer, "ENDPOINT-INFO", Address=peer.observed_address, Port=str(peer.observed_port))
            self._schedule_inbound_probes(peer)
        elif message.command.upper() == "UPDATE-UNDERLAY-IPS":
            remove_v4 = {e.strip() for e in (message.get("Remove-IPv4") or "").split(",") if e.strip()}
            clat_v4_net = ipaddress.IPv4Network("192.0.0.0/29")
            add_v4 = []
            for e in (message.get("Add-IPv4") or "").split(","):
                addr = e.strip()
                if not addr:
                    continue
                try:
                    if ipaddress.IPv4Address(addr) in clat_v4_net:
                        continue
                except ipaddress.AddressValueError:
                    continue
                add_v4.append(addr)
            remove_v6 = {
                e.strip().split("%", 1)[0]
                for e in (message.get("Remove-IPv6") or "").split(",")
                if e.strip()
            }
            add_v6 = [
                e.strip().split("%", 1)[0]
                for e in (message.get("Add-IPv6") or "").split(",")
                if e.strip()
            ]
            if remove_v4:
                peer.secondary_ipv4 = [a for a in peer.secondary_ipv4 if a not in remove_v4]
            for addr in add_v4:
                if addr == peer.declared_ipv4 or addr in peer.secondary_ipv4:
                    continue
                try:
                    parsed_v4 = ipaddress.IPv4Address(addr)
                except ipaddress.AddressValueError:
                    continue
                if not parsed_v4.is_loopback and not parsed_v4.is_link_local and not parsed_v4.is_unspecified:
                    peer.secondary_ipv4.append(addr)
            if remove_v6:
                peer.secondary_ipv6 = [a for a in peer.secondary_ipv6 if a not in remove_v6]
            if is_usable_ipv6(peer.declared_ipv6):
                for addr in add_v6:
                    if addr != peer.declared_ipv6 and addr not in peer.secondary_ipv6 and is_usable_ipv6(addr):
                        peer.secondary_ipv6.append(addr)
            remove_local_v4 = {
                e.strip()
                for e in (message.get("Remove-Local-IPv4") or "").split(",")
                if e.strip()
            }
            add_local_v4 = [
                e.strip()
                for e in (message.get("Add-Local-IPv4") or "").split(",")
                if e.strip()
            ]
            if remove_local_v4 and peer.local_ipv4 in remove_local_v4:
                peer.local_ipv4 = None
                peer.local_ipv4_prefix = None
            for addr in add_local_v4:
                try:
                    parsed_lv4 = ipaddress.IPv4Address(addr)
                except ipaddress.AddressValueError:
                    continue
                if not parsed_lv4.is_loopback and not parsed_lv4.is_link_local and not parsed_lv4.is_unspecified:
                    peer.local_ipv4 = addr
                    prefix_raw = message.get("Local-IPv4-Prefix")
                    if prefix_raw is not None:
                        peer.local_ipv4_prefix = self._parse_ipv4_prefix(prefix_raw)
            remove_local_v6 = {
                e.strip().split("%", 1)[0]
                for e in (message.get("Remove-Local-IPv6") or "").split(",")
                if e.strip()
            }
            add_local_v6 = [
                e.strip().split("%", 1)[0]
                for e in (message.get("Add-Local-IPv6") or "").split(",")
                if e.strip()
            ]
            if remove_local_v6 and peer.local_ipv6 in remove_local_v6:
                peer.local_ipv6 = None
            for addr in add_local_v6:
                if is_usable_ipv6(addr):
                    peer.local_ipv6 = addr
            LOG.info(
                "Peer %s updated underlay IPs: +v4=%s -v4=%s +v6=%s -v6=%s +lv4=%s -lv4=%s +lv6=%s -lv6=%s (sec_v4=%s sec_v6=%s)",
                peer.peer_id,
                ",".join(add_v4) or "-",
                ",".join(sorted(remove_v4)) or "-",
                ",".join(add_v6) or "-",
                ",".join(sorted(remove_v6)) or "-",
                ",".join(add_local_v4) or "-",
                ",".join(sorted(remove_local_v4)) or "-",
                ",".join(add_local_v6) or "-",
                ",".join(sorted(remove_local_v6)) or "-",
                ",".join(peer.secondary_ipv4) or "-",
                ",".join(peer.secondary_ipv6) or "-",
            )
        elif message.command == "PEER-INFO" and message.get("Action") == "List":
            await self._send_device_list(peer)
        elif message.command == "PEER-INFO" and message.get("Action") == "Client-Error":
            LOG.warning("Peer %s client error: %s", peer.peer_id, message.get("Detail") or "unspecified")
        elif message.command == "PEER-INFO" and message.get("Action") == "Overlay-Update":
            known = self.known_peers[(peer.network, peer.peer_id)]
            known.overlay_ipv4 = message.get("Overlay-IPv4") or ""
            known.overlay_ipv6 = message.get("Overlay-IPv6") or ""
            known.last_seen = int(time.time())
            self._persist(known)

            if peer.last_punch_peer:
                target = self.peers.get((peer.network, peer.last_punch_peer))
                if target is not None:
                    pair = self._pair_key(peer, target)
                    self._active_direct_sessions[pair] = (self._pair_sessions(peer, target), time.monotonic())

            LOG.info(
                "Peer %s overlay updated: IPv4=%s IPv6=%s",
                peer.peer_id,
                known.overlay_ipv4 or "-",
                known.overlay_ipv6 or "-",
            )
        elif message.command == "PEER-INFO" and message.get("Action") == "Rename":
            display_name = message.get("Device-Name") or ""
            if not self._valid_display_name(display_name):
                await self.send(peer.writer, "ERROR", Reason="invalid device name")
                return
            peer.display_name = display_name
            known = self.known_peers[(peer.network, peer.peer_id)]
            known.display_name = display_name
            known.last_seen = int(time.time())
            self._persist(known)
            await self.send(peer.writer, "PEER-INFO", Action="Rename-OK", **{"Device-Name": display_name})
            LOG.info("Peer %s renamed to %s", peer.peer_id, display_name)
        elif message.command in {"PING", "KEEPALIVE"}:
            t2_ms = int(time.time() * 1000)
            t1 = message.get("T1")
            if t1:
                await self.send(
                    peer.writer,
                    "PONG",
                    T1=t1,
                    T2=str(t2_ms),
                    T3=str(int(time.time() * 1000)),
                )
            else:
                await self.send(peer.writer, "PONG")
        elif message.command == "PONG":
            # PONG is the expected answer to the coordinator's own idle
            # liveness probe.  Treating it as an unknown command made every
            # healthy idle peer receive an ERROR after proving it was alive.
            pass
        elif message.command == "PUNCH-READY":
            target_id = message.get("Peer-ID") or ""
            async with self._punch_lock:
                peer.ready_for.add(target_id)
                target = self.peers.get((peer.network, target_id))
                if not peer.registered or target is None or not target.registered:
                    await self.send(peer.writer, "ERROR", Reason="requested peer is unavailable")
                    return
                if not self._peer_ports_ready(peer) or not self._peer_ports_ready(target):
                    peer.ready_for.discard(target_id)
                    target.ready_for.discard(peer.peer_id)
                    LOG.info(
                        "Waiting for full port pool registration before punch between %s (v4=%d v6=%d) and %s (v4=%d v6=%d)",
                        peer.peer_id, len(peer.ipv4_port_pool), len(peer.ipv6_port_pool),
                        target.peer_id, len(target.ipv4_port_pool), len(target.ipv6_port_pool),
                    )
                    return
                if peer.peer_id not in target.ready_for:
                    await self.send(target.writer, "PEER-INFO", **{
                        "Peer-ID": peer.peer_id,
                        "Action": "Punch-Request",
                    })
                if peer.peer_id in target.ready_for:
                    await self._punch_go(peer, target)
        elif message.command == "PUNCH-SUCCESS":
            target_id = message.get("Peer-ID") or peer.last_punch_peer or ""
            async with self._punch_lock:
                peer_key = (peer.network, peer.peer_id)
                self._punch_busy_until.pop(peer_key, None)
                if target_id:
                    target_key = (peer.network, target_id)
                    self._punch_busy_until.pop(target_key, None)
                    target = self.peers.get(target_key)
                    if target is not None:
                        pair = self._pair_key(peer, target)
                        self._active_direct_sessions[pair] = (self._pair_sessions(peer, target), time.monotonic())
                        self._last_local_punch.pop(pair, None)
                        self._pair_candidate_cursor.pop(pair, None)
                        failures_map = getattr(self, "_pair_punch_failures", None)
                        if failures_map is not None:
                            failures_map.pop(pair, None)
                    LOG.info(
                        "Punch succeeded between %s and %s; released busy lease",
                        peer.peer_id, target_id,
                    )
                    if target is not None and not target.writer.is_closing():
                        try:
                            await self.send(target.writer, "PUNCH-SUCCESS", **{"Peer-ID": peer.peer_id})
                        except (ConnectionError, OSError):
                            pass
                else:
                    LOG.info("Punch succeeded for %s; released busy lease", peer.peer_id)
                self._wake_deferred_punches(peer.network, peer.peer_id, target_id)
        elif message.command == "PUNCH-FAILED":
            target_id = message.get("Peer-ID") or peer.last_punch_peer or ""
            reason = (message.get("Reason") or "").strip()
            async with self._punch_lock:
                peer_key = (peer.network, peer.peer_id)
                target = self.peers.get((peer.network, target_id)) if target_id else None
                pair = self._pair_key(peer, target) if target is not None else None
                if target is not None and pair is not None:
                    started_at = self._last_pair_punch_at.get(("punch", pair))
                    peer_eff_ms = round((self._peer_effective_latency_ms(peer, "IPv4") or 0.0) * 2.0)
                    target_eff_ms = round((self._peer_effective_latency_ms(target, "IPv4") or 0.0) * 2.0)
                    max_c4_ms = max(peer_eff_ms, target_eff_ms)
                    has_edm_guesses = bool(
                        getattr(self, "_last_pair_family", {}).get(pair) == "IPv4"
                        and (self._edm_port_info(peer, "IPv4")[2] or self._edm_port_info(target, "IPv4")[2])
                    )
                    if started_at is not None:
                        floor_s = 4.5 if has_edm_guesses else 3.5
                        cap_s = 7.0 if has_edm_guesses else 6.0
                        min_wait = min(cap_s, max(floor_s, (max_c4_ms / 1000.0) + (2.0 if has_edm_guesses else 1.5)))
                        elapsed = time.monotonic() - started_at
                        if elapsed < min_wait:
                            LOG.info(
                                "Ignoring early PUNCH-FAILED from %s for %s (elapsed=%.2fs < min_wait=%.2fs, eff=%dms)",
                                peer.peer_id, target_id, elapsed, min_wait, max_c4_ms,
                            )
                            return
                backoff_s = 0.0
                if pair is not None:
                    failures_map = getattr(self, "_pair_punch_failures", None)
                    if failures_map is None:
                        failures_map = {}
                        self._pair_punch_failures = failures_map
                    failures = failures_map.get(pair, 0) + 1
                    failures_map[pair] = failures
                    backoff_s = min(8.0, 1.0 * max(0, failures - 1)) if getattr(self, "_last_pair_family", {}).get(pair) == "IPv4" else 0.0
                if backoff_s > 0.0:
                    cooldown_until = time.monotonic() + backoff_s
                    self._punch_busy_until[peer_key] = cooldown_until
                    if target_id:
                        self._punch_busy_until[(peer.network, target_id)] = cooldown_until
                else:
                    self._punch_busy_until.pop(peer_key, None)
                    if target_id:
                        self._punch_busy_until.pop((peer.network, target_id), None)
                if target_id:
                    LOG.info(
                        "Punch failed between %s and %s (%s); released busy lease (backoff=%.1fs)",
                        peer.peer_id, target_id, reason or "no reason", backoff_s,
                    )
                    if (
                        target is not None
                        and not target.writer.is_closing()
                        and (target.declared_ipv4 or target.declared_ipv6)
                        and target.last_punch_peer == peer.peer_id
                    ):
                        forward_fields = {"Peer-ID": peer.peer_id}
                        if reason:
                            forward_fields["Reason"] = reason
                        try:
                            await self.send(target.writer, "PUNCH-FAILED", **forward_fields)
                        except (ConnectionError, OSError):
                            pass
                else:
                    LOG.info(
                        "Punch failed for %s (%s); released busy lease",
                        peer.peer_id, reason or "no reason",
                    )
                if backoff_s <= 0.0:
                    self._wake_deferred_punches(peer.network, peer.peer_id, target_id)
        elif message.command == "CONNECTION-DIED!!":
            target_id = (message.get("Peer-ID") or peer.last_punch_peer or "").strip()
            reason = (message.get("Reason") or "").strip()
            async with self._punch_lock:
                peer_key = (peer.network, peer.peer_id)
                self._punch_busy_until.pop(peer_key, None)
                if target_id:
                    target_key = (peer.network, target_id)
                    self._punch_busy_until.pop(target_key, None)
                    target = self.peers.get(target_key)
                    if target is not None:
                        pair = self._pair_key(peer, target)
                        self._active_direct_sessions.pop(pair, None)
                        self._last_local_punch.pop(pair, None)
                        failures_map = getattr(self, "_pair_punch_failures", None)
                        if failures_map is not None:
                            failures_map.pop(pair, None)
                        forward_fields = {"Peer-ID": peer.peer_id}
                        if reason:
                            forward_fields["Reason"] = reason
                        if not target.writer.is_closing():
                            try:
                                await self.send(target.writer, "CONNECTION-DIED!!", **forward_fields)
                            except (ConnectionError, OSError):
                                pass
                    LOG.info(
                        "CONNECTION-DIED!! from %s for %s (%s); cleared active session and notified peer",
                        peer.peer_id, target_id, reason or "no reason",
                    )
                else:
                    LOG.info("CONNECTION-DIED!! from %s (%s)", peer.peer_id, reason or "no reason")
                self._wake_deferred_punches(peer.network, peer.peer_id, target_id)
        elif message.command == "BYE!":
            LOG.info("Peer %s (%s) sent BYE!; sending BYE-ACK and closing with RST", peer.peer_id, peer.network)
            try:
                await self.send(peer.writer, "BYE-ACK")
            except ConnectionError:
                pass
            _close_with_reset(peer.writer)
        elif message.command == "BYE-ACK":
            ev = self._bye_ack_events.pop(peer.writer, None)
            if ev is not None:
                ev.set()
        elif message.command == "DISCONNECT":
            _close_with_reset(peer.writer)
        else:
            await self.send(peer.writer, "ERROR", Reason=f"unexpected command: {message.command}")

    async def _start_admin_listener(self) -> None:
        admin_socket = self.config.effective_admin_socket()
        admin_socket.parent.mkdir(parents=True, exist_ok=True)
        admin_socket.unlink(missing_ok=True)

        self.admin_server = await asyncio.start_unix_server(
            self._handle_admin_client,
            path=admin_socket,
        )
        admin_socket.chmod(0o660)
        LOG.info("Coordinator admin socket listening on %s", admin_socket)

    @staticmethod
    def _valid_display_name(value: str) -> bool:
        return 1 <= len(value) <= 64 and all(32 <= ord(char) <= 126 for char in value)

    async def _handle_admin_client(self, reader, writer) -> None:
        try:
            line = (
                await asyncio.wait_for(reader.readline(), timeout=5)
            ).decode("ascii").strip()

            parts = line.split()

            if parts == ["LIST"]:
                for known in sorted(self.known_peers.values(), key=lambda item: (item.network, item.peer_id)):
                    writer.write(("DEVICE\t" + "\t".join((
                        known.network, known.peer_id, known.display_name or known.peer_id,
                        "online" if known.online else "offline",
                        known.role, known.platform,
                        (known.ipv4 or "-") if known.online else "-",
                        (known.ipv6 or "-") if known.online else "-",
                        (known.overlay_ipv4 or "-") if known.online else "-",
                        (known.overlay_ipv6 or "-") if known.online else "-",
                        str(known.last_seen),
                    )) + "\n").encode("ascii"))
                writer.write(b"OK\n")
                await writer.drain()
                return
            if len(parts) == 2 and parts[0] == "DELETE-ID":
                matches = [key for key in self.known_peers if key[1] == parts[1]]
                if not matches:
                    writer.write(f"ERROR unknown peer-id {parts[1]}\n".encode("ascii"))
                    await writer.drain()
                    return
                if len(matches) > 1:
                    writer.write(b"ERROR peer-id exists in multiple networks; use DELETE <network> <peer-id>\n")
                    await writer.drain()
                    return
                network, peer_id = matches[0]
            elif len(parts) == 3 and parts[0] == "DELETE":
                _command, network, peer_id = parts
            else:
                writer.write(b"ERROR expected LIST, DELETE-ID <peer-id>, or DELETE <network> <peer-id>\n")
                await writer.drain()
                return

            if any(ord(char) > 127 for char in network + peer_id):
                writer.write(b"ERROR invalid network or peer-id\\n")
                await writer.drain()
                return

            if not await self._delete_client_direct(network, peer_id):
                writer.write(f"ERROR unknown peer-id {peer_id} in {network}\n".encode("ascii"))
                await writer.drain()
                return

            writer.write(
                f"OK deleted {peer_id} from {network}\\n".encode("ascii")
            )
            await writer.drain()

        except (TimeoutError, UnicodeError, ConnectionError):
            pass
        finally:
            writer.close()
            await writer.wait_closed()

    async def _delete_client_direct(
        self,
        network: str,
        target_id: str,
    ) -> bool:
        if not target_id:
            raise ValueError("invalid client deletion target")

        key = (network, target_id)
        target = self.peers.pop(key, None)
        existed = key in self.known_peers

        if target is not None:
            try:
                await self.send(
                    target.writer,
                    "DISCONNECT",
                    Reason="deleted by coordinator administrator",
                )
            except ConnectionError:
                pass
            finally:
                _close_with_reset(target.writer)

        self.known_peers.pop(key, None)
        deleted = self.store.delete(network, target_id)

        LOG.info(
            "Coordinator administrator deleted peer %s from %s",
            target_id,
            network,
        )
        for (peer_network, _), peer in list(self.peers.items()):
            if peer_network != network:
                continue
            try:
                await self.send(peer.writer, "PEER-INFO", Action="Removed", **{"Peer-ID": target_id})
            except ConnectionError:
                pass
        return existed or deleted

    async def _send_device_list(self, peer: RegisteredPeer) -> None:
        devices = sorted(
            (known for known in self.known_peers.values() if known.network == peer.network),
            key=lambda known: (not known.online, (known.display_name or known.peer_id).casefold(), known.peer_id),
        )
        snapshot: list[bytes] = []
        for known in devices:
            online = known.online
            registered = self.peers.get((peer.network, known.peer_id))
            listen_port = str(registered.listen_port if registered else 7444)
            ipv4_p = ""
            ipv6_p = ""
            if registered and online:
                try:
                    obs_ver = ipaddress.ip_address(registered.observed_address.split("%", 1)[0]).version
                except ValueError:
                    obs_ver = 0
                ipv4_val = registered.mapped_ipv4_port or (registered.observed_port if obs_ver == 4 else registered.listen_port)
                ipv6_val = registered.mapped_ipv6_port or (registered.observed_port if obs_ver == 6 else registered.listen_port)
                ipv4_p = str(ipv4_val) if ipv4_val else ""
                ipv6_p = str(ipv6_val) if ipv6_val else ""
            snapshot.append(ControlMessage("PEER-INFO", {
                "Action": "Device",
                "Peer-ID": known.peer_id,
                "Device-Name": known.display_name or known.peer_id,
                "Online": "yes" if online else "no",
                "Role": known.role,
                "Platform": known.platform,
                # Keep the last endpoint data persisted, but do not advertise
                # stale physical addresses as usable while a peer is offline.
                "IPv4": known.ipv4 if online else "",
                "IPv6": known.ipv6 if online else "",
                "IPv4-Port": ipv4_p,
                "IPv6-Port": ipv6_p,
                "Port": listen_port if online else "",
                "Overlay-IPv4": known.overlay_ipv4 if online else "",
                "Overlay-IPv6": known.overlay_ipv6 if online else "",
                "Last-Seen": str(known.last_seen),
            }).encode())
        snapshot.append(ControlMessage("PEER-INFO", {"Action": "List-End"}).encode())

        # Queue one immutable directory snapshot in a single event-loop turn.
        # The previous per-device await/drain sequence allowed unrelated
        # PING/PUNCH traffic to be inserted between Device and List-End, and a
        # failure in one of those intervening handlers could strand the client
        # in an unfinished list transaction.  A broken TCP connection may
        # still deliver a prefix (TCP cannot provide message transactions),
        # but the coordinator itself no longer emits a partial application
        # response or interleaves another TPCP command inside it.
        peer.writer.write(b"".join(snapshot))
        await peer.writer.drain()

    async def _punch_go(self, left: RegisteredPeer, right: RegisteredPeer) -> None:
        pair = self._pair_key(left, right)
        sessions = self._pair_sessions(left, right)
        now = time.monotonic()
        active_entry = self._active_direct_sessions.get(pair)
        if active_entry is not None:
            active_sessions, marked_at = active_entry
            if active_sessions == sessions and (now - marked_at) < 5.0:
                left.ready_for.discard(right.peer_id)
                right.ready_for.discard(left.peer_id)
                LOG.info(
                    "Ignoring duplicate punch for active direct pair %s and %s",
                    left.peer_id, right.peer_id,
                )
                return
            self._active_direct_sessions.pop(pair, None)
        left_key = (left.network, left.peer_id)
        right_key = (right.network, right.peer_id)
        left_busy = self._punch_busy_until.get(left_key, 0.0)
        right_busy = self._punch_busy_until.get(right_key, 0.0)
        if left_busy > now or right_busy > now:
            LOG.info(
                "Deferring punch between %s and %s because a peer is in another simultaneous-open window",
                left.peer_id, right.peer_id,
            )
            task = self._deferred_punch_tasks.get(pair)
            if task is None or task.done():
                delay = max(left_busy, right_busy) - now + 0.05
                self._deferred_punch_tasks[pair] = asyncio.create_task(
                    self._retry_deferred_punch(
                        pair, sessions, max(0.05, delay),
                    )
                )
            return
        # A shared GUA /64 is globally unambiguous even when the two control
        # sockets reached the coordinator through different address families.
        # Requiring identical observed control endpoints here incorrectly sent
        # same-LAN peers through their NAPT66 mappings, which may not hairpin.
        attempt_index = self._pair_candidate_cursor.get(pair, 0)
        local_ipv6_pair = self._resolve_local_ipv6_pair(left, right, attempt_index=attempt_index)
        local_ipv6_path = local_ipv6_pair is not None
        both_ipv6 = (
            is_usable_ipv6(left.declared_ipv6) and is_usable_ipv6(right.declared_ipv6)
        ) or local_ipv6_path
        family = "IPv6" if both_ipv6 else "IPv4"
        transport = "TCP6" if both_ipv6 else "TCP4"
        for current in (left, right):
            known = self.known_peers.get((current.network, current.peer_id))
            if known is not None:
                known.last_seen = int(time.time())
                self._persist(known)
        left_observed_version = ipaddress.ip_address(left.observed_address).version
        right_observed_version = ipaddress.ip_address(right.observed_address).version
        if both_ipv6:
            left_address = left.declared_ipv6 if is_usable_ipv6(left.declared_ipv6) else (left.observed_address if left_observed_version == 6 else None)
            right_address = right.declared_ipv6 if is_usable_ipv6(right.declared_ipv6) else (right.observed_address if right_observed_version == 6 else None)
        else:
            left_address = left.observed_address if left_observed_version == 4 else left.declared_ipv4
            right_address = right.observed_address if right_observed_version == 4 else right.declared_ipv4
        # Both families always use TCP hole punching. The mapped port discovered
        # from the direct local port is therefore preferred even for IPv6; a
        # globally reachable address does not select a non-punching fast path.
        if both_ipv6:
            left_port = left.mapped_ipv6_port or left.listen_port
            right_port = right.mapped_ipv6_port or right.listen_port
        else:
            left_port = left.mapped_ipv4_port or (left.observed_port if left_observed_version == 4 else left.listen_port)
            right_port = right.mapped_ipv4_port or (right.observed_port if right_observed_version == 4 else right.listen_port)
        if both_ipv6:
            local_left, local_right = local_ipv6_pair if local_ipv6_pair is not None else (None, None)
            local_candidates_available = local_ipv6_pair is not None
        else:
            local_ipv4_pair = self._resolve_local_ipv4_pair(left, right, attempt_index=attempt_index)
            if local_ipv4_pair is not None:
                local_left, local_right = local_ipv4_pair
                local_candidates_available = True
            else:
                local_left = left.local_ipv4
                local_right = right.local_ipv4
                local_candidates_available = False
        use_local_candidates = local_candidates_available
        if use_local_candidates:
            left_address = local_left
            right_address = local_right
            left_port = left.listen_port
            right_port = right.listen_port
            self._pair_candidate_cursor[pair] = attempt_index + 1
            LOG.info(
                "Using local TCP%s candidates for peers %s and %s (idx=%d: %s <-> %s)",
                6 if both_ipv6 else 4, left.peer_id, right.peer_id, attempt_index,
                left_address, right_address,
            )
        else:
            public_pair = (
                self._resolve_public_ipv6_pair(left, right, attempt_index=attempt_index)
                if both_ipv6
                else self._resolve_public_ipv4_pair(left, right, attempt_index=attempt_index)
            )
            if public_pair is not None:
                left_address, right_address = public_pair
                self._pair_candidate_cursor[pair] = attempt_index + 1
                LOG.info(
                    "Using public TCP%s candidates for peers %s and %s (idx=%d: %s <-> %s)",
                    6 if both_ipv6 else 4, left.peer_id, right.peer_id, attempt_index,
                    left_address, right_address,
                )
        if not left_address or not right_address or not left_port or not right_port:
            await self.send(left.writer, "ERROR", Reason="no endpoint for the required address family")
            await self.send(right.writer, "ERROR", Reason="no endpoint for the required address family")
            return
        traversal = "Simultaneous-Open"
        LOG.info(
            "Coordinating %s between %s and %s using %s",
            transport, left.peer_id, right.peer_id, traversal,
        )
        # Consume readiness before yielding to either socket write. Two peers
        # can send PUNCH-READY concurrently; leaving these flags set until
        # after both drains allowed a second handler to coordinate the same
        # pair in reverse and cancel the first simultaneous-open attempt.
        left.ready_for.discard(right.peer_id)
        right.ready_for.discard(left.peer_id)
        left.last_punch_peer = right.peer_id
        right.last_punch_peer = left.peer_id
        left_local_port, right_local_port, left_port, right_port = self._select_pool_ports(
            family,
            pair,
            left,
            right,
            left_port,
            right_port,
            use_local_candidates,
        )
        left_shift, right_shift = self._simultaneous_open_delays_ms(
            left, right, family=family, use_local_candidates=use_local_candidates,
        )
        now_ms = int(time.time() * 1000)
        fire_after_ms = max(600, max(left_shift, right_shift) + 200)
        left_start = str(now_ms + fire_after_ms + left_shift)
        right_start = str(now_ms + fire_after_ms + right_shift)
        left_policy = (left.ipv6_inbound_policy if family == "IPv6" else left.ipv4_inbound_policy) or "?"
        right_policy = (right.ipv6_inbound_policy if family == "IPv6" else right.ipv4_inbound_policy) or "?"
        left_lat = self._peer_effective_latency_ms(left, family)
        right_lat = self._peer_effective_latency_ms(right, family)
        LOG.info(
            "Punch sync %s (policy=%s, lat=%sms, lport=%s, rport=%s, c4=%s, rtt=%s, shift=+%sms) <-> %s (policy=%s, lat=%sms, lport=%s, rport=%s, c4=%s, rtt=%s, shift=+%sms) base=+%sms",
            left.peer_id,
            left_policy,
            round(left_lat) if left_lat is not None else "?",
            left_local_port,
            left_port,
            left.ipv4_connect_ms,
            round(self._peer_tcp_rtt_ms(left) or 0),
            left_shift,
            right.peer_id,
            right_policy,
            round(right_lat) if right_lat is not None else "?",
            right_local_port,
            right_port,
            right.ipv4_connect_ms,
            round(self._peer_tcp_rtt_ms(right) or 0),
            right_shift,
            fire_after_ms,
        )
        # A local TCP port can participate in only one opening four-tuple at a
        # time on Android.  Coordinating overlapping pairs made each device
        # serialize them in a different order, so matching SYN windows never
        # overlapped.  Lease both peers to this pair until the 12-second client
        # attempt (plus the coordinated start margin) has finished.
        lease_until = time.monotonic() + 13.0
        self._punch_busy_until[left_key] = lease_until
        self._punch_busy_until[right_key] = lease_until
        self._last_pair_punch_at[("punch", pair)] = time.monotonic()
        last_families = getattr(self, "_last_pair_family", None)
        if last_families is None:
            last_families = {}
            self._last_pair_family = last_families
        if last_families.get(pair) != family:
            # Switching families (e.g. IPv4/EDM -> IPv6/EIM) must never inherit
            # failure backoff from the previous family.
            failures_map = getattr(self, "_pair_punch_failures", None)
            if failures_map is not None:
                failures_map.pop(pair, None)
            last_families[pair] = family
        left_edm_info = ("LOCAL", 0, ()) if use_local_candidates else self._edm_port_info(left, family)
        right_edm_info = ("LOCAL", 0, ()) if use_local_candidates else self._edm_port_info(right, family)
        left_mapping, left_step, left_guesses = left_edm_info
        right_mapping, right_step, right_guesses = right_edm_info
        left_punch_fields = {
            "Peer-ID": right.peer_id, "Address": str(right_address),
            "Port": str(right_port), "Local-Port": str(left_local_port),
            "Family": family, "Start-Ms": left_start,
            "Start-After-Ms": str(max(200, fire_after_ms - 100 + left_shift)),
            "Traversal": traversal,
            "Path": "Local" if use_local_candidates else "Public",
            # Identifies the remote control-plane incarnation.  A peer can
            # reconnect from a new physical network while its previous TCP
            # data stream remains half-open on the other side.  Consumers use
            # this value to retire that stale owner without treating repeated
            # PUNCH-GO messages from the same session as replacements.
            "Peer-Session": repr(right.connected_at),
        }
        if not use_local_candidates:
            left_punch_fields["Mapping"] = right_mapping
            if right_step:
                left_punch_fields["Port-Step"] = str(right_step)
        if right_guesses:
            left_punch_fields["Port-Guesses"] = format_port_guesses(right_guesses)
        await self.send(left.writer, "PUNCH-GO", **left_punch_fields)
        right_punch_fields = {
            "Peer-ID": left.peer_id, "Address": str(left_address),
            "Port": str(left_port), "Local-Port": str(right_local_port),
            "Family": family, "Start-Ms": right_start,
            "Start-After-Ms": str(max(200, fire_after_ms - 100 + right_shift)),
            "Traversal": traversal,
            "Path": "Local" if use_local_candidates else "Public",
            "Peer-Session": repr(left.connected_at),
        }
        if not use_local_candidates:
            right_punch_fields["Mapping"] = left_mapping
            if left_step:
                right_punch_fields["Port-Step"] = str(left_step)
        if left_guesses:
            right_punch_fields["Port-Guesses"] = format_port_guesses(left_guesses)
        await self.send(right.writer, "PUNCH-GO", **right_punch_fields)

    @classmethod
    def _edm_port_guesses(cls, peer: RegisteredPeer, family: str) -> tuple[int, ...]:
        return cls._edm_port_info(peer, family)[2]

    @staticmethod
    def _edm_port_info(peer: RegisteredPeer, family: str) -> tuple[str, int, tuple[int, ...]]:
        """Return (mapping, step, guesses) for *peer*, distinguishing EIM / predictable EDM / unpredictable EDM."""
        mapping = (
            getattr(peer, "ipv6_mapping", "")
            if family == "IPv6"
            else getattr(peer, "ipv4_mapping", "")
        )
        pool = (
            getattr(peer, "ipv6_port_pool", ())
            if family == "IPv6"
            else getattr(peer, "ipv4_port_pool", ())
        )
        detected = mapping or classify_mapping(pool)
        samples = sorted(pub for _loc, pub in pool if 1 <= pub <= 65535)
        pool_mapping = classify_mapping(pool)
        # Skip EDM guesses for port-preserving EIM (e.g. LTE IPv6 7444->7444) or
        # when the pool has no predictable sequential step (e.g. notebook EIM).
        # Do NOT skip when the pool itself shows rewritten sequential ports
        # (e.g. Shopping Wi-Fi 5001..5005), because Address-Dependent Mapping (ADM)
        # looks like EIM against two ports on the SAME coordinator IP yet allocates
        # +1 ports for a different peer IP.
        if detected == "EIM" and pool_mapping != "EDM-PREDICTABLE":
            LOG.info(
                "Skipping EDM Port-Guesses for %s (%s): mapping=EIM pool_mapping=%s pool=%s",
                peer.peer_id, family, pool_mapping, pool,
            )
            return "EIM", 0, ()
        prediction = predict_ports(samples) if len(pool) >= 3 else None
        if prediction is not None:
            step = prediction.step
            explicit = (
                getattr(peer, "ipv6_port_guesses", ())
                if family == "IPv6"
                else getattr(peer, "ipv4_port_guesses", ())
            )
            guesses = explicit or prediction.guesses
            effective_label = "ADM-PREDICTABLE" if detected == "EIM" else "EDM-PREDICTABLE"
            LOG.info(
                "EDM check peer=%s family=%s mapping=%s predictable=yes step=%+d pool=%s guesses=%s",
                peer.peer_id, family, effective_label, step, pool, guesses,
            )
            return effective_label, step, guesses
        LOG.info(
            "EDM check peer=%s family=%s mapping=%s predictable=no step=0 pool=%s guesses=()",
            peer.peer_id, family, detected if detected != "UNKNOWN" else "EIM-OR-RANDOM", pool,
        )
        return detected if detected != "UNKNOWN" else "EIM-OR-RANDOM", 0, ()

    @staticmethod
    def _peer_ports_ready(peer: RegisteredPeer, *, expected: int = 8, grace_seconds: float = 15.0) -> bool:
        """Return True once the peer has registered its full port pool (or after grace timeout)."""
        if (time.monotonic() - getattr(peer, "connected_at", 0.0)) >= grace_seconds:
            return True
        needs_v6 = bool(getattr(peer, "local_ipv6", "") or getattr(peer, "ipv6_port_pool", ()))
        needs_v4 = bool(getattr(peer, "local_ipv4", "") or getattr(peer, "ipv4_port_pool", ()))
        if needs_v6 and len(peer.ipv6_port_pool) < expected:
            return False
        if needs_v4 and len(peer.ipv4_port_pool) < expected:
            return False
        return bool(peer.ipv6_port_pool or peer.ipv4_port_pool)

    @staticmethod
    def _parse_port_pool(raw: str | None) -> list[tuple[int, int]]:
        if not raw:
            return []
        pool: list[tuple[int, int]] = []
        for entry in raw.split(","):
            entry = entry.strip()
            if ":" not in entry:
                continue
            local_s, mapped_s = entry.split(":", 1)
            try:
                local_p = int(local_s)
                mapped_p = int(mapped_s)
            except ValueError:
                continue
            if 1 <= local_p <= 65535 and 1 <= mapped_p <= 65535:
                pool.append((local_p, mapped_p))
        return pool

    def _select_pool_ports(
        self,
        family: str,
        pair: tuple[str, str, str],
        left: RegisteredPeer,
        right: RegisteredPeer,
        default_left_pub: int,
        default_right_pub: int,
        use_local_candidates: bool,
    ) -> tuple[int, int, int, int]:
        left_def_local = left.listen_port or 7444
        right_def_local = right.listen_port or 7444
        raw_left_pool = left.ipv6_port_pool if family == "IPv6" else left.ipv4_port_pool
        raw_right_pool = right.ipv6_port_pool if family == "IPv6" else right.ipv4_port_pool
        if use_local_candidates:
            left_locals = sorted({lp for lp, _ in raw_left_pool if lp != 7444}) if len(raw_left_pool) > 1 else [p for p in range(left_def_local, left_def_local + 8) if p != 7444]
            right_locals = sorted({lp for lp, _ in raw_right_pool if lp != 7444}) if len(raw_right_pool) > 1 else [p for p in range(right_def_local, right_def_local + 8) if p != 7444]
            left_pool = [(lp, lp) for lp in left_locals] or [(left_def_local, left_def_local)]
            right_pool = [(lp, lp) for lp in right_locals] or [(right_def_local, right_def_local)]
        else:
            left_filtered = [(lp, ep) for lp, ep in raw_left_pool if lp != 7444]
            right_filtered = [(lp, ep) for lp, ep in raw_right_pool if lp != 7444]
            left_pool = left_filtered or raw_left_pool or [(left_def_local, default_left_pub)]
            right_pool = right_filtered or raw_right_pool or [(right_def_local, default_right_pub)]
        key = (family, pair)
        left_id = getattr(left, "peer_id", pair[1])
        right_id = getattr(right, "peer_id", pair[2])
        prev_choice = self._pool_cursor.get(key) or {}
        prev_left = prev_choice.get(left_id)
        prev_right = prev_choice.get(right_id)
        left_choices = [e for e in left_pool if e[0] != prev_left] if prev_left is not None and len(left_pool) > 1 else left_pool
        right_choices = [e for e in right_pool if e[0] != prev_right] if prev_right is not None and len(right_pool) > 1 else right_pool
        left_local, left_pub = secrets.choice(left_choices or left_pool)
        right_local, right_pub = secrets.choice(right_choices or right_pool)
        self._pool_cursor[key] = {left_id: left_local, right_id: right_local}
        return left_local, right_local, left_pub, right_pub

    @staticmethod
    def _peer_tcp_rtt_ms(peer: RegisteredPeer) -> float | None:
        tcp_info_opt = getattr(socket, "TCP_INFO", None)
        if tcp_info_opt is None:
            return None
        sock = peer.writer.get_extra_info("socket")
        if sock is None:
            return None
        try:
            info = sock.getsockopt(socket.IPPROTO_TCP, tcp_info_opt, 128)
        except OSError:
            return None
        if len(info) < 76:
            return None
        rtt_us = struct.unpack_from("I", info, 68)[0]
        return rtt_us / 1000.0 if rtt_us > 0 else None

    @classmethod
    def _peer_new_flow_extra_ms(cls, peer: RegisteredPeer) -> int:
        if peer.ipv4_connect_ms is None:
            return 0
        ctrl_rtt = cls._peer_tcp_rtt_ms(peer)
        if ctrl_rtt is None:
            return 0
        # Ignore TCP SYN retransmission spikes (e.g. 3179ms when RTT is 159ms);
        # shifting the remote peer by +1200ms breaks Simultaneous-Open timing on IPv4.
        if peer.ipv4_connect_ms > max(1200, round(ctrl_rtt) * 4):
            return 0
        extra = peer.ipv4_connect_ms - round(ctrl_rtt)
        return min(400, extra) if extra > 40 else 0

    def _schedule_inbound_probes(self, peer: RegisteredPeer) -> None:
        """Probe peer's mapped port (preferring local 7444) with an unsolicited SYN to detect DROP vs RST vs OPEN."""
        tasks = getattr(self, "_inbound_probe_tasks", None)
        if tasks is None:
            tasks = set()
            self._inbound_probe_tasks = tasks
        for family in ("IPv4", "IPv6"):
            ip = peer.declared_ipv6 if family == "IPv6" else peer.declared_ipv4
            if not ip:
                continue
            try:
                parsed = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if family == "IPv4":
                if not parsed.is_global or parsed in ipaddress.IPv4Network("192.0.0.0/29"):
                    continue
                pool = peer.ipv4_port_pool
                mapped_port = peer.mapped_ipv4_port
                prev_target = peer.ipv4_inbound_probed_target
            else:
                if not parsed.is_global:
                    continue
                pool = peer.ipv6_port_pool
                mapped_port = peer.mapped_ipv6_port
                prev_target = peer.ipv6_inbound_probed_target
            local_port, port = self._select_probe_port(pool, mapped_port)
            if not (1 <= port <= 65535):
                continue
            target = (str(parsed), int(port))
            if target == prev_target:
                continue
            if family == "IPv4":
                peer.ipv4_inbound_probed_target = target
            else:
                peer.ipv6_inbound_probed_target = target
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                continue
            task = loop.create_task(
                self._probe_inbound_policy(
                    peer,
                    family,
                    target[0],
                    target[1],
                    local_port=int(local_port),
                )
            )
            tasks.add(task)
            task.add_done_callback(tasks.discard)

    @staticmethod
    def _select_probe_port(pool: list[tuple[int, int]], mapped_port: int | None) -> tuple[int, int]:
        for local_port, ext_port in pool:
            if local_port != 7444 and 1 <= local_port <= 65535 and 1 <= ext_port <= 65535:
                return (int(local_port), int(ext_port))
        for local_port, ext_port in pool:
            if 1 <= local_port <= 65535 and 1 <= ext_port <= 65535:
                return (int(local_port), int(ext_port))
        if mapped_port and 1 <= mapped_port <= 65535:
            return (0, int(mapped_port))
        return (0, 0)

    async def _probe_inbound_policy(
        self,
        peer: RegisteredPeer,
        family: str,
        address: str,
        port: int,
        timeout: float = 3.0,
        local_port: int = 0,
    ) -> str:
        """Ask peer to open a probe socket, send an unsolicited TCP SYN, and classify DROP / RST / OPEN."""
        probe_port = local_port if 1 <= local_port <= 65535 else port
        try:
            await self.send(peer.writer, "START-COORDINATOR-PROBE-SOCK", Family=family, Port=str(probe_port))
            await asyncio.sleep(0.25)
        except Exception:
            pass
        started = time.monotonic()
        policy = ""
        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(address, port),
                timeout=timeout,
            )
            writer.write(ControlMessage("COORDINATOR-PROBE-TEST", {}).encode())
            await writer.drain()
            reply = await asyncio.wait_for(read_control(reader), timeout=3.0)
            policy = "OPEN" if reply.command == "COORDINATOR-PROBE-OK" else ""
        except ConnectionRefusedError:
            policy = "RST"
        except (asyncio.TimeoutError, TimeoutError):
            policy = "DROP"
        except OSError:
            policy = ""
        finally:
            if writer is not None:
                writer.close()
                try:
                    await asyncio.wait_for(writer.wait_closed(), timeout=0.3)
                except Exception:
                    pass
            try:
                await self.send(peer.writer, "CLOSE-COORDINATOR-PROBE-SOCK", Family=family, Port=str(probe_port))
            except Exception:
                pass
        elapsed_ms = max(1, round((time.monotonic() - started) * 1000))
        current = self.peers.get((peer.network, peer.peer_id))
        target = (address, port)
        if current is peer:
            if family == "IPv4" and peer.ipv4_inbound_probed_target == target:
                peer.ipv4_inbound_policy = policy
                peer.ipv4_inbound_probe_ms = elapsed_ms
            elif family == "IPv6" and peer.ipv6_inbound_probed_target == target:
                peer.ipv6_inbound_policy = policy
                peer.ipv6_inbound_probe_ms = elapsed_ms
        LOG.info(
            "Inbound SYN probe peer=%s family=%s target=%s:%d (local=%d) policy=%s elapsed=%dms",
            peer.peer_id, family, address, port, probe_port, policy or "UNKNOWN", elapsed_ms,
        )
        return policy

    @classmethod
    def _peer_effective_latency_ms(cls, peer: RegisteredPeer, family: str) -> float | None:
        """Estimate one-way latency (ms) to the coordinator, including IPv4 new-flow cost."""
        ctrl_rtt = cls._peer_tcp_rtt_ms(peer)
        one_way_rtt = (ctrl_rtt / 2.0) if ctrl_rtt is not None else None
        if family == "IPv4" and peer.ipv4_connect_ms is not None:
            # Ignore TCP SYN retransmission spikes (e.g. 3179ms when RTT is 159ms).
            if ctrl_rtt is None or peer.ipv4_connect_ms <= max(1200, round(ctrl_rtt) * 4):
                one_way_c4 = peer.ipv4_connect_ms / 2.0
                return max(one_way_rtt, one_way_c4) if one_way_rtt is not None else one_way_c4
        return one_way_rtt

    @classmethod
    def _simultaneous_open_delays_ms(
        cls,
        left: RegisteredPeer,
        right: RegisteredPeer,
        *,
        family: str = "IPv4",
        use_local_candidates: bool = False,
    ) -> tuple[int, int]:
        """Return (left_shift_ms, right_shift_ms) relative to base start time.

        Uses coordinator-measured unsolicited-SYN policy (OPEN / DROP / RST) and
        one-way latency so that:
        1. Against an OPEN peer, the non-OPEN peer initiates first (clean handshake).
        2. Between RST and DROP peers, the RST peer opens its outbound NAT entry
           first; any early SYN hitting DROP is silently dropped without poisoning.
        3. Between symmetric peers (e.g. RST/RST or DROP/DROP), the faster peer
           waits by the latency difference so both SYNs arrive simultaneously.
        """
        if use_local_candidates:
            return (0, 0)

        left_policy = (
            getattr(left, "ipv6_inbound_policy", "")
            if family == "IPv6"
            else getattr(left, "ipv4_inbound_policy", "")
        )
        right_policy = (
            getattr(right, "ipv6_inbound_policy", "")
            if family == "IPv6"
            else getattr(right, "ipv4_inbound_policy", "")
        )
        left_lat = cls._peer_effective_latency_ms(left, family)
        right_lat = cls._peer_effective_latency_ms(right, family)

        # 1. OPEN vs non-OPEN: non-OPEN initiates first.
        if (left_policy == "OPEN") != (right_policy == "OPEN"):
            if left_policy == "OPEN":
                return (250, 0)
            return (0, 250)

        # 2. RST vs DROP: RST peer opens its outbound pinhole first.
        if {left_policy, right_policy} == {"RST", "DROP"}:
            rst_lat = left_lat if left_policy == "RST" else right_lat
            drop_lat = right_lat if left_policy == "RST" else left_lat
            delta = round(rst_lat - drop_lat) if (rst_lat is not None and drop_lat is not None) else 0
            stagger = min(450, max(150, 250 + delta))
            return (0, stagger) if left_policy == "RST" else (stagger, 0)

        # 3. Symmetric (or unknown): delay the faster peer so SYNs meet in flight.
        if left_lat is not None and right_lat is not None and abs(left_lat - right_lat) > 15.0:
            diff = min(300, round(abs(left_lat - right_lat)))
            return (diff, 0) if left_lat < right_lat else (0, diff)

        # 4. Fallback tie-breaker when policies and latencies are unavailable/equal.
        left_is_server = left.role.strip().lower() == "server"
        right_is_server = right.role.strip().lower() == "server"
        if left_is_server != right_is_server:
            return (0, 200) if left_is_server else (200, 0)

        left_is_android = left.platform.strip().lower() == "android"
        right_is_android = right.platform.strip().lower() == "android"
        if left_is_android != right_is_android:
            return (200, 0) if left_is_android else (0, 200)

        return (0, 200) if left.peer_id <= right.peer_id else (200, 0)

    async def _retry_deferred_punch(
        self,
        pair: tuple[str, str, str],
        sessions: tuple[float, float],
        delay: float,
    ) -> None:
        """Retry a ready pair after another simultaneous-open window ends."""
        task = asyncio.current_task()
        try:
            await asyncio.sleep(delay)
            async with self._punch_lock:
                network, left_id, right_id = pair
                left = self.peers.get((network, left_id))
                right = self.peers.get((network, right_id))
                if left is None or right is None:
                    return
                if self._pair_sessions(left, right) != sessions:
                    return
                if right.peer_id not in left.ready_for or left.peer_id not in right.ready_for:
                    return
                # Remove this task before retrying so _punch_go can schedule a
                # replacement if a different peer extended either lease.
                if self._deferred_punch_tasks.get(pair) is task:
                    self._deferred_punch_tasks.pop(pair, None)
                LOG.info(
                    "Retrying deferred punch between %s and %s after busy window",
                    left.peer_id, right.peer_id,
                )
                await self._punch_go(left, right)
        finally:
            if self._deferred_punch_tasks.get(pair) is task:
                self._deferred_punch_tasks.pop(pair, None)

    def _wake_deferred_punches(self, network: str, *peer_ids: str) -> None:
        """Wake up sleeping deferred punch tasks whose peers are no longer busy."""
        valid_ids = {pid for pid in peer_ids if pid}
        if not valid_ids:
            return
        now = time.monotonic()
        for pair, task in list(self._deferred_punch_tasks.items()):
            net, p1, p2 = pair
            if net != network:
                continue
            if p1 not in valid_ids and p2 not in valid_ids:
                continue
            k1 = (net, p1)
            k2 = (net, p2)
            left = self.peers.get(k1)
            right = self.peers.get(k2)
            if left is None or right is None:
                continue
            if right.peer_id not in left.ready_for or left.peer_id not in right.ready_for:
                continue
            left_busy = self._punch_busy_until.get(k1, 0.0)
            right_busy = self._punch_busy_until.get(k2, 0.0)
            remaining = max(left_busy, right_busy) - now
            delay = 0.25 if remaining <= 0 else remaining + 0.25
            sessions = self._pair_sessions(left, right)
            task.cancel()
            LOG.info(
                "Rescheduling deferred punch between %s and %s in %.2fs after busy lease release",
                left.peer_id, right.peer_id, delay,
            )
            self._deferred_punch_tasks[pair] = asyncio.create_task(
                self._retry_deferred_punch(pair, sessions, delay)
            )

    @staticmethod
    def _pair_key(left: RegisteredPeer, right: RegisteredPeer) -> tuple[str, str, str]:
        first, second = sorted((left.peer_id, right.peer_id))
        return left.network, first, second

    @staticmethod
    def _pair_sessions(left: RegisteredPeer, right: RegisteredPeer) -> tuple[float, float]:
        sessions = {
            left.peer_id: left.connected_at,
            right.peer_id: right.connected_at,
        }
        first, second = sorted(sessions)
        return sessions[first], sessions[second]

    @staticmethod
    def _same_local_network(left: str | None, right: str | None, version: int) -> bool:
        if not left or not right:
            return False
        try:
            left_address = ipaddress.ip_address(left.split("%", 1)[0])
            right_address = ipaddress.ip_address(right.split("%", 1)[0])
        except ValueError:
            return False
        if left_address.version != version or right_address.version != version:
            return False
        prefix = 64 if version == 6 else 16
        return ipaddress.ip_network(f"{left_address}/{prefix}", strict=False) == ipaddress.ip_network(
            f"{right_address}/{prefix}", strict=False,
        )

    @classmethod
    def _local_ipv6_candidates(
        cls,
        left: RegisteredPeer,
        right: RegisteredPeer,
    ) -> list[tuple[str, str]]:
        """Return matching local IPv6 candidate pairs, preferring primary first."""
        left_prims: list[str] = []
        for cand in (left.local_ipv6, getattr(left, "declared_ipv6", None)):
            if is_usable_ipv6(cand) and cand not in left_prims:
                left_prims.append(cand)
        right_prims: list[str] = []
        for cand in (right.local_ipv6, getattr(right, "declared_ipv6", None)):
            if is_usable_ipv6(cand) and cand not in right_prims:
                right_prims.append(cand)
        left_sec = [a for a in getattr(left, "secondary_ipv6", ()) if is_usable_ipv6(a)]
        right_sec = [a for a in getattr(right, "secondary_ipv6", ()) if is_usable_ipv6(a)]
        candidates: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for l_group, r_group in (
            (left_prims, right_prims),
            (left_prims, right_sec),
            (left_sec, right_prims),
            (left_sec, right_sec),
        ):
            for la in l_group:
                for ra in r_group:
                    pair = (la, ra)
                    if pair not in seen and cls._same_local_network(la, ra, 6):
                        seen.add(pair)
                        candidates.append(pair)
        return candidates

    @classmethod
    def _resolve_local_ipv6_pair(
        cls,
        left: RegisteredPeer,
        right: RegisteredPeer,
        attempt_index: int = 0,
    ) -> tuple[str, str] | None:
        """Pick matching local IPv6 addresses, preferring primary first and rotating on failure."""
        candidates = cls._local_ipv6_candidates(left, right)
        if not candidates:
            return None
        return candidates[attempt_index % len(candidates)]

    @classmethod
    def _local_ipv4_candidates(
        cls,
        left: RegisteredPeer,
        right: RegisteredPeer,
    ) -> list[tuple[str, str]]:
        """Return matching local IPv4 candidate pairs, preferring primary first."""
        left_prim = left.local_ipv4
        right_prim = right.local_ipv4
        left_prefix = left.local_ipv4_prefix
        right_prefix = right.local_ipv4_prefix
        left_prims = [left_prim] if left_prim else []
        right_prims = [right_prim] if right_prim else []
        left_sec = list(getattr(left, "secondary_ipv4", ()))
        right_sec = list(getattr(right, "secondary_ipv4", ()))
        candidates: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for l_group, r_group in (
            (left_prims, right_prims),
            (left_prims, right_sec),
            (left_sec, right_prims),
            (left_sec, right_sec),
        ):
            for la in l_group:
                for ra in r_group:
                    pair = (la, ra)
                    if pair not in seen and cls._can_use_local_candidates(la, left_prefix, ra, right_prefix, 4):
                        seen.add(pair)
                        candidates.append(pair)
        return candidates

    @classmethod
    def _resolve_local_ipv4_pair(
        cls,
        left: RegisteredPeer,
        right: RegisteredPeer,
        attempt_index: int = 0,
    ) -> tuple[str, str] | None:
        """Pick matching local IPv4 addresses, preferring primary first and rotating on failure."""
        candidates = cls._local_ipv4_candidates(left, right)
        if not candidates:
            return None
        return candidates[attempt_index % len(candidates)]

    @classmethod
    def _public_ipv6_candidates(
        cls,
        left: RegisteredPeer,
        right: RegisteredPeer,
    ) -> list[tuple[str, str]]:
        """Return public IPv6 candidate pairs, preferring primary first."""
        def _peer_groups(p: RegisteredPeer) -> tuple[list[str], list[str]]:
            prims: list[str] = []
            for cand in (getattr(p, "declared_ipv6", None), getattr(p, "observed_address", None)):
                if is_usable_ipv6(cand) and cand not in prims:
                    prims.append(cand)
            sec = [a for a in getattr(p, "secondary_ipv6", ()) if is_usable_ipv6(a) and a not in prims]
            return prims, sec

        left_prims, left_sec = _peer_groups(left)
        right_prims, right_sec = _peer_groups(right)
        candidates: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for l_group, r_group in (
            (left_prims, right_prims),
            (left_prims, right_sec),
            (left_sec, right_prims),
            (left_sec, right_sec),
        ):
            for la in l_group:
                for ra in r_group:
                    pair = (la, ra)
                    if pair not in seen:
                        seen.add(pair)
                        candidates.append(pair)
        return candidates

    @classmethod
    def _resolve_public_ipv6_pair(
        cls,
        left: RegisteredPeer,
        right: RegisteredPeer,
        attempt_index: int = 0,
    ) -> tuple[str, str] | None:
        candidates = cls._public_ipv6_candidates(left, right)
        if not candidates:
            return None
        return candidates[attempt_index % len(candidates)]

    @classmethod
    def _public_ipv4_candidates(
        cls,
        left: RegisteredPeer,
        right: RegisteredPeer,
    ) -> list[tuple[str, str]]:
        """Return public IPv4 candidate pairs, preferring primary first."""
        def _is_v4(addr: str | None) -> bool:
            if not addr:
                return False
            try:
                parsed = ipaddress.IPv4Address(addr)
            except ipaddress.AddressValueError:
                return False
            return parsed.is_global

        def _peer_groups(p: RegisteredPeer) -> tuple[list[str], list[str]]:
            prims: list[str] = []
            for cand in (getattr(p, "observed_address", None), getattr(p, "declared_ipv4", None)):
                if _is_v4(cand) and cand not in prims:
                    prims.append(cand)
            sec = [a for a in getattr(p, "secondary_ipv4", ()) if _is_v4(a) and a not in prims]
            return prims, sec

        left_prims, left_sec = _peer_groups(left)
        right_prims, right_sec = _peer_groups(right)
        candidates: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for l_group, r_group in (
            (left_prims, right_prims),
            (left_prims, right_sec),
            (left_sec, right_prims),
            (left_sec, right_sec),
        ):
            for la in l_group:
                for ra in r_group:
                    pair = (la, ra)
                    if pair not in seen:
                        seen.add(pair)
                        candidates.append(pair)
        return candidates

    @classmethod
    def _resolve_public_ipv4_pair(
        cls,
        left: RegisteredPeer,
        right: RegisteredPeer,
        attempt_index: int = 0,
    ) -> tuple[str, str] | None:
        candidates = cls._public_ipv4_candidates(left, right)
        if not candidates:
            return None
        return candidates[attempt_index % len(candidates)]

    @classmethod
    def _can_use_local_candidates(
        cls,
        left: str | None,
        left_prefix: int | None,
        right: str | None,
        right_prefix: int | None,
        version: int,
    ) -> bool:
        if version == 6:
            return (
                is_usable_ipv6(left)
                and is_usable_ipv6(right)
                and cls._same_local_network(left, right, version)
            )
        if not left or not right or left_prefix is None or right_prefix is None:
            return False
        try:
            left_address = ipaddress.IPv4Address(left)
            right_address = ipaddress.IPv4Address(right)
            left_network = ipaddress.IPv4Network((left_address, left_prefix), strict=False)
            right_network = ipaddress.IPv4Network((right_address, right_prefix), strict=False)
        except (ipaddress.AddressValueError, ipaddress.NetmaskValueError):
            return False
        # Both peers must report the exact same IPv4 subnet and prefix length.
        # A /16 peer and a /24 peer are on different networks even if their
        # octets overlap, so they must use the public path.
        return left_network == right_network

    @staticmethod
    def _parse_ipv4_prefix(value: str | None) -> int | None:
        try:
            prefix = int(value or "")
        except ValueError:
            return None
        return prefix if 0 <= prefix <= 32 else None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run the TCPeer control-plane coordinator")
    parser.add_argument("--config", default="/etc/tcppeer/coordinator.toml")
    return parser


def main() -> None:
    args = build_parser().parse_args()
    try:
        config = CoordinatorConfig.from_file(args.config)
    except (OSError, ConfigurationError) as exc:
        raise SystemExit(f"Configuration error: {exc}") from exc
    logging.basicConfig(level=config.log_level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        asyncio.run(Coordinator(config).serve_forever())
    except KeyboardInterrupt:
        LOG.info("Coordinator stopped")


if __name__ == "__main__":
    main()
