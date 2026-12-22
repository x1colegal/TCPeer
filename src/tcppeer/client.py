"""TCPeer Linux client using the shared direct TCP mesh implementation."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import ipaddress
import logging
import signal
import socket
import subprocess
import sys
from collections import deque
from pathlib import Path

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tcppeer.address_negotiation import (
    Ipv4AddressAssignment,
    Ipv6AddressAssignment,
    PeerAddressAssignment,
    combine_tpap_assignments,
    encode_addr_req,
    encode_get_addr,
    merge_tpap_ipv4,
    merge_tpap_ipv6,
    parse_tpap_reply_ipv4,
    parse_tpap_reply_ipv6,
)
from tcppeer.config import ClientConfig, ConfigurationError
from tcppeer.dns import discover_upstream_dns
from tcppeer.exit_node import HostIpv6Isolation
from tcppeer.protocol import ControlMessage, ProtocolError, read_data
from tcppeer.server import (
    Server,
    configure_tcp_socket_buffer_limits,
    discover_direct_ipv4,
    discover_direct_ipv6,
    public_address,
)
from tcppeer.state import StateStore
from tcppeer.transport import set_ipv6_prefer_public
from tcppeer.tun import TunDevice

LOG = logging.getLogger("tcppeer.client")


class Client(Server):
    """A non-routing Linux peer; coordinator stays control-only and peers stay direct."""

    def __init__(self, config: ClientConfig):
        self.config = config
        self.store = StateStore(config.state_db)
        self.store.reset_direct_connections()
        if not self.store.metadata("device_name"):
            automatic_name = socket.gethostname().strip()[:64]
            if automatic_name and all(32 <= ord(char) <= 126 for char in automatic_name):
                self.store.set_metadata("device_name", automatic_name)
        self.dns = discover_upstream_dns({config.tun_name})
        self.tun = TunDevice(config.tun_name, config.mtu)
        self.host_isolation = HostIpv6Isolation(config.tun_name)
        self.direct_writers = {}
        self._overlay_peer_index = {}
        self._load_overlay_peer_index()
        self._peer_send_queues = {}
        self._peer_send_tasks = {}
        self._tun_receive_queue = asyncio.Queue(maxsize=4096)
        self._tasks = set()
        self._coord_clock_samples: deque[tuple[int, int]] = deque(maxlen=8)
        self._coord_clock_offset_ms: int | None = None
        self._ipv4_connect_ms: int | None = None
        self._active_direct_ports: dict[socket.AddressFamily, int] = {
            socket.AF_INET: config.direct_port,
            socket.AF_INET6: config.direct_port,
        }
        self._preferred_port_offsets: dict[socket.AddressFamily, int] = {
            socket.AF_INET: 0,
            socket.AF_INET6: 0,
        }
        self._family_listeners: dict[socket.AddressFamily, asyncio.AbstractServer] = {}
        self._port_rotate_lock = asyncio.Lock()
        self._last_port_rotate_at: dict[socket.AddressFamily, float] = {}
        self._listeners = []
        self._direct_bind_ipv4 = config.direct_ipv4 or discover_direct_ipv4({config.tun_name})
        self._direct_bind_ipv6 = config.direct_ipv6 or discover_direct_ipv6({config.tun_name})
        self._registered_ipv4 = public_address(self._direct_bind_ipv4)
        # A syntactically global IPv6 on the physical interface may still be
        # the inside address of NAPT66. Only an address observed by the
        # coordinator may be advertised as the public IPv6 endpoint.
        self._registered_ipv6 = None
        self._registered_port_ipv4 = config.direct_port if self._registered_ipv4 else None
        self._registered_port_ipv6 = None
        self._direct_candidates = {}
        self._direct_connect_tasks = {}
        self._direct_connect_peer_sessions = {}
        self._direct_target_endpoints: dict[tuple[str, int], str] = {}
        self._direct_adoption_lock = asyncio.Lock()
        self._direct_owner_tokens = {}
        self._direct_owner_keys = {}
        self._direct_owner_peer_sessions = {}
        self._direct_owner_committed = set()
        self._direct_attempt_counter = 0
        self._byte_counters = {}
        self._coordinator_writer = None
        self._pending_coordinator_connection: tuple[asyncio.StreamReader, asyncio.StreamWriter] | None = None
        self._endpoint_mapping_writers: dict[tuple[socket.AddressFamily, int], object] = {}
        self._ipv4_port_pool: list[tuple[int, int]] = []
        self._ipv6_port_pool: list[tuple[int, int]] = []
        self._registration_complete = asyncio.Event()
        self._current_assignment: PeerAddressAssignment | None = None
        self._secondary_assignments: dict[str, PeerAddressAssignment] = {}
        self._secondary_pending: dict[str, list[object]] = {}
        self._config_path: Path | None = None
        self._direct_bye_ack_events: dict[object, asyncio.Event] = {}
        self._direct_bye_received: set[object] = set()
        self._coord_bye_ack_event: asyncio.Event | None = None
        self._stopping = False
        self._pending_tpp_pings = {}
        self._active_server_ipv6 = ipaddress.IPv6Address("::")
        self._overlay_ipv4: ipaddress.IPv4Address | None = None
        self._overlay_ipv6: ipaddress.IPv6Address | None = None
        self._overlay_ipv4_prefix = 0
        self._overlay_ipv6_prefix = 0
        self._configured = asyncio.Event()
        self._upstream_routes = {
            socket.AF_INET: self._read_default_route(socket.AF_INET),
            socket.AF_INET6: self._read_default_route(socket.AF_INET6),
        }

    def _registration_role(self) -> str:
        return "Client"

    def _is_client_node(self) -> bool:
        return True

    def _registration_overlays(self) -> tuple[str, str]:
        return str(self._overlay_ipv4 or ""), str(self._overlay_ipv6 or "")

    async def _query_observed_endpoint(
        self,
        family: socket.AddressFamily,
        *,
        ephemeral: bool = False,
        bind_port: int | None = None,
        max_attempts: int = 15,
    ) -> tuple[str, int] | None:
        """Discover NAPT endpoints without colliding with the punch socket."""
        uses_primary_port = not ephemeral and (bind_port is None or bind_port == self.config.direct_port)
        if uses_primary_port:
            reserved = self._direct_candidates.pop(family, None)
            if reserved is not None:
                reserved.close()
        try:
            return await super()._query_observed_endpoint(
                family,
                ephemeral=ephemeral,
                bind_port=bind_port,
                max_attempts=max_attempts,
            )
        finally:
            if uses_primary_port:
                local_address = (
                    self._direct_bind_ipv6 if family == socket.AF_INET6
                    else self._direct_bind_ipv4
                ) or ("::" if family == socket.AF_INET6 else "0.0.0.0")
                candidate = socket.socket(family, socket.SOCK_STREAM, socket.IPPROTO_TCP)
                set_ipv6_prefer_public(candidate)
                candidate.setblocking(False)
                candidate.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if hasattr(socket, "SO_REUSEPORT"):
                    candidate.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                try:
                    candidate.bind((local_address, self.config.direct_port))
                except OSError as exc:
                    candidate.close()
                    LOG.warning(
                        "Could not restore TCP%s hole-punch candidate after endpoint discovery: %s",
                        6 if family == socket.AF_INET6 else 4,
                        exc,
                    )
                else:
                    self._direct_candidates[family] = candidate

    async def run(self) -> None:
        configure_tcp_socket_buffer_limits()
        self.tun.open()
        try:
            self.host_isolation.apply()
            self._prepare_direct_candidates()
            control = asyncio.create_task(self._control_loop(), name="control")
            registration = asyncio.create_task(self._registration_complete.wait(), name="registration-wait")
            done, _ = await asyncio.wait({control, registration}, return_when=asyncio.FIRST_COMPLETED)
            if control in done:
                registration.cancel()
                await asyncio.gather(registration, return_exceptions=True)
                control.result()
                raise ConnectionError("coordinator control loop ended before endpoint registration")
            await self._start_direct_listeners()
            await self._start_admin_listener()
            self._tasks.update({
                control,
                asyncio.create_task(self._tun_loop(), name="tun"),
                asyncio.create_task(self._tun_receive_loop(), name="tun-receive"),
                asyncio.create_task(self._statistics_loop(), name="statistics"),
                asyncio.create_task(self._address_change_loop(), name="address-change"),
                asyncio.create_task(self._address_refresh_loop(), name="address-refresh"),
                asyncio.create_task(self._endpoint_mapping_loop(), name="endpoint-mapping"),
                asyncio.create_task(self._config_reload_loop(), name="config-reload"),
            })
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
            for writer in self.direct_writers.values():
                writer.close()
            for task in self._peer_send_tasks.values():
                task.cancel()
            await self._close_endpoint_mapping_writers()
            await asyncio.gather(*(listener.wait_closed() for listener in self._listeners), return_exceptions=True)
            await asyncio.gather(*self._tasks, return_exceptions=True)
            await asyncio.gather(*self._peer_send_tasks.values(), return_exceptions=True)
            self.tun.close()
            self.host_isolation.close()
            self._flush_byte_counters()
            self.store.close()

    def _is_exit_node_peer(self, peer_id: str) -> bool:
        return any(
            row.get("peer_id") == peer_id and row.get("role") == "Exit-Node"
            for row in self.store.list_table("peers")
        )

    async def _before_direct_data(self, reader, writer, peer_id: str) -> None:
        if peer_id != self.config.target_peer:
            if self._is_exit_node_peer(peer_id):
                msg = (
                    encode_get_addr(self.config.peer_id)
                    if peer_id in self._secondary_assignments
                    else encode_addr_req(self.config.peer_id)
                )
                writer.write(msg)
                await writer.drain()
            return
        if self._configured.is_set():
            return
        writer.write(encode_addr_req(self.config.peer_id))
        await writer.drain()
        assignment: PeerAddressAssignment | None = None
        pending_v4: Ipv4AddressAssignment | None = None
        pending_v6: Ipv6AddressAssignment | None = None

        def on_addr(control: ControlMessage) -> None:
            nonlocal assignment, pending_v4, pending_v6
            if control.command != "TPAP-REPLY":
                return
            ip_proto = (control.get("IP-Protocol") or "").strip().lower()
            if ip_proto == "ipv4":
                pending_v4 = parse_tpap_reply_ipv4(control)
            elif ip_proto == "ipv6":
                pending_v6 = parse_tpap_reply_ipv6(control)
            if pending_v4 is not None and pending_v6 is not None:
                assignment = combine_tpap_assignments(pending_v4, pending_v6)

        for _ in range(16):
            await asyncio.wait_for(read_data(reader, writer, addr_control=on_addr, return_on_addr=True), timeout=8)
            if assignment is not None:
                break
        if assignment is None:
            raise ProtocolError("address negotiation did not receive TPAP-REPLY-IPv4 and TPAP-REPLY-IPv6")
        await self._apply_address_assignment(assignment)

    async def _handle_addr_info(self, control: ControlMessage, peer_id: str | None = None) -> None:
        if control.command != "TPAP-REPLY":
            return
        ip_proto = (control.get("IP-Protocol") or "").strip().lower()
        if peer_id is not None and peer_id != self.config.target_peer:
            if not self._is_exit_node_peer(peer_id):
                return
            existing = self._secondary_assignments.get(peer_id)
            if ip_proto == "ipv4":
                v4 = parse_tpap_reply_ipv4(control)
                if existing is not None:
                    await self._apply_secondary_address_assignment(peer_id, merge_tpap_ipv4(existing, v4))
                else:
                    slot = self._secondary_pending.setdefault(peer_id, [None, None])
                    slot[0] = v4
                    if slot[1] is not None:
                        await self._apply_secondary_address_assignment(
                            peer_id, combine_tpap_assignments(v4, slot[1])  # type: ignore[arg-type]
                        )
            elif ip_proto == "ipv6":
                v6 = parse_tpap_reply_ipv6(control)
                if existing is not None:
                    await self._apply_secondary_address_assignment(peer_id, merge_tpap_ipv6(existing, v6))
                else:
                    slot = self._secondary_pending.setdefault(peer_id, [None, None])
                    slot[1] = v6
                    if slot[0] is not None:
                        await self._apply_secondary_address_assignment(
                            peer_id, combine_tpap_assignments(slot[0], v6)  # type: ignore[arg-type]
                        )
            return

        cur = self._current_assignment
        if cur is None:
            return
        if ip_proto == "ipv4":
            updated = merge_tpap_ipv4(cur, parse_tpap_reply_ipv4(control))
        elif ip_proto == "ipv6":
            updated = merge_tpap_ipv6(cur, parse_tpap_reply_ipv6(control))
        else:
            return
        if updated != cur:
            await self._apply_address_assignment(updated)

    async def _apply_secondary_address_assignment(
        self, peer_id: str, assignment: PeerAddressAssignment,
    ) -> None:
        old = self._secondary_assignments.get(peer_id)
        if assignment == old:
            return
        if old is not None:
            if (old.ipv4 != assignment.ipv4 or old.ipv4_prefix != assignment.ipv4_prefix) and (
                old.ipv4 != self._overlay_ipv4 or old.ipv4_prefix != self._overlay_ipv4_prefix
            ):
                self._remove_overlay_route(old.ipv4, old.ipv4_prefix)
                self.tun.remove_address(str(old.ipv4), old.ipv4_prefix)
            if (old.ipv6 != assignment.ipv6 or old.ipv6_prefix != assignment.ipv6_prefix) and (
                old.ipv6 != self._overlay_ipv6 or old.ipv6_prefix != self._overlay_ipv6_prefix
            ):
                self._remove_overlay_route(old.ipv6, old.ipv6_prefix)
                self.tun.remove_address(str(old.ipv6), old.ipv6_prefix)
        self._secondary_assignments[peer_id] = assignment
        self.tun.configure(str(assignment.ipv4), assignment.ipv4_prefix, str(assignment.ipv6), assignment.ipv6_prefix)
        LOG.info(
            "Configured secondary PeerNet addresses from Exit Node %s: IPv4=%s/%s IPv6=%s/%s",
            peer_id,
            assignment.ipv4,
            assignment.ipv4_prefix,
            assignment.ipv6,
            assignment.ipv6_prefix,
        )

    async def _address_refresh_loop(self) -> None:
        while True:
            await asyncio.sleep(30)
            if not self._configured.is_set():
                continue
            for peer_id in (
                self.config.target_peer,
                *(
                    row["peer_id"]
                    for row in self.store.list_table("peers")
                    if row.get("peer_id") != self.config.target_peer and row.get("role") == "Exit-Node"
                ),
            ):
                writer = self.direct_writers.get(peer_id)
                if writer is None or writer.is_closing():
                    continue
                try:
                    existing = (
                        self._current_assignment
                        if peer_id == self.config.target_peer
                        else self._secondary_assignments.get(peer_id)
                    )
                    msg = (
                        encode_addr_req(self.config.peer_id)
                        if peer_id != self.config.target_peer and existing is None
                        else encode_get_addr(
                            self.config.peer_id,
                            current_ipv4=f"{existing.ipv4}/{existing.ipv4_prefix}" if existing else None,
                            current_ipv6=f"{existing.ipv6}/{existing.ipv6_prefix}" if existing else None,
                        )
                    )
                    writer.write(msg)
                    await writer.drain()
                except (ConnectionError, OSError):
                    LOG.debug("Failed to send 30s TPAP refresh to %s", peer_id, exc_info=True)

    async def _apply_address_assignment(self, assignment: PeerAddressAssignment) -> None:
        old_ipv4 = self._overlay_ipv4
        old_ipv6 = self._overlay_ipv6
        old_ipv4_prefix = self._overlay_ipv4_prefix
        old_ipv6_prefix = self._overlay_ipv6_prefix
        if old_ipv4 is not None and (old_ipv4 != assignment.ipv4 or old_ipv4_prefix != assignment.ipv4_prefix):
            self._remove_overlay_route(old_ipv4, old_ipv4_prefix)
            self.tun.remove_address(str(old_ipv4), old_ipv4_prefix)
        if old_ipv6 is not None and (old_ipv6 != assignment.ipv6 or old_ipv6_prefix != assignment.ipv6_prefix):
            self._remove_overlay_route(old_ipv6, old_ipv6_prefix)
            self.tun.remove_address(str(old_ipv6), old_ipv6_prefix)
        self._overlay_ipv4, self._overlay_ipv6 = assignment.ipv4, assignment.ipv6
        self._overlay_ipv4_prefix, self._overlay_ipv6_prefix = assignment.ipv4_prefix, assignment.ipv6_prefix
        self._active_server_ipv6 = assignment.ipv6
        self._current_assignment = assignment
        self.tun.configure(str(assignment.ipv4), assignment.ipv4_prefix, str(assignment.ipv6), assignment.ipv6_prefix)
        use_exit_node = self.config.use_exit_node and assignment.default_route
        if self.config.use_exit_node and not assignment.default_route:
            LOG.info("Exit Node disabled internet forwarding (Default-Route=no); keeping PeerNet routes only")
        self._configure_routes(assignment.ipv4_gateway, assignment.ipv6_network, assignment.dns, use_exit_node=use_exit_node)
        self.host_isolation.apply(assignment.ipv6_network, assignment.ipv6)
        self._configured.set()
        if self._coordinator_writer is not None and not self._coordinator_writer.is_closing():
            self._coordinator_writer.write(ControlMessage("PEER-INFO", {
                "Action": "Overlay-Update", "Overlay-IPv4": str(assignment.ipv4), "Overlay-IPv6": str(assignment.ipv6),
            }).encode())
            await self._coordinator_writer.drain()
        LOG.info(
            "PeerNet addresses configured IPv4=%s/%s IPv6=%s/%s use_exit_node=%s",
            assignment.ipv4,
            assignment.ipv4_prefix,
            assignment.ipv6,
            assignment.ipv6_prefix,
            use_exit_node,
        )

    async def _after_direct_data(self, peer_id: str) -> None:
        if peer_id != self.config.target_peer:
            return
        self._configured.clear()
        self._current_assignment = None
        LOG.info(
            "Primary peer %s disconnected; the next direct connection will renegotiate TPCP addresses",
            peer_id,
        )
        writer = getattr(self, "_coordinator_writer", None)
        if writer is not None and not writer.is_closing():
            try:
                writer.write(ControlMessage("PUNCH-READY", {"Peer-ID": peer_id}).encode())
                await writer.drain()
                LOG.info("Requested a fresh direct connection to primary peer %s", peer_id)
            except (ConnectionError, OSError) as exc:
                LOG.warning("Could not request immediate reconnect to primary peer %s: %s", peer_id, exc)

    def _index_peer_overlays(
        self, peer_id: str, overlay_ipv4: str | None, overlay_ipv6: str | None,
    ) -> None:
        super()._index_peer_overlays(peer_id, overlay_ipv4, overlay_ipv6)
        configured = getattr(self, "_configured", None)
        if configured is None or not configured.is_set() or getattr(self, "_current_assignment", None) is None:
            return
        if overlay_ipv4 and overlay_ipv4 != "-":
            try:
                v4 = ipaddress.IPv4Address(overlay_ipv4)
                net4 = ipaddress.IPv4Network(
                    f"{self._current_assignment.ipv4}/{self._current_assignment.ipv4_prefix}",
                    strict=False,
                )
                if v4 not in net4:
                    subprocess.run(
                        ("ip", "-4", "route", "replace", f"{v4}/32", "dev", self.tun.name),
                        capture_output=True, text=True,
                    )
            except ValueError:
                pass
        if overlay_ipv6 and overlay_ipv6 != "-":
            try:
                v6 = ipaddress.IPv6Address(overlay_ipv6)
                if v6 not in self._current_assignment.ipv6_network:
                    subprocess.run(
                        ("ip", "-6", "route", "replace", f"{v6}/128", "dev", self.tun.name),
                        capture_output=True, text=True,
                    )
            except ValueError:
                pass

    def _remove_overlay_route(
        self,
        address: ipaddress.IPv4Address | ipaddress.IPv6Address,
        prefix: int,
    ) -> None:
        network = ipaddress.ip_network(f"{address}/{prefix}", strict=False)
        command = ["ip"]
        if network.version == 6:
            command.append("-6")
        command += ["route", "delete", str(network), "dev", self.tun.name]
        try:
            subprocess.run(command, check=False, capture_output=True, text=True)
        except OSError:
            LOG.warning("Could not remove stale PeerNet route %s", network)

    def _configure_routes(self, ipv4_router, ipv6_prefix, dns: tuple[str, ...], *, use_exit_node: bool | None = None) -> None:
        effective_exit = self.config.use_exit_node if use_exit_node is None else use_exit_node
        routes = [("ip", "route", "replace", str(ipaddress.ip_network(f"{self._overlay_ipv4}/{self._overlay_ipv4_prefix}", strict=False)), "dev", self.tun.name), ("ip", "-6", "route", "replace", str(ipv6_prefix), "dev", self.tun.name)]
        if effective_exit:
            if getattr(self.config, "coordinator_use_ips", False):
                if getattr(self.config, "coordinator_ipv4", None) and socket.AF_INET in self._upstream_routes:
                    self._prepare_remote_route(str(self.config.coordinator_ipv4), socket.AF_INET)
                if getattr(self.config, "coordinator_ipv6", None) and socket.AF_INET6 in self._upstream_routes:
                    self._prepare_remote_route(str(self.config.coordinator_ipv6).strip("[]"), socket.AF_INET6)
            else:
                for family, _kind, _protocol, _name, endpoint in socket.getaddrinfo(
                    self.config.coordinator_address, self.config.coordinator_port,
                    type=socket.SOCK_STREAM,
                ):
                    if family in self._upstream_routes:
                        self._prepare_remote_route(str(endpoint[0]), family)
            routes += [
                ("ip", "route", "replace", "default", "via", str(ipv4_router), "dev", self.tun.name, "metric", "1"),
                ("ip", "-6", "route", "replace", "default", "dev", self.tun.name, "metric", "1"),
            ]
        for command in routes:
            subprocess.run(command, check=True, capture_output=True, text=True)
        if effective_exit and dns:
            try:
                subprocess.run(("resolvectl", "dns", self.tun.name, *dns), check=False, capture_output=True, text=True)
                subprocess.run(("resolvectl", "domain", self.tun.name, "~."), check=False, capture_output=True, text=True)
            except OSError:
                LOG.warning("resolvectl is unavailable; received DNS servers were not installed")
        elif not effective_exit:
            subprocess.run(("ip", "route", "del", "default", "dev", self.tun.name), check=False, capture_output=True, text=True)
            subprocess.run(("ip", "-6", "route", "del", "default", "dev", self.tun.name), check=False, capture_output=True, text=True)
            try:
                subprocess.run(("resolvectl", "revert", self.tun.name), check=False, capture_output=True, text=True)
            except OSError:
                pass

    @staticmethod
    def _read_default_route(family: socket.AddressFamily) -> tuple[str | None, str] | None:
        command = ("ip", "-6", "route", "show", "default") if family == socket.AF_INET6 else ("ip", "route", "show", "default")
        try:
            fields = subprocess.run(command, check=True, capture_output=True, text=True).stdout.splitlines()[0].split()
            gateway = fields[fields.index("via") + 1] if "via" in fields else None
            device = fields[fields.index("dev") + 1]
            return gateway, device
        except (OSError, subprocess.CalledProcessError, IndexError, ValueError):
            return None

    def _prepare_remote_route(self, address: str, family: socket.AddressFamily) -> None:
        if not self.config.use_exit_node:
            return
        upstream = self._upstream_routes.get(family)
        if upstream is None:
            raise RuntimeError(f"no upstream {'IPv6' if family == socket.AF_INET6 else 'IPv4'} route for outer TCP")
        gateway, device = upstream
        prefix = "128" if family == socket.AF_INET6 else "32"
        command = ["ip"]
        if family == socket.AF_INET6:
            command.append("-6")
        command += ["route", "replace", f"{address.split('%', 1)[0]}/{prefix}"]
        if gateway:
            command += ["via", gateway]
        command += ["dev", device]
        subprocess.run(command, check=True, capture_output=True, text=True)

    def _local_ipv6_for_prefix(self, prefix_bytes: bytes) -> ipaddress.IPv6Address | None:
        if self._overlay_ipv6 is not None and self._overlay_ipv6.packed[:8] == prefix_bytes:
            return self._overlay_ipv6
        for sec in self._secondary_assignments.values():
            if sec.ipv6.packed[:8] == prefix_bytes:
                return sec.ipv6
        return None

    def _active_ipv4_subnets(self) -> tuple[ipaddress.IPv4Network, ...]:
        nets: list[ipaddress.IPv4Network] = []
        if self._overlay_ipv4 is not None:
            nets.append(ipaddress.IPv4Network(f"{self._overlay_ipv4}/{self._overlay_ipv4_prefix}", strict=False))
        for sec in self._secondary_assignments.values():
            nets.append(ipaddress.IPv4Network(f"{sec.ipv4}/{sec.ipv4_prefix}", strict=False))
        return tuple(nets)

    def _local_ipv4_for_subnet(self, dst_bytes: bytes) -> ipaddress.IPv4Address | None:
        dst_ip = ipaddress.IPv4Address(dst_bytes)
        if self._overlay_ipv4 is not None:
            primary_net = ipaddress.IPv4Network(f"{self._overlay_ipv4}/{self._overlay_ipv4_prefix}", strict=False)
            if dst_ip in primary_net:
                return self._overlay_ipv4
        for sec in self._secondary_assignments.values():
            sec_net = ipaddress.IPv4Network(f"{sec.ipv4}/{sec.ipv4_prefix}", strict=False)
            if dst_ip in sec_net:
                return sec.ipv4
        return None

    async def _config_reload_loop(self) -> None:
        while True:
            await asyncio.sleep(15)
            await self._reload_config_once()

    async def _reload_config_once(self) -> None:
        config_path = getattr(self, "_config_path", None)
        if config_path is None:
            return
        try:
            new_config = ClientConfig.from_file(config_path)
        except (OSError, ConfigurationError) as exc:
            LOG.warning("Client config reload failed for %s: %s", config_path, exc)
            return
        old_config = self.config
        if (
            new_config.use_exit_node == old_config.use_exit_node
            and new_config.target_peer == old_config.target_peer
        ):
            return
        self.config = new_config
        if self._current_assignment is not None:
            self._configure_routes(self._current_assignment)
        LOG.info("Applied updated client config from %s", config_path)

    async def _handle_peer_packet(self, packet: bytes, writer, peer_id: str) -> None:
        async def deliver_local(local_pkt: bytes) -> None:
            self._queue_tun_packet(peer_id, local_pkt)

        if await self._handle_multicast_peer_packet(
            packet, peer_id, local_deliver=deliver_local,
        ):
            return
        self._queue_tun_packet(peer_id, packet)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the TCPeer Linux client")
    parser.add_argument("--config", default="/etc/tcppeer/client.toml")
    args = parser.parse_args()
    try:
        config = ClientConfig.from_file(args.config)
    except (OSError, ConfigurationError) as exc:
        raise SystemExit(f"Configuration error: {exc}") from exc
    logging.basicConfig(level=config.log_level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        client = Client(config)
        client._config_path = Path(args.config)
        asyncio.run(client.run())
    except KeyboardInterrupt:
        LOG.info("Client stopped")


if __name__ == "__main__":
    main()
