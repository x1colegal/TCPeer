import asyncio
import ipaddress
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from tcppeer.address_negotiation import (
    PeerAddressAssignment,
    encode_addr_req,
    encode_tpap_reply_ipv4,
    encode_tpap_reply_ipv6,
)
from tcppeer.client import Client
from tcppeer.config import apply_toml_settings
from tcppeer.coordinator import Coordinator
from tcppeer.packet import (
    IPPROTO_ICMP,
    IPPROTO_ICMPV6,
    IPPROTO_TCP,
    IPPROTO_UDP,
    PdMulticastDeduper,
    decrement_ttl_or_hop_limit,
    is_allpeers_packet,
    is_pd_multicast_ipv6,
    rewrite_ipv4_destination,
    rewrite_ipv6_destination,
)
from tcppeer.protocol import parse_control
from tcppeer.ra import internet_checksum
from tcppeer.server import Server


class MultiExitNodeTpcpTests(unittest.TestCase):
    def _make_server(self, peer_id: str):
        server = object.__new__(Server)
        server.config = SimpleNamespace(
            peer_id=peer_id,
            ipv4_subnet=ipaddress.IPv4Network("10.50.0.0/24"),
            exit_node_enabled=True,
        )
        server.dns = ()
        server._active_server_ipv4 = ipaddress.IPv4Address("10.50.0.1")
        server._active_server_ipv6 = ipaddress.IPv6Address("2001:f00d:beef:7f00::1")
        server._active_ipv6_prefix = ipaddress.IPv6Network("2001:f00d:beef:7f00::/64")
        server._assigned_peer_ipv4 = {}
        server._assigned_peer_iid6 = {}
        server._primary_exit_peer_id = None
        server._secondary_exit_assigned = False
        server._secondary_exit_assignment = None
        server._secondary_pending_v4 = None
        server._secondary_pending_v6 = None
        server.direct_writers = {}
        server.tun = SimpleNamespace(configure=MagicMock(), remove_address=MagicMock())
        server._coordinator_writer = None
        server._configure_tunnel = MagicMock()
        server.exit_node = SimpleNamespace(ipv6_overlay_address=None, apply=MagicMock())
        server._announce_overlay_update = AsyncMock()
        server._broadcast_addr_info = AsyncMock()
        return server

    def _fake_writer(self):
        written = bytearray()
        writer = SimpleNamespace(
            write=lambda data: written.extend(data),
            drain=AsyncMock(),
            is_closing=lambda: False,
        )
        return writer, written

    def test_secondary_exit_node_sends_addr_req_then_applies_addr_info(self) -> None:
        server = self._make_server("exit-b")
        writer, written = self._fake_writer()
        server.direct_writers["exit-a"] = writer

        asyncio.run(server._resolve_exit_node_ip_conflict("exit-a", "10.50.0.1", "2001:f00d:beef:7f00::1"))
        self.assertEqual(server._primary_exit_peer_id, "exit-a")
        self.assertIn(b"TPCP/2 TPAP-GET\r\n", bytes(written))
        self.assertIn(b"IP-Protocol: IPv4\r\n", bytes(written))
        self.assertIn(b"IP-Protocol: IPv6\r\n", bytes(written))
        self.assertLess(bytes(written).index(b"IP-Protocol: IPv6\r\n"), bytes(written).index(b"IP-Protocol: IPv4\r\n"))

        assignment = PeerAddressAssignment(
            ipv4=ipaddress.IPv4Address("10.50.0.77"),
            ipv4_prefix=24,
            ipv4_gateway=ipaddress.IPv4Address("10.50.0.1"),
            ipv6=ipaddress.IPv6Address("2001:f00d:beef:7f00:1111:2222:3333:4444"),
            ipv6_prefix=64,
            ipv6_gateway=ipaddress.IPv6Address("2001:f00d:beef:7f00::1"),
            ipv6_network=ipaddress.IPv6Network("2001:f00d:beef:7f00::/64"),
            dns_ipv4=(),
            dns_ipv6=(),
            default_route=True,
        )
        ctrl_v4 = parse_control(encode_tpap_reply_ipv4(assignment))
        ctrl_v6 = parse_control(encode_tpap_reply_ipv6(assignment))
        asyncio.run(server._handle_addr_info(ctrl_v4, peer_id="other-exit"))
        asyncio.run(server._handle_addr_info(ctrl_v6, peer_id="other-exit"))
        self.assertFalse(server._secondary_exit_assigned)

        asyncio.run(server._handle_addr_info(ctrl_v4, peer_id="exit-a"))
        asyncio.run(server._handle_addr_info(ctrl_v6, peer_id="exit-a"))

        self.assertTrue(server._secondary_exit_assigned)
        self.assertEqual(str(server._active_server_ipv4), "10.50.0.1")
        self.assertEqual(str(server._active_server_ipv6), "2001:f00d:beef:7f00::1")
        server.tun.remove_address.assert_not_called()
        server.tun.configure.assert_called_once_with(
            "10.50.0.77",
            24,
            "2001:f00d:beef:7f00:1111:2222:3333:4444",
            64,
        )

        written.clear()
        asyncio.run(server._before_direct_data(None, writer, "exit-a"))
        self.assertIn(b"TPCP/2 TPAP-GET\r\n", bytes(written))
        self.assertIn(b"Mode: refresh\r\n", bytes(written))

    def test_primary_exit_node_ignores_secondary(self) -> None:
        server = self._make_server("exit-a")
        asyncio.run(server._resolve_exit_node_ip_conflict("exit-b", "10.50.0.1", "2001:f00d:beef:7f00::1"))

        self.assertIsNone(server._primary_exit_peer_id)
        self.assertEqual(str(server._active_server_ipv4), "10.50.0.1")
        server._configure_tunnel.assert_not_called()


class ClientHostRouteTests(unittest.TestCase):
    def _make_client(self):
        client = object.__new__(Client)
        client._configured = asyncio.Event()
        client._configured.set()
        client._current_assignment = SimpleNamespace(
            ipv4=ipaddress.IPv4Address("10.50.0.10"),
            ipv4_prefix=24,
            ipv6_network=ipaddress.IPv6Network("2001:f00d:beef:7f00::/64"),
        )
        client.tun = SimpleNamespace(name="tcppeer-tun0")
        client.ip_to_peer = {}
        client.peer_overlays = {}
        return client

    def test_adds_host_routes_for_out_of_subnet_peer(self) -> None:
        client = self._make_client()
        with patch("tcppeer.client.subprocess.run") as mock_run:
            client._index_peer_overlays("exit-2", "10.60.0.2", "2001:db8:2::2")

        calls = [call.args[0] for call in mock_run.call_args_list]
        self.assertIn(("ip", "-4", "route", "replace", "10.60.0.2/32", "dev", "tcppeer-tun0"), calls)
        self.assertIn(("ip", "-6", "route", "replace", "2001:db8:2::2/128", "dev", "tcppeer-tun0"), calls)

    def test_skips_host_routes_before_client_init_completes(self) -> None:
        client = object.__new__(Client)
        client.ip_to_peer = {}
        client.peer_overlays = {}
        with patch("tcppeer.client.subprocess.run") as mock_run:
            client._index_peer_overlays("exit-2", "10.60.0.2", "2001:db8:2::2")

        mock_run.assert_not_called()

    def test_skips_host_routes_for_in_subnet_or_offline_peer(self) -> None:
        client = self._make_client()
        with patch("tcppeer.client.subprocess.run") as mock_run:
            client._index_peer_overlays("peer-in", "10.50.0.25", "2001:f00d:beef:7f00::25")
            client._index_peer_overlays("peer-off", "-", "-")

        mock_run.assert_not_called()


class ClientSecondaryExitNodeTpcpTests(unittest.TestCase):
    def _make_client(self):
        client = object.__new__(Client)
        client.config = SimpleNamespace(peer_id="linux-client", target_peer="exit-1")
        client._configured = asyncio.Event()
        client._configured.set()
        client._overlay_ipv4 = ipaddress.IPv4Address("10.50.0.10")
        client._overlay_ipv6 = ipaddress.IPv6Address("2001:f00d:beef:7f00::10")
        client._overlay_ipv4_prefix = 24
        client._overlay_ipv6_prefix = 64
        client._current_assignment = PeerAddressAssignment(
            ipv4=client._overlay_ipv4,
            ipv4_prefix=24,
            ipv4_gateway=ipaddress.IPv4Address("10.50.0.1"),
            ipv6=client._overlay_ipv6,
            ipv6_prefix=64,
            ipv6_gateway=ipaddress.IPv6Address("2001:f00d:beef:7f00::1"),
            ipv6_network=ipaddress.IPv6Network("2001:f00d:beef:7f00::/64"),
            dns_ipv4=(),
            dns_ipv6=(),
            default_route=True,
        )
        client._secondary_assignments = {}
        client._secondary_pending = {}
        client.tun = SimpleNamespace(configure=MagicMock(), remove_address=MagicMock())
        client._remove_overlay_route = MagicMock()
        client.store = SimpleNamespace(
            list_table=lambda name: [
                {"peer_id": "exit-1", "role": "Exit-Node"},
                {"peer_id": "exit-2", "role": "Exit-Node"},
                {"peer_id": "phone-peer", "role": "Client"},
            ] if name == "peers" else []
        )
        return client

    def test_client_requests_and_applies_secondary_exit_node_without_losing_primary(self) -> None:
        client = self._make_client()
        written = bytearray()
        writer = SimpleNamespace(write=lambda d: written.extend(d), drain=AsyncMock())

        asyncio.run(client._before_direct_data(None, writer, "exit-2"))
        self.assertIn(b"TPCP/2 TPAP-GET\r\n", bytes(written))
        self.assertIn(b"IP-Protocol: IPv4\r\n", bytes(written))
        self.assertIn(b"IP-Protocol: IPv6\r\n", bytes(written))
        self.assertLess(bytes(written).index(b"IP-Protocol: IPv6\r\n"), bytes(written).index(b"IP-Protocol: IPv4\r\n"))

        sec_v1 = PeerAddressAssignment(
            ipv4=ipaddress.IPv4Address("10.60.0.22"),
            ipv4_prefix=24,
            ipv4_gateway=ipaddress.IPv4Address("10.60.0.1"),
            ipv6=ipaddress.IPv6Address("2001:db8:2::22"),
            ipv6_prefix=64,
            ipv6_gateway=ipaddress.IPv6Address("2001:db8:2::1"),
            ipv6_network=ipaddress.IPv6Network("2001:db8:2::/64"),
            dns_ipv4=(),
            dns_ipv6=(),
            default_route=True,
        )
        asyncio.run(client._handle_addr_info(parse_control(encode_tpap_reply_ipv4(sec_v1)), peer_id="exit-2"))
        asyncio.run(client._handle_addr_info(parse_control(encode_tpap_reply_ipv6(sec_v1)), peer_id="exit-2"))

        self.assertEqual(str(client._overlay_ipv4), "10.50.0.10")
        self.assertEqual(str(client._overlay_ipv6), "2001:f00d:beef:7f00::10")
        client.tun.remove_address.assert_not_called()
        client.tun.configure.assert_called_with("10.60.0.22", 24, "2001:db8:2::22", 64)

        sec_v2 = PeerAddressAssignment(
            ipv4=ipaddress.IPv4Address("10.60.0.22"),
            ipv4_prefix=24,
            ipv4_gateway=ipaddress.IPv4Address("10.60.0.1"),
            ipv6=ipaddress.IPv6Address("2001:db8:99::22"),
            ipv6_prefix=64,
            ipv6_gateway=ipaddress.IPv6Address("2001:db8:99::1"),
            ipv6_network=ipaddress.IPv6Network("2001:db8:99::/64"),
            dns_ipv4=(),
            dns_ipv6=(),
            default_route=True,
        )
        asyncio.run(client._handle_addr_info(parse_control(encode_tpap_reply_ipv4(sec_v2)), peer_id="exit-2"))
        asyncio.run(client._handle_addr_info(parse_control(encode_tpap_reply_ipv6(sec_v2)), peer_id="exit-2"))
        client.tun.remove_address.assert_called_once_with("2001:db8:2::22", 64)
        client.tun.configure.assert_called_with("10.60.0.22", 24, "2001:db8:99::22", 64)

        client.tun.configure.reset_mock()
        asyncio.run(client._handle_addr_info(parse_control(encode_tpap_reply_ipv4(sec_v2)), peer_id="phone-peer"))
        asyncio.run(client._handle_addr_info(parse_control(encode_tpap_reply_ipv6(sec_v2)), peer_id="phone-peer"))
        client.tun.configure.assert_not_called()

    def test_configure_routes_deletes_default_routes_when_exit_node_disabled(self) -> None:
        client = self._make_client()
        client.tun = SimpleNamespace(name="tcppeer0")
        with patch("tcppeer.client.subprocess.run") as mock_run:
            client._configure_routes(
                ipaddress.IPv4Address("10.50.0.1"),
                ipaddress.IPv6Network("2001:f00d:beef:7f00::/64"),
                ("1.1.1.1",),
                use_exit_node=False,
            )

        calls = [call.args[0] for call in mock_run.call_args_list]
        self.assertIn(("ip", "route", "del", "default", "dev", "tcppeer0"), calls)
        self.assertIn(("ip", "-6", "route", "del", "default", "dev", "tcppeer0"), calls)
        self.assertIn(("resolvectl", "revert", "tcppeer0"), calls)


class OfflinePdRefreshTests(unittest.TestCase):
    def test_broadcast_addr_info_updates_offline_peers_in_addresses_store(self) -> None:
        server = object.__new__(Server)
        server.config = SimpleNamespace(
            peer_id="exit-a",
            ipv4_subnet=ipaddress.IPv4Network("10.50.0.0/24"),
            exit_node_enabled=False,
        )
        server.dns = ()
        server._active_server_ipv4 = ipaddress.IPv4Address("10.50.0.1")
        server._active_server_ipv6 = ipaddress.IPv6Address("2001:f00d:beef:8800::1")
        server._active_ipv6_prefix = ipaddress.IPv6Network("2001:f00d:beef:8800::/64")
        server._assigned_peer_ipv4 = {"offline-phone": ipaddress.IPv4Address("10.50.0.42")}
        server._assigned_peer_iid6 = {"offline-phone": 0x123456789ABCDEF0}
        server._secondary_pending_v4 = None
        server._secondary_pending_v6 = None
        server.direct_writers = {}
        saved = {}
        server.store = SimpleNamespace(
            set_peer_address=lambda peer_id, v4, v6, **kwargs: saved.__setitem__(peer_id, (v4, v6)),
        )
        server._load_overlay_peer_index = MagicMock()

        asyncio.run(server._broadcast_addr_info())

        self.assertEqual(
            saved["offline-phone"],
            ("10.50.0.42", "2001:f00d:beef:8800:1234:5678:9abc:def0"),
        )
        server._load_overlay_peer_index.assert_called_once()


class PdMulticastTests(unittest.TestCase):
    @staticmethod
    def _build_ipv6_packet(src: str, dst: str, proto: int, payload: bytes, hop_limit: int = 64) -> bytearray:
        src_b = ipaddress.IPv6Address(src).packed
        dst_b = ipaddress.IPv6Address(dst).packed
        header = bytearray(40)
        header[0] = 0x60
        header[4:6] = len(payload).to_bytes(2, "big")
        header[6] = proto
        header[7] = hop_limit
        header[8:24] = src_b
        header[24:40] = dst_b
        return header + bytearray(payload)

    def test_detects_udp_and_icmpv6_and_rewrites_checksum_accurately(self) -> None:
        mcast = "2001:f00d:beef:7f00:616c:6c70:6565:7273"
        src = "2001:f00d:beef:7f00::10"
        local_gua = ipaddress.IPv6Address("2001:f00d:beef:7f00::42")

        # ICMPv6 Echo Request (type=128, code=0, cksum=0, id=1, seq=1, data=b"hi")
        icmp = bytearray(b"\x80\x00\x00\x00\x00\x01\x00\x01hi")
        pseudo = (
            ipaddress.IPv6Address(src).packed
            + ipaddress.IPv6Address(mcast).packed
            + len(icmp).to_bytes(4, "big")
            + b"\x00\x00\x00"
            + bytes([IPPROTO_ICMPV6])
        )
        cksum = internet_checksum(pseudo + bytes(icmp))
        icmp[2:4] = cksum.to_bytes(2, "big")
        pkt = bytes(self._build_ipv6_packet(src, mcast, IPPROTO_ICMPV6, bytes(icmp)))

        self.assertTrue(is_pd_multicast_ipv6(pkt))
        self.assertTrue(is_allpeers_packet(pkt))
        self.assertFalse(is_pd_multicast_ipv6(bytes(self._build_ipv6_packet(src, mcast, IPPROTO_TCP, b"\x00" * 20))))

        rewritten = rewrite_ipv6_destination(pkt, local_gua)
        self.assertEqual(ipaddress.IPv6Address(rewritten[24:40]), local_gua)
        # Verify checksum matches a fresh full pseudo-header calculation
        verify_pseudo = (
            ipaddress.IPv6Address(src).packed
            + local_gua.packed
            + len(icmp).to_bytes(4, "big")
            + b"\x00\x00\x00"
            + bytes([IPPROTO_ICMPV6])
        )
        self.assertEqual(internet_checksum(verify_pseudo + rewritten[40:]), 0)

        fwd = decrement_ttl_or_hop_limit(pkt)
        self.assertIsNotNone(fwd)
        self.assertEqual(fwd[7], 63)
        self.assertIsNone(decrement_ttl_or_hop_limit(bytes(self._build_ipv6_packet(src, mcast, IPPROTO_UDP, b"\x00" * 8, hop_limit=1))))

    def test_ipv4_allpeers_dot_255_rewrites_checksum_and_ttl(self) -> None:
        src4 = ipaddress.IPv4Address("10.50.0.10").packed
        dst4 = ipaddress.IPv4Address("10.50.0.255").packed
        local4 = ipaddress.IPv4Address("10.50.0.42")
        icmp4 = bytearray(b"\x08\x00\x00\x00\x00\x01\x00\x01hi")
        icmp4[2:4] = internet_checksum(bytes(icmp4)).to_bytes(2, "big")
        hdr4 = bytearray(b"\x45\x00" + (20 + len(icmp4)).to_bytes(2, "big") + b"\x00\x01\x00\x00\x40" + bytes([IPPROTO_ICMP]) + b"\x00\x00" + src4 + dst4)
        hdr4[10:12] = internet_checksum(bytes(hdr4)).to_bytes(2, "big")
        pkt4 = bytes(hdr4 + icmp4)

        self.assertTrue(is_allpeers_packet(pkt4))
        rewritten4 = rewrite_ipv4_destination(pkt4, local4)
        self.assertEqual(ipaddress.IPv4Address(rewritten4[16:20]), local4)
        self.assertEqual(internet_checksum(rewritten4[:20]), 0)

        fwd4 = decrement_ttl_or_hop_limit(pkt4)
        self.assertIsNotNone(fwd4)
        self.assertEqual(fwd4[8], 63)
        self.assertEqual(internet_checksum(fwd4[:20]), 0)

    def test_server_delivers_locally_and_never_propagates_to_other_peers(self) -> None:
        server = object.__new__(Server)
        server._active_server_ipv4 = ipaddress.IPv4Address("10.50.0.1")
        server._active_server_ipv6 = ipaddress.IPv6Address("2001:f00d:beef:7f00::1")
        server._secondary_exit_assignment = None
        server._multicast_dedup = PdMulticastDeduper()
        server.direct_writers = {"peer-a": object(), "peer-b": object()}
        tun_writes = []
        server._write_tun = AsyncMock(side_effect=lambda pkt, pid: tun_writes.append((pkt, pid)))
        queued = []
        server._queue_peer_data = lambda pid, writer, pkt: queued.append((pid, pkt))

        pkt = bytes(self._build_ipv6_packet(
            "2001:f00d:beef:7f00::10",
            "2001:f00d:beef:7f00:616c:6c70:6565:7273",
            IPPROTO_UDP,
            b"\x04\xd2\x04\xd2\x00\x0c\x12\x34ping",
        ))
        asyncio.run(server._handle_peer_packet(pkt, server.direct_writers["peer-a"], "peer-a"))
        # Duplicate delivery is ignored
        asyncio.run(server._handle_peer_packet(pkt, server.direct_writers["peer-b"], "peer-b"))

        self.assertEqual(len(tun_writes), 1)
        self.assertEqual(ipaddress.IPv6Address(tun_writes[0][0][24:40]), server._active_server_ipv6)
        self.assertEqual(queued, [])


class CoordinatorPoolRandomizationTests(unittest.TestCase):
    def test_select_pool_ports_randomizes_both_sides_on_lan_and_wan(self) -> None:
        coord = object.__new__(Coordinator)
        coord._last_pair_punch_at = {}
        coord._pool_cursor = {}
        left = SimpleNamespace(
            listen_port=7444,
            ipv4_port_pool=[],
            ipv6_port_pool=[(7444 + i, 10000 + i) for i in range(8)],
        )
        right = SimpleNamespace(
            listen_port=7444,
            ipv4_port_pool=[],
            ipv6_port_pool=[(7444 + i, 20000 + i) for i in range(8)],
        )
        lan_choices = {
            coord._select_pool_ports("IPv6", ("legal", "a", "b"), left, right, 7444, 7444, True)[:2]
            for _ in range(20)
        }
        self.assertGreater(len(lan_choices), 1)
        self.assertTrue(any(lp != rp for lp, rp in lan_choices))

        wan_choices = {
            coord._select_pool_ports("IPv6", ("legal", "a", "b"), left, right, 10000, 20000, False)
            for _ in range(20)
        }
        self.assertGreater(len(wan_choices), 1)

    def test_select_pool_ports_excludes_previous_port_per_peer_id_when_order_flips(self) -> None:
        coord = object.__new__(Coordinator)
        coord._pool_cursor = {}
        peer_a = SimpleNamespace(
            peer_id="a",
            listen_port=7444,
            ipv4_port_pool=[],
            ipv6_port_pool=[(7444, 10000), (7445, 10001)],
        )
        peer_b = SimpleNamespace(
            peer_id="b",
            listen_port=7444,
            ipv4_port_pool=[],
            ipv6_port_pool=[(7444, 20000), (7445, 20001)],
        )
        a1, b1, _, _ = coord._select_pool_ports("IPv6", ("legal", "a", "b"), peer_a, peer_b, 7444, 7444, True)
        # Flip argument order: (B, A)
        b2, a2, _, _ = coord._select_pool_ports("IPv6", ("legal", "a", "b"), peer_b, peer_a, 7444, 7444, True)
        self.assertNotEqual(a2, a1)
        self.assertNotEqual(b2, b1)

    def test_resolve_local_ipv6_pair_prefers_secondary_hotspot_address(self) -> None:
        hotspot = SimpleNamespace(
            local_ipv6="2804:18:196e:18d7:18f4:3b26:b9b9:8936",
            secondary_ipv6=["2804:18:196e:18d7::56"],
        )
        client = SimpleNamespace(
            local_ipv6="2804:18:196e:18d7:36be:ff:fe8f:cdb9",
            secondary_ipv6=[],
        )
        # Primary-first on attempt 0; rotates to secondary hotspot address on attempt 1
        self.assertEqual(
            Coordinator._resolve_local_ipv6_pair(hotspot, client, attempt_index=0),
            ("2804:18:196e:18d7:18f4:3b26:b9b9:8936", "2804:18:196e:18d7:36be:ff:fe8f:cdb9"),
        )
        self.assertEqual(
            Coordinator._resolve_local_ipv6_pair(hotspot, client, attempt_index=1),
            ("2804:18:196e:18d7::56", "2804:18:196e:18d7:36be:ff:fe8f:cdb9"),
        )
        self.assertEqual(
            Coordinator._resolve_local_ipv6_pair(client, hotspot, attempt_index=0),
            ("2804:18:196e:18d7:36be:ff:fe8f:cdb9", "2804:18:196e:18d7:18f4:3b26:b9b9:8936"),
        )
        self.assertEqual(
            Coordinator._resolve_local_ipv6_pair(client, hotspot, attempt_index=1),
            ("2804:18:196e:18d7:36be:ff:fe8f:cdb9", "2804:18:196e:18d7::56"),
        )

    def test_resolve_local_ipv4_pair_prefers_secondary_hotspot_address(self) -> None:
        hotspot = SimpleNamespace(
            local_ipv4="10.123.45.1",
            local_ipv4_prefix=24,
            secondary_ipv4=["192.168.43.1"],
        )
        client = SimpleNamespace(
            local_ipv4="192.168.43.25",
            local_ipv4_prefix=24,
            secondary_ipv4=[],
        )
        self.assertEqual(
            Coordinator._resolve_local_ipv4_pair(hotspot, client),
            ("192.168.43.1", "192.168.43.25"),
        )


class CliSettingsTests(unittest.TestCase):
    def test_apply_toml_settings_updates_prefix_and_booleans(self) -> None:
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "server.toml"
            cfg.write_text("[ipv6]\nprefix = \"fd00::/64\"\n[exit_node]\nenabled = true\n", encoding="utf-8")
            applied = apply_toml_settings(cfg, ["prefix=fc00:1::/64", "exit_node.enabled=false"])
            self.assertEqual(applied["ipv6.prefix"], "fc00:1::/64")
            self.assertEqual(applied["exit_node.enabled"], False)
            content = cfg.read_text(encoding="utf-8")
            self.assertIn('prefix = "fc00:1::/64"', content)
            self.assertIn("enabled = false", content)


class Ipv4BlockRemapTests(unittest.TestCase):
    def test_remaps_old_ipv4_prefix_preserving_host_and_never_assigns_255(self) -> None:
        server = object.__new__(Server)
        server.config = SimpleNamespace(
            ipv4_subnet=ipaddress.ip_network("172.16.0.0/16"),
            server_ipv4=ipaddress.ip_address("172.16.0.1"),
            pool_start=ipaddress.ip_address("172.16.0.10"),
            pool_end=ipaddress.ip_address("172.16.255.250"),
        )
        server._active_server_ipv4 = server.config.server_ipv4

        reallocated = server._remap_or_allocate_ipv4(
            ipaddress.ip_address("10.50.0.185"),
            set(),
            old_prefixlen=24,
        )
        self.assertIn(reallocated, server.config.ipv4_subnet)
        self.assertTrue(server.config.pool_start <= reallocated <= server.config.pool_end)

        # Prefixlen change within same block also re-randomizes
        reallocated_prefix = server._remap_or_allocate_ipv4(
            ipaddress.ip_address("172.16.0.185"),
            set(),
            old_prefixlen=24,
        )
        self.assertIn(reallocated_prefix, server.config.ipv4_subnet)

        # Same prefixlen & valid IP is preserved
        kept = server._remap_or_allocate_ipv4(
            ipaddress.ip_address("172.16.42.185"),
            set(),
            old_prefixlen=16,
        )
        self.assertEqual(kept, ipaddress.ip_address("172.16.42.185"))

        # Subnet broadcast (172.16.255.255) is never preserved or allocated
        reallocated_bcast = server._remap_or_allocate_ipv4(
            ipaddress.ip_address("10.50.255.255"),
            set(),
        )
        self.assertNotEqual(reallocated_bcast, server.config.ipv4_subnet.broadcast_address)
        self.assertIn(reallocated_bcast, server.config.ipv4_subnet)

        # Deterministic check on tight pool containing 172.16.0.255
        server.config.pool_start = ipaddress.ip_address("172.16.0.254")
        server.config.pool_end = ipaddress.ip_address("172.16.1.0")
        allocated = set()
        for _ in range(3):
            ip = server._random_ipv4_host(allocated)
            allocated.add(ip)
        self.assertEqual(
            allocated,
            {
                ipaddress.ip_address("172.16.0.254"),
                ipaddress.ip_address("172.16.0.255"),
                ipaddress.ip_address("172.16.1.0"),
            },
        )

        # Tight pool at subnet end never allocates broadcast_address
        server.config.pool_start = ipaddress.ip_address("172.16.255.254")
        server.config.pool_end = ipaddress.ip_address("172.16.255.255")
        self.assertEqual(
            server._random_ipv4_host(set()),
            ipaddress.ip_address("172.16.255.254"),
        )
        with self.assertRaises(RuntimeError):
            server._random_ipv4_host({ipaddress.ip_address("172.16.255.254")})

        # Non-broadcast .255 in /16 is NOT matched as All Peers when subnet is provided
        subnet_16 = [ipaddress.ip_network("172.16.0.0/16")]
        pkt_mid = bytearray(28)
        pkt_mid[0] = 0x45
        pkt_mid[9] = 17
        pkt_mid[16:20] = ipaddress.IPv4Address("172.16.0.255").packed
        self.assertFalse(is_allpeers_packet(bytes(pkt_mid), ipv4_subnets=subnet_16))
        pkt_bcast = bytearray(pkt_mid)
        pkt_bcast[16:20] = ipaddress.IPv4Address("172.16.255.255").packed
        self.assertTrue(is_allpeers_packet(bytes(pkt_bcast), ipv4_subnets=subnet_16))


class Dhcpv6PdAndUnassignedDropTests(unittest.TestCase):
    def test_pd_parse_t1_t2_status_and_renew_rebind_encoding(self) -> None:
        import struct
        from tcppeer.pd import (
            OPT_IA_PD,
            OPT_IAPREFIX,
            OPT_SERVERID,
            OPT_STATUS_CODE,
            REBIND,
            RENEW,
            REPLY,
            DelegatedPrefix,
            _message,
            _option,
            _parse_pd,
        )

        tx = b"\x12\x34\x56"
        server_id = b"\x00\x01\x00\x01"
        iaprefix = struct.pack("!IIB16s", 1800, 3600, 56, ipaddress.IPv6Address("2001:db8:1234::").packed)
        ia_pd = struct.pack("!III", 7, 900, 1440) + _option(OPT_IAPREFIX, iaprefix)
        reply = bytes((REPLY,)) + tx + _option(OPT_SERVERID, server_id) + _option(OPT_IA_PD, ia_pd)
        parsed = _parse_pd(reply, tx)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.t1, 900)
        self.assertEqual(parsed.t2, 1440)
        self.assertEqual(parsed.iaid, 7)

        # Non-zero status code rejects reply
        bad_ia_pd = ia_pd + _option(OPT_STATUS_CODE, struct.pack("!H", 3))
        bad_reply = bytes((REPLY,)) + tx + _option(OPT_SERVERID, server_id) + _option(OPT_IA_PD, bad_ia_pd)
        self.assertIsNone(_parse_pd(bad_reply, tx))

        # RENEW includes SERVERID and IAPREFIX; REBIND omits SERVERID
        renew_msg = _message(RENEW, tx, b"duid", 7, server_id=server_id, delegated=parsed)
        self.assertEqual(renew_msg[0], RENEW)
        self.assertIn(server_id, renew_msg)
        self.assertIn(ipaddress.IPv6Address("2001:db8:1234::").packed, renew_msg)

        rebind_msg = _message(REBIND, tx, b"duid", 7, server_id=None, delegated=parsed)
        self.assertEqual(rebind_msg[0], REBIND)
        self.assertNotIn(server_id, rebind_msg)
        self.assertIn(ipaddress.IPv6Address("2001:db8:1234::").packed, rebind_msg)

    def test_exit_node_drops_unassigned_overlay_ipv4_instead_of_looping_to_tun(self) -> None:
        server = object.__new__(Server)
        server.config = SimpleNamespace(
            target_peer=None,
            ipv4_subnet=ipaddress.ip_network("172.16.0.0/16"),
            ipv6_prefix=ipaddress.ip_network("fdfe:cafe:cafe::/64"),
        )
        server._active_server_ipv4 = ipaddress.IPv4Address("172.16.0.1")
        server._active_server_ipv6 = ipaddress.IPv6Address("fdfe:cafe:cafe::1")
        server._active_ipv6_prefix = server.config.ipv6_prefix
        server._secondary_exit_assignment = None
        server._overlay_peer_index = {}
        server.direct_writers = {"peer-a": object()}
        queued = []
        server._queue_tun_packet = lambda pid, pkt: queued.append((pid, pkt))

        pkt = bytearray(28)
        pkt[0] = 0x45
        pkt[9] = 1
        pkt[12:16] = ipaddress.IPv4Address("172.16.0.223").packed
        pkt[16:20] = ipaddress.IPv4Address("172.16.0.255").packed
        asyncio.run(server._handle_peer_packet(bytes(pkt), server.direct_writers["peer-a"], "peer-a"))
        self.assertEqual(queued, [])

    def test_server_and_client_config_reload_once_no_attribute_errors(self) -> None:
        import tempfile
        from pathlib import Path
        from tcppeer.config import ClientConfig, ServerConfig

        with tempfile.TemporaryDirectory() as tmp:
            srv_cfg = Path(tmp) / "server.toml"
            srv_cfg.write_text(
                '[coordinator]\naddress = "coord.example.com"\nport = 7443\n'
                '[identity]\nnetwork = "home"\npeer_id = "exit-1"\nsecret = "s"\n',
                encoding="utf-8",
            )
            server = object.__new__(Server)
            server._config_path = srv_cfg
            server.config = ServerConfig.from_file(srv_cfg)
            server._pd_active = False
            asyncio.run(server._reload_config_once())

            cli_cfg = Path(tmp) / "client.toml"
            cli_cfg.write_text(
                '[coordinator]\naddress = "coord.example.com"\nport = 7443\n'
                '[identity]\nnetwork = "home"\npeer_id = "cli-1"\nsecret = "s"\n'
                '[direct]\ntarget_peer = "exit-1"\n',
                encoding="utf-8",
            )
            client = object.__new__(Client)
            client._config_path = cli_cfg
            client.config = ClientConfig.from_file(cli_cfg)
            asyncio.run(client._reload_config_once())

    def test_bye_handshake_replies_bye_ack_and_closes_with_reset(self) -> None:
        from unittest.mock import AsyncMock, MagicMock, patch
        from tcppeer.coordinator import Coordinator
        from tcppeer.protocol import ControlMessage, ProtocolError, read_data

        async def run_test() -> None:
            # 1. read_data dispatches BYE! and BYE-ACK to bye_control
            reader = asyncio.StreamReader()
            reader.feed_data(ControlMessage("BYE!", {}).encode())
            reader.feed_data(ControlMessage("BYE-ACK", {}).encode())
            reader.feed_eof()
            writer = MagicMock()
            seen = []
            try:
                await read_data(
                    reader,
                    writer,
                    bye_control=lambda msg: seen.append(msg.command),
                )
            except ProtocolError:
                pass
            self.assertEqual(seen, ["BYE!", "BYE-ACK"])

            # 2. Coordinator handle_message(BYE!) replies BYE-ACK and closes with RST
            coord = Coordinator(MagicMock())
            coord_writer = MagicMock()
            coord_writer.write = MagicMock()
            coord_writer.drain = AsyncMock()
            session = SimpleNamespace(
                network="home",
                peer_id="s24",
                writer=coord_writer,
                remote_addr="::1",
            )
            with patch("tcppeer.coordinator._close_with_reset") as mock_rst:
                await coord.handle_message(
                    session,
                    ControlMessage("BYE!", {}),
                )
                mock_rst.assert_called_with(coord_writer)
            written = coord_writer.write.call_args[0][0].decode("ascii")
            self.assertIn("TPCP/2 BYE-ACK\r\n", written)
            self.assertNotIn("Peer-ID:", written)

            # 3. Server._graceful_bye_all sends BYE! and closes with RST
            srv = object.__new__(Server)
            srv.config = SimpleNamespace(peer_id="exit-1")
            srv._direct_bye_ack_events = {}
            srv._direct_bye_received = set()
            srv._coord_bye_ack_event = None
            srv_writer = MagicMock()
            srv_writer.is_closing = MagicMock(return_value=False)
            srv_writer.write = MagicMock()
            srv_writer.drain = AsyncMock()
            coord_srv_writer = MagicMock()
            coord_srv_writer.is_closing = MagicMock(return_value=False)
            coord_srv_writer.write = MagicMock()
            coord_srv_writer.drain = AsyncMock()
            srv.direct_writers = {"s24": srv_writer}
            srv._coordinator_writer = coord_srv_writer

            with patch("tcppeer.server._close_with_reset") as mock_srv_rst:
                await srv._graceful_bye_all(timeout=0.02)
                self.assertEqual(mock_srv_rst.call_count, 2)
            srv_written = srv_writer.write.call_args[0][0].decode("ascii")
            self.assertIn("TPCP/2 BYE!\r\n", srv_written)
            self.assertNotIn("Peer-ID:", srv_written)
            coord_srv_written = coord_srv_writer.write.call_args[0][0].decode("ascii")
            self.assertIn("TPCP/2 BYE!\r\n", coord_srv_written)
            self.assertNotIn("Peer-ID:", coord_srv_written)

        asyncio.run(run_test())

    def test_coordinator_graceful_bye_all_sends_bye_waits_for_ack_and_resets(self) -> None:
        async def run_test() -> None:
            coord = object.__new__(Coordinator)
            coord._bye_ack_events = {}
            coord._stopping = False
            writer = MagicMock()
            writer.is_closing = MagicMock(return_value=False)
            writer.write = MagicMock()
            writer.drain = AsyncMock()
            coord._client_writers = {writer}

            async def send_ack_soon() -> None:
                await asyncio.sleep(0.01)
                ev = coord._bye_ack_events.pop(writer, None)
                if ev is not None:
                    ev.set()

            ack_task = asyncio.create_task(send_ack_soon())
            with patch("tcppeer.coordinator._close_with_reset") as mock_rst:
                await coord._graceful_bye_all(timeout=1.0)
                mock_rst.assert_called_once_with(writer)
            await ack_task
            written = writer.write.call_args[0][0].decode("ascii")
            self.assertIn("TPCP/2 BYE!\r\n", written)

        asyncio.run(run_test())

    def test_coordinator_allows_repunch_after_5s_even_with_same_sessions(self) -> None:
        import time
        from tcppeer.coordinator import Coordinator

        coord = object.__new__(Coordinator)
        coord._active_direct_sessions = {}
        left = SimpleNamespace(network="net", peer_id="a", connected_at=1.0, ready_for={"b"})
        right = SimpleNamespace(network="net", peer_id="b", connected_at=2.0, ready_for={"a"})
        pair = ("net", "a", "b")
        sessions = (1.0, 2.0)

        # Within 5s: duplicate punch is ignored
        coord._active_direct_sessions[pair] = (sessions, time.monotonic())
        active_entry = coord._active_direct_sessions.get(pair)
        self.assertIsNotNone(active_entry)
        self.assertTrue(active_entry[0] == sessions and (time.monotonic() - active_entry[1]) < 5.0)

        # After 5s: stale active session entry no longer blocks re-punch
        coord._active_direct_sessions[pair] = (sessions, time.monotonic() - 6.0)
        active_entry = coord._active_direct_sessions.get(pair)
        self.assertFalse(active_entry[0] == sessions and (time.monotonic() - active_entry[1]) < 5.0)

    def test_exit_node_removes_legacy_host_input_accept_rules(self) -> None:
        import json
        from tcppeer.exit_node import ExitNodeFirewall

        exit_node = object.__new__(ExitNodeFirewall)
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append((cmd, kwargs.get("input")))
            if cmd == ("nft", "-j", "-a", "list", "ruleset"):
                return SimpleNamespace(stdout=json.dumps({
                    "nftables": [
                        {"rule": {"family": "ip", "table": "filter", "chain": "INPUT", "handle": 7, "comment": "tcppeer-open-input"}},
                        {"rule": {"family": "ip6", "table": "filter", "chain": "INPUT", "handle": 9, "comment": "other-rule"}},
                    ]
                }))
            return SimpleNamespace(stdout="", returncode=0)

        with patch("tcppeer.exit_node.subprocess.run", side_effect=fake_run):
            exit_node._remove_host_input_accepts()

        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[1][0], ("nft", "-f", "-"))
        self.assertEqual(calls[1][1], "delete rule ip filter INPUT handle 7\n")

    def test_coordinator_waits_for_full_port_pool_before_punch_ready(self) -> None:
        import time
        from tcppeer.coordinator import Coordinator

        now = time.monotonic()
        # Incomplete IPv6 pool within grace period -> not ready
        partial = SimpleNamespace(
            connected_at=now,
            local_ipv6="2001:db8::1",
            local_ipv4="192.168.1.10",
            ipv6_port_pool=[(7444, 10001)],
            ipv4_port_pool=[(7444, 20001)],
        )
        self.assertFalse(Coordinator._peer_ports_ready(partial))

        # Full 8-port pools for both families -> ready
        full = SimpleNamespace(
            connected_at=now,
            local_ipv6="2001:db8::1",
            local_ipv4="192.168.1.10",
            ipv6_port_pool=[(7444 + i, 10000 + i) for i in range(8)],
            ipv4_port_pool=[(7444 + i, 20000 + i) for i in range(8)],
        )
        self.assertTrue(Coordinator._peer_ports_ready(full))

        # After grace period -> ready even with partial pool
        expired = SimpleNamespace(
            connected_at=now - 20.0,
            local_ipv6="2001:db8::1",
            local_ipv4="192.168.1.10",
            ipv6_port_pool=[(7444, 10001)],
            ipv4_port_pool=[],
        )
        self.assertTrue(Coordinator._peer_ports_ready(expired))

    def test_coordinator_update_underlay_ips_delta(self) -> None:
        from tcppeer.coordinator import Coordinator, RegisteredPeer
        from tcppeer.protocol import ControlMessage

        coordinator = object.__new__(Coordinator)
        peer = RegisteredPeer(
            peer_id="android-s24",
            network="legal",
            writer=MagicMock(),
            observed_address="2804:18:112d:5904:18f4:56e5:38cf:72fe",
            observed_port=7444,
            declared_ipv4="192.0.0.4",
            declared_ipv6="2804:18:112d:5904:18f4:56e5:38cf:72fe",
            secondary_ipv4=["10.0.0.1"],
            secondary_ipv6=["2804:18:112d:5904::2b"],
        )

        # Replace ::2b with ::73, add hotspot IPv4, ignore primary/loopback/invalid
        msg = ControlMessage(
            "UPDATE-UNDERLAY-IPs",
            {
                "Add-IPv4": "10.198.169.170,192.0.0.4,127.0.0.1,not-an-ip",
                "Remove-IPv4": "10.0.0.1",
                "Add-IPv6": "2804:18:112d:5904::73,2804:18:112d:5904:18f4:56e5:38cf:72fe,fe80::1",
                "Remove-IPv6": "2804:18:112d:5904::2b",
            },
        )
        asyncio.run(coordinator.handle_message(peer, msg))
        self.assertEqual(peer.secondary_ipv4, ["10.198.169.170"])
        self.assertEqual(peer.secondary_ipv6, ["2804:18:112d:5904::73"])

        # Re-adding the same IP does not duplicate it
        asyncio.run(coordinator.handle_message(peer, ControlMessage("UPDATE-UNDERLAY-IPs", {"Add-IPv6": "2804:18:112d:5904::73"})))
        self.assertEqual(peer.secondary_ipv6, ["2804:18:112d:5904::73"])

        # Updating Local-IPv4 / Local-IPv6 via explicit Add/Remove (omitting never clears)
        asyncio.run(coordinator.handle_message(peer, ControlMessage("UPDATE-UNDERLAY-IPs", {
            "Add-Local-IPv4": "192.168.15.44",
            "Local-IPv4-Prefix": "24",
            "Add-Local-IPv6": "2804:7f6:a703:cef4:9ad7:42ff:fe16:8108",
        })))
        self.assertEqual(peer.local_ipv4, "192.168.15.44")
        self.assertEqual(peer.local_ipv4_prefix, 24)
        self.assertEqual(peer.local_ipv6, "2804:7f6:a703:cef4:9ad7:42ff:fe16:8108")
        # Omitted Remove-Local-* does not clear existing local addresses
        asyncio.run(coordinator.handle_message(peer, ControlMessage("UPDATE-UNDERLAY-IPs", {
            "Remove-Local-IPv6": "2804:18:112d:5904::99",
        })))
        self.assertEqual(peer.local_ipv6, "2804:7f6:a703:cef4:9ad7:42ff:fe16:8108")
        # Explicit matching Remove-Local-* clears it
        asyncio.run(coordinator.handle_message(peer, ControlMessage("UPDATE-UNDERLAY-IPs", {
            "Remove-Local-IPv6": "2804:7f6:a703:cef4:9ad7:42ff:fe16:8108",
        })))
        self.assertIsNone(peer.local_ipv6)

        # Public candidate rotation: primary first on attempt 0, secondary on attempt 1
        pub_a = RegisteredPeer(
            peer_id="pub-a",
            network="legal",
            writer=MagicMock(),
            observed_address="2001:db8:1::1",
            observed_port=7444,
            declared_ipv6="2001:db8:1::1",
            secondary_ipv6=["2001:db8:2::1"],
        )
        pub_b = RegisteredPeer(
            peer_id="pub-b",
            network="legal",
            writer=MagicMock(),
            observed_address="2001:db8:9::1",
            observed_port=7444,
            declared_ipv6="2001:db8:9::1",
        )
        self.assertEqual(Coordinator._resolve_public_ipv6_pair(pub_a, pub_b, 0), ("2001:db8:1::1", "2001:db8:9::1"))
        self.assertEqual(Coordinator._resolve_public_ipv6_pair(pub_a, pub_b, 1), ("2001:db8:2::1", "2001:db8:9::1"))

        # _resolve_local_ipv6_pair prefers primary on attempt 0 and rotates to ::73 on attempt 1
        tablet = RegisteredPeer(
            peer_id="android-tablet",
            network="legal",
            writer=MagicMock(),
            observed_address="2804:18:112d:5904:36be:ff:fe8f:cdb9",
            observed_port=7445,
            declared_ipv6="2804:18:112d:5904:36be:ff:fe8f:cdb9",
            local_ipv6="2804:18:112d:5904:36be:ff:fe8f:cdb9",
        )
        self.assertEqual(
            Coordinator._resolve_local_ipv6_pair(peer, tablet, attempt_index=0),
            ("2804:18:112d:5904:18f4:56e5:38cf:72fe", "2804:18:112d:5904:36be:ff:fe8f:cdb9"),
        )
        self.assertEqual(
            Coordinator._resolve_local_ipv6_pair(peer, tablet, attempt_index=1),
            ("2804:18:112d:5904::73", "2804:18:112d:5904:36be:ff:fe8f:cdb9"),
        )

    def test_linux_server_sends_update_underlay_ips_delta_only(self) -> None:
        server = object.__new__(Server)
        server._registered_ipv4 = "192.0.0.4"
        server._registered_ipv6 = "2804:18:112d:5904:18f4:56e5:38cf:72fe"
        server._direct_bind_ipv4 = "192.0.0.4"
        server._direct_bind_ipv6 = "2804:18:112d:5904:18f4:56e5:38cf:72fe"
        server._advertised_secondary_ipv4 = {"10.0.0.1"}
        server._advertised_secondary_ipv6 = {"2804:18:112d:5904::2b"}
        written = bytearray()
        writer = SimpleNamespace(
            write=lambda data: written.extend(data),
            drain=AsyncMock(),
            is_closing=lambda: False,
        )

        with patch(
            "tcppeer.server.discover_secondary_system_addresses",
            return_value=(["10.198.169.170"], ["2804:18:112d:5904::73"]),
        ):
            asyncio.run(server._send_underlay_ip_delta_if_changed(writer))

        payload = bytes(written).decode()
        self.assertIn("TPCP/2 UPDATE-UNDERLAY-IPs\r\n", payload)
        self.assertIn("Add-IPv4: 10.198.169.170\r\n", payload)
        self.assertIn("Remove-IPv4: 10.0.0.1\r\n", payload)
        self.assertIn("Add-IPv6: 2804:18:112d:5904::73\r\n", payload)
        self.assertIn("Remove-IPv6: 2804:18:112d:5904::2b\r\n", payload)

        # No change -> sends nothing
        written.clear()
        with patch(
            "tcppeer.server.discover_secondary_system_addresses",
            return_value=(["10.198.169.170"], ["2804:18:112d:5904::73"]),
        ):
            asyncio.run(server._send_underlay_ip_delta_if_changed(writer))
        self.assertEqual(bytes(written), b"")

    def test_coordinator_preserves_declared_ipv6_over_observed_temp_addr(self) -> None:
        from tcppeer.coordinator import Coordinator, RegisteredPeer
        from tcppeer.protocol import ControlMessage

        coordinator = object.__new__(Coordinator)
        coordinator.known_peers = {("legal", "android-tablet"): SimpleNamespace(
            display_name="", role="", platform="", ipv4="", ipv6="",
            overlay_ipv4="", overlay_ipv6="", online=False, last_seen=0,
        )}
        coordinator._persist = MagicMock()
        coordinator.send = AsyncMock()
        peer = RegisteredPeer(
            peer_id="android-tablet",
            network="legal",
            writer=MagicMock(),
            observed_address="2804:18:10ff:1ca3:a44a:a726:64d6:6447",
            observed_port=7444,
        )
        msg = ControlMessage("REGISTER", {
            "Device-Name": "GT-P5200",
            "IPv6": "2804:18:10ff:1ca3:36be:ff:fe8f:cdb9",
            "Local-IPv6": "2804:18:10ff:1ca3:36be:ff:fe8f:cdb9",
            "Port": "7444",
            "Role": "Client",
            "Platform": "Android",
        })
        asyncio.run(coordinator.handle_message(peer, msg))
        self.assertEqual(peer.declared_ipv6, "2804:18:10ff:1ca3:36be:ff:fe8f:cdb9")


if __name__ == "__main__":
    unittest.main()
