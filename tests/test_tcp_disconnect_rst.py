import asyncio
import ipaddress
import struct
from types import SimpleNamespace

from tcppeer.packet import IPPROTO_TCP, parse_tcp_flow
from tcppeer.protocol import ControlMessage
from tcppeer.server import Server


def _build_ipv6_tcp_packet(
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes = b"",
) -> bytes:
    src = ipaddress.IPv6Address(src_ip).packed
    dst = ipaddress.IPv6Address(dst_ip).packed
    tcp_hdr = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq,
        ack,
        (5 << 4),
        flags,
        65535,
        0,
        0,
    )
    ip_hdr = struct.pack("!IHBB16s16s", 6 << 28, 20 + len(payload), IPPROTO_TCP, 64, src, dst)
    return ip_hdr + tcp_hdr + payload


def test_proactive_rst_on_peer_offline_uses_ram_flows() -> None:
    async def run() -> None:
        server = Server.__new__(Server)
        server.direct_writers = {}
        server._active_tcp_flows = {}
        server._overlay_peer_index = {}
        server.store = SimpleNamespace(update_peer=lambda *_args, **_kwargs: None)
        written: list[tuple[bytes, str]] = []

        async def fake_write_tun(packet: bytes, peer_id: str) -> None:
            written.append((packet, peer_id))

        server._write_tun = fake_write_tun

        local_ip = "2001:db8:7f00::1"
        remote_ip = "2001:db8:7f00::10"

        # Initial SYN must not be tracked
        syn_pkt = _build_ipv6_tcp_packet(local_ip, 50000, remote_ip, 8022, 100, 0, 0x02)
        server._track_tcp_flow("s24", syn_pkt, outbound=True)
        assert not server._active_tcp_flows.get("s24")

        # Established outbound ACK is tracked, then inbound payload advances expected seq
        ack_pkt = _build_ipv6_tcp_packet(local_ip, 50000, remote_ip, 8022, 101, 200, 0x10)
        server._track_tcp_flow("s24", ack_pkt, outbound=True)
        in_pkt = _build_ipv6_tcp_packet(remote_ip, 8022, local_ip, 50000, 200, 101, 0x18, b"Success\n")
        server._track_tcp_flow("s24", in_pkt, outbound=False)

        # Peer goes offline via directory update -> proactive RST scheduled
        msg = ControlMessage("PEER-INFO", {"Action": "Device", "Online": "no", "Device-Name": "S24"})
        server._update_peer_from_directory("s24", msg)
        await asyncio.sleep(0)

        assert len(written) == 1
        rst_pkt, target_peer = written[0]
        assert target_peer == "s24"
        parsed = parse_tcp_flow(rst_pkt)
        assert parsed is not None
        version, s_ip, s_port, d_ip, d_port, seq, _ack, flags, _plen = parsed
        assert version == 6
        assert ipaddress.IPv6Address(s_ip) == ipaddress.IPv6Address(remote_ip)
        assert s_port == 8022
        assert ipaddress.IPv6Address(d_ip) == ipaddress.IPv6Address(local_ip)
        assert d_port == 50000
        assert seq == 208
        assert flags == 0x04
        assert "s24" not in server._active_tcp_flows

    asyncio.run(run())

