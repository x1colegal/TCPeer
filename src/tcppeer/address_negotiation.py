"""TPCP-based stateless address negotiation for TCPeer."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress

from tcppeer.protocol import ControlMessage, ProtocolError


@dataclass(frozen=True)
class PeerAddressAssignment:
    ipv4: ipaddress.IPv4Address
    ipv4_prefix: int
    ipv4_gateway: ipaddress.IPv4Address
    ipv6: ipaddress.IPv6Address
    ipv6_prefix: int
    ipv6_gateway: ipaddress.IPv6Address
    ipv6_network: ipaddress.IPv6Network
    dns_ipv4: tuple[str, ...]
    dns_ipv6: tuple[str, ...]
    default_route: bool

    @property
    def dns(self) -> tuple[str, ...]:
        return self.dns_ipv4 + self.dns_ipv6


def encode_addr_req(peer_id: str) -> bytes:
    return ControlMessage("REQ-ADDR", {"Peer-ID": peer_id}).encode()


def encode_get_addr(peer_id: str) -> bytes:
    return ControlMessage("GET-ADDR", {"Peer-ID": peer_id}).encode()


def encode_addr_info(assignment: PeerAddressAssignment) -> bytes:
    return ControlMessage(
        "ADDR-INFO",
        {
            "IPv4": f"{assignment.ipv4}/{assignment.ipv4_prefix}",
            "IPv4-Gateway": str(assignment.ipv4_gateway),
            "IPv6": f"{assignment.ipv6}/{assignment.ipv6_prefix}",
            "IPv6-Gateway": str(assignment.ipv6_gateway),
            "IPv6-Prefix": str(assignment.ipv6_network),
            "DNS-IPv4": ",".join(assignment.dns_ipv4),
            "DNS-IPv6": ",".join(assignment.dns_ipv6),
            "Default-Route": "yes" if assignment.default_route else "no",
        },
    ).encode()


def _parse_csv_ips(raw: str | None, version: int) -> tuple[str, ...]:
    if not raw:
        return ()
    result: list[str] = []
    for item in raw.split(","):
        token = item.strip()
        if not token:
            continue
        parsed = ipaddress.ip_address(token)
        if parsed.version != version:
            raise ProtocolError(f"Expected IPv{version} DNS address, got {token}")
        result.append(str(parsed))
    return tuple(result)


def parse_addr_info(message: ControlMessage) -> PeerAddressAssignment:
    if message.command != "ADDR-INFO":
        raise ProtocolError(f"Expected ADDR-INFO, got {message.command}")
    try:
        ipv4_iface = ipaddress.IPv4Interface(message.get("IPv4") or "")
        ipv4_gateway = ipaddress.IPv4Address(message.get("IPv4-Gateway") or "")
        ipv6_iface = ipaddress.IPv6Interface(message.get("IPv6") or "")
        ipv6_gateway = ipaddress.IPv6Address(message.get("IPv6-Gateway") or "")
        raw_prefix6 = message.get("IPv6-Prefix")
        ipv6_network = (
            ipaddress.IPv6Network(raw_prefix6, strict=False)
            if raw_prefix6
            else ipv6_iface.network
        )
        dns_ipv4 = _parse_csv_ips(message.get("DNS-IPv4"), 4)
        dns_ipv6 = _parse_csv_ips(message.get("DNS-IPv6"), 6)
    except ValueError as exc:
        raise ProtocolError(f"Malformed ADDR-INFO fields: {exc}") from exc
    default_route = (message.get("Default-Route") or "yes").strip().lower() in {"yes", "true", "1"}
    return PeerAddressAssignment(
        ipv4=ipv4_iface.ip,
        ipv4_prefix=ipv4_iface.network.prefixlen,
        ipv4_gateway=ipv4_gateway,
        ipv6=ipv6_iface.ip,
        ipv6_prefix=ipv6_iface.network.prefixlen,
        ipv6_gateway=ipv6_gateway,
        ipv6_network=ipv6_network,
        dns_ipv4=dns_ipv4,
        dns_ipv6=dns_ipv6,
        default_route=default_route,
    )
