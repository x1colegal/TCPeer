"""TPAP (TCPeer Address Protocol) over TPCP/2 for TCPeer."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress

from tcppeer.protocol import ControlMessage, ProtocolError

TPAP_PROTOCOL_VERSION = "TPAP/1"


@dataclass(frozen=True)
class Ipv4AddressAssignment:
    ipv4: ipaddress.IPv4Address
    ipv4_prefix: int
    ipv4_gateway: ipaddress.IPv4Address
    dns_ipv4: tuple[str, ...]
    default_route: bool


@dataclass(frozen=True)
class Ipv6AddressAssignment:
    ipv6: ipaddress.IPv6Address
    ipv6_prefix: int
    ipv6_gateway: ipaddress.IPv6Address
    ipv6_network: ipaddress.IPv6Network
    dns_ipv6: tuple[str, ...]
    default_route: bool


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


def combine_tpap_assignments(
    v4: Ipv4AddressAssignment,
    v6: Ipv6AddressAssignment,
) -> PeerAddressAssignment:
    return PeerAddressAssignment(
        ipv4=v4.ipv4,
        ipv4_prefix=v4.ipv4_prefix,
        ipv4_gateway=v4.ipv4_gateway,
        ipv6=v6.ipv6,
        ipv6_prefix=v6.ipv6_prefix,
        ipv6_gateway=v6.ipv6_gateway,
        ipv6_network=v6.ipv6_network,
        dns_ipv4=v4.dns_ipv4,
        dns_ipv6=v6.dns_ipv6,
        default_route=v4.default_route and v6.default_route,
    )


def merge_tpap_ipv4(
    existing: PeerAddressAssignment,
    v4: Ipv4AddressAssignment,
) -> PeerAddressAssignment:
    return PeerAddressAssignment(
        ipv4=v4.ipv4,
        ipv4_prefix=v4.ipv4_prefix,
        ipv4_gateway=v4.ipv4_gateway,
        ipv6=existing.ipv6,
        ipv6_prefix=existing.ipv6_prefix,
        ipv6_gateway=existing.ipv6_gateway,
        ipv6_network=existing.ipv6_network,
        dns_ipv4=v4.dns_ipv4,
        dns_ipv6=existing.dns_ipv6,
        default_route=v4.default_route,
    )


def merge_tpap_ipv6(
    existing: PeerAddressAssignment,
    v6: Ipv6AddressAssignment,
) -> PeerAddressAssignment:
    return PeerAddressAssignment(
        ipv4=existing.ipv4,
        ipv4_prefix=existing.ipv4_prefix,
        ipv4_gateway=existing.ipv4_gateway,
        ipv6=v6.ipv6,
        ipv6_prefix=v6.ipv6_prefix,
        ipv6_gateway=v6.ipv6_gateway,
        ipv6_network=v6.ipv6_network,
        dns_ipv4=existing.dns_ipv4,
        dns_ipv6=v6.dns_ipv6,
        default_route=v6.default_route,
    )


def encode_tpap_get_ipv4(
    peer_id: str,
    *,
    mode: str = "initial",
    current_ipv4: str | None = None,
) -> bytes:
    fields: dict[str, str] = {
        "Protocol": TPAP_PROTOCOL_VERSION,
        "IP-Protocol": "IPv4",
        "Peer-ID": peer_id,
        "Mode": mode,
    }
    if current_ipv4:
        fields["Current-IPv4"] = current_ipv4
    return ControlMessage("TPAP-GET", fields).encode()


def encode_tpap_get_ipv6(
    peer_id: str,
    *,
    mode: str = "initial",
    current_ipv6: str | None = None,
) -> bytes:
    fields: dict[str, str] = {
        "Protocol": TPAP_PROTOCOL_VERSION,
        "IP-Protocol": "IPv6",
        "Peer-ID": peer_id,
        "Mode": mode,
    }
    if current_ipv6:
        fields["Current-IPv6"] = current_ipv6
    return ControlMessage("TPAP-GET", fields).encode()


def encode_addr_req(peer_id: str) -> bytes:
    return encode_tpap_get_ipv6(peer_id, mode="initial") + encode_tpap_get_ipv4(peer_id, mode="initial")


def encode_get_addr(
    peer_id: str,
    *,
    current_ipv4: str | None = None,
    current_ipv6: str | None = None,
) -> bytes:
    return (
        encode_tpap_get_ipv6(peer_id, mode="refresh", current_ipv6=current_ipv6)
        + encode_tpap_get_ipv4(peer_id, mode="refresh", current_ipv4=current_ipv4)
    )


def encode_tpap_reply_ipv4(
    assignment: PeerAddressAssignment,
    *,
    reason: str = "initial",
) -> bytes:
    return ControlMessage(
        "TPAP-REPLY",
        {
            "Protocol": TPAP_PROTOCOL_VERSION,
            "IP-Protocol": "IPv4",
            "Reason": reason,
            "IPv4": f"{assignment.ipv4}/{assignment.ipv4_prefix}",
            "IPv4-Gateway": str(assignment.ipv4_gateway),
            "DNS-IPv4": ",".join(assignment.dns_ipv4),
            "Default-Route": "yes" if assignment.default_route else "no",
        },
    ).encode()


def encode_tpap_reply_ipv6(
    assignment: PeerAddressAssignment,
    *,
    reason: str = "initial",
) -> bytes:
    return ControlMessage(
        "TPAP-REPLY",
        {
            "Protocol": TPAP_PROTOCOL_VERSION,
            "IP-Protocol": "IPv6",
            "Reason": reason,
            "IPv6": f"{assignment.ipv6}/{assignment.ipv6_prefix}",
            "IPv6-Gateway": str(assignment.ipv6_gateway),
            "IPv6-Prefix": str(assignment.ipv6_network),
            "DNS-IPv6": ",".join(assignment.dns_ipv6),
            "Default-Route": "yes" if assignment.default_route else "no",
        },
    ).encode()


def encode_addr_info(assignment: PeerAddressAssignment, *, reason: str = "initial") -> bytes:
    return encode_tpap_reply_ipv6(assignment, reason=reason) + encode_tpap_reply_ipv4(assignment, reason=reason)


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


def parse_tpap_reply_ipv4(message: ControlMessage) -> Ipv4AddressAssignment:
    if message.command != "TPAP-REPLY" or (message.get("IP-Protocol") or "").strip().lower() != "ipv4":
        raise ProtocolError(f"Expected TPAP-REPLY IPv4, got {message.command} ({message.get('IP-Protocol')})")
    try:
        ipv4_iface = ipaddress.IPv4Interface(message.get("IPv4") or "")
        ipv4_gateway = ipaddress.IPv4Address(message.get("IPv4-Gateway") or "")
        dns_ipv4 = _parse_csv_ips(message.get("DNS-IPv4"), 4)
    except ValueError as exc:
        raise ProtocolError(f"Malformed TPAP-REPLY-IPv4 fields: {exc}") from exc
    default_route = (message.get("Default-Route") or "yes").strip().lower() in {"yes", "true", "1"}
    return Ipv4AddressAssignment(
        ipv4=ipv4_iface.ip,
        ipv4_prefix=ipv4_iface.network.prefixlen,
        ipv4_gateway=ipv4_gateway,
        dns_ipv4=dns_ipv4,
        default_route=default_route,
    )


def parse_tpap_reply_ipv6(message: ControlMessage) -> Ipv6AddressAssignment:
    if message.command != "TPAP-REPLY" or (message.get("IP-Protocol") or "").strip().lower() != "ipv6":
        raise ProtocolError(f"Expected TPAP-REPLY IPv6, got {message.command} ({message.get('IP-Protocol')})")
    try:
        ipv6_iface = ipaddress.IPv6Interface(message.get("IPv6") or "")
        ipv6_gateway = ipaddress.IPv6Address(message.get("IPv6-Gateway") or "")
        raw_prefix6 = message.get("IPv6-Prefix")
        ipv6_network = (
            ipaddress.IPv6Network(raw_prefix6, strict=False)
            if raw_prefix6
            else ipv6_iface.network
        )
        dns_ipv6 = _parse_csv_ips(message.get("DNS-IPv6"), 6)
    except ValueError as exc:
        raise ProtocolError(f"Malformed TPAP-REPLY-IPv6 fields: {exc}") from exc
    default_route = (message.get("Default-Route") or "yes").strip().lower() in {"yes", "true", "1"}
    return Ipv6AddressAssignment(
        ipv6=ipv6_iface.ip,
        ipv6_prefix=ipv6_iface.network.prefixlen,
        ipv6_gateway=ipv6_gateway,
        ipv6_network=ipv6_network,
        dns_ipv6=dns_ipv6,
        default_route=default_route,
    )
