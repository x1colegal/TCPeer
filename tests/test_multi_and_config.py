import asyncio
import ipaddress
from pathlib import Path
from types import SimpleNamespace

from tcppeer.address_negotiation import parse_ra
from tcppeer.config import ClientConfig, ConfigurationError, ServerConfig
from tcppeer.exit_node import ExitNodeFirewall, HostIpv6Isolation
from tcppeer.ra import build_router_advertisement
from tcppeer.transport import resolve_tcp_endpoints


def test_coordinator_dns_vs_manual_ips() -> None:
    # Literal IP rejected in DNS-only mode
    try:
        ClientConfig(
            coordinator_address="2001:db8::1",
            coordinator_port=7443,
            network="home",
            peer_id="c1",
            secret="sec",
            target_peer="s1",
        )
        raise AssertionError("Expected ConfigurationError for literal IP in DNS mode")
    except ConfigurationError:
        pass

    # Manual IPv6-only mode succeeds without IPv4
    cfg = ClientConfig(
        coordinator_address="",
        coordinator_port=7443,
        network="home",
        peer_id="c1",
        secret="sec",
        target_peer="s1",
        coordinator_use_ips=True,
        coordinator_ipv6="2001:f00d:beef::1",
    )
    endpoints = asyncio.run(
        resolve_tcp_endpoints(
            cfg.coordinator_address,
            cfg.coordinator_port,
            use_ips=cfg.coordinator_use_ips,
            ipv4=cfg.coordinator_ipv4,
            ipv6=cfg.coordinator_ipv6,
        )
    )
    assert len(endpoints) == 1
    assert endpoints[0][4][0] == "2001:f00d:beef::1"


def test_custom_fallback_blocks_and_multi_instance_isolation() -> None:
    # Public IPv4 fallback rejected
    try:
        ServerConfig(
            coordinator_address="x1colegal.com",
            coordinator_port=7443,
            network="home",
            peer_id="s1",
            secret="sec",
            ipv4_subnet=ipaddress.ip_network("8.8.8.0/24"),
            server_ipv4=ipaddress.ip_address("8.8.8.1"),
            pool_start=ipaddress.ip_address("8.8.8.10"),
            pool_end=ipaddress.ip_address("8.8.8.20"),
        )
        raise AssertionError("Expected ConfigurationError for public IPv4 fallback")
    except ConfigurationError:
        pass

    # GUA IPv6 fallback + custom RFC1918 IPv4 fallback + secondary TUN accepted
    srv = ServerConfig(
        coordinator_address="x1colegal.com",
        coordinator_port=7443,
        network="home",
        peer_id="s2",
        secret="sec",
        tun_name="tcppeer1",
        direct_port=7454,
        ipv4_subnet=ipaddress.ip_network("172.16.40.0/24"),
        server_ipv4=ipaddress.ip_address("172.16.40.1"),
        pool_start=ipaddress.ip_address("172.16.40.10"),
        pool_end=ipaddress.ip_address("172.16.40.250"),
        ipv6_prefix=ipaddress.ip_network("2001:f00d:beef:7f00::/64"),
        server_ipv6=ipaddress.ip_address("2001:f00d:beef:7f00::1"),
        exit_node_enabled=False,
    )
    assert srv.effective_admin_socket() == Path("/run/tcppeer/tcppeer1-admin.sock")

    iso = HostIpv6Isolation("tcppeer1")
    assert iso.table_name == "tcppeer_input_tcppeer1"

    fw = ExitNodeFirewall(srv, "tcppeer1")
    rules = fw._ruleset()
    assert "table inet tcppeer_input_tcppeer1" in rules
    assert "tcppeer_forward" not in rules
    assert "tcppeer_nat44" not in rules
    assert "tcppeer_nat66" not in rules


def test_ra_router_lifetime_zero_signals_no_internet() -> None:
    pkt = build_router_advertisement(
        ipaddress.IPv6Address("2001:db8:1::1"),
        ipaddress.IPv6Network("2001:db8:1::/64"),
        router_lifetime=0,
        preferred_lifetime=3600,
        valid_lifetime=86400,
    )
    lease = parse_ra(pkt, 0x1234)
    assert lease is not None
    assert lease.router_lifetime == 0

