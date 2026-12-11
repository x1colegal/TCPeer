"""Interactive TCPeer configuration and systemd installer."""

from __future__ import annotations

import getpass
import ipaddress
from importlib import resources
import os
from pathlib import Path
import pwd
import grp
import shutil
import subprocess
import sys
import uuid

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tcppeer.config import (
    ClientConfig,
    CoordinatorConfig,
    ServerConfig,
    is_private_ipv4_subnet,
    is_valid_ipv6_fallback_prefix,
)

def ask(prompt: str, default: str | None = None, secret: bool = False) -> str:
    suffix = f" [{default}]" if default is not None else ""
    while True:
        value = (getpass.getpass if secret else input)(f"{prompt}{suffix}: ").strip()
        if value:
            return value
        if default is not None:
            return default
        print("A value is required.")


def ask_yes_no(prompt: str, default: bool = False) -> bool:
    marker = "Y/n" if default else "y/N"
    value = input(f"{prompt} [{marker}]: ").strip().casefold()
    return default if not value else value in {"y", "yes"}


def quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def ask_coordinator_settings() -> tuple[str, bool, str, str]:
    """Prompt for DNS-only or manual IPv4/IPv6 coordinator addresses."""
    use_ips = ask_yes_no("Use IPv4/IPv6 Coordinator Addresses instead of DNS", False)
    if not use_ips:
        while True:
            dns_name = ask("Coordinator DNS name")
            try:
                ipaddress.ip_address(dns_name.strip("[]"))
                print("DNS mode only accepts a hostname, not an IP literal.")
                continue
            except ValueError:
                return dns_name, False, "", ""
    while True:
        coord_v4 = ask("Coordinator IPv4 address (empty disables IPv4)", "")
        coord_v6 = ask("Coordinator IPv6 address (empty disables IPv6)", "")
        if not coord_v4 and not coord_v6:
            print("Enter at least one of Coordinator IPv4 or Coordinator IPv6.")
            continue
        return "", True, coord_v4, coord_v6


def _next_available_tun() -> str:
    used: set[str] = set()
    config_dir = Path("/etc/tcppeer")
    if config_dir.is_dir():
        import tomllib
        for cfg in config_dir.glob("*.toml"):
            try:
                with cfg.open("rb") as source:
                    name = str(tomllib.load(source).get("interface", {}).get("name", "")).strip()
                    if name:
                        used.add(name)
            except (OSError, ValueError):
                pass
    idx = 0
    while f"tcppeer{idx}" in used:
        idx += 1
    return f"tcppeer{idx}"


def _next_available_port(default_port: int = 7444) -> int:
    used: set[int] = set()
    config_dir = Path("/etc/tcppeer")
    if config_dir.is_dir():
        import tomllib
        for cfg in config_dir.glob("*.toml"):
            try:
                with cfg.open("rb") as source:
                    data = tomllib.load(source)
                    for section in ("direct", "listen"):
                        p = data.get(section, {}).get("port")
                        if isinstance(p, int):
                            used.add(p)
            except (OSError, ValueError):
                pass
    port = default_port
    while port in used:
        port += 10
    return port


def _default_ipv4_hosts(subnet: ipaddress.IPv4Network) -> tuple[str, str, str]:
    hosts = list(subnet.hosts())
    if len(hosts) < 3:
        raise ValueError("IPv4 subnet is too small")
    server4 = str(hosts[0])
    pool_start = str(hosts[9] if len(hosts) > 10 else hosts[1])
    pool_end = str(hosts[249] if len(hosts) > 250 else hosts[-1])
    return server4, pool_start, pool_end


def coordinator_text(instance: str | None = None) -> tuple[str, Path]:
    ipv4 = ask("IPv4 listen address", "0.0.0.0")
    ipv6 = ask("IPv6 listen address", "::")
    default_port = "7443" if not instance else str(_next_available_port(7443))
    port = int(ask("TCP listen port", default_port))
    network = ask("Network name", "home")
    secret = ask("Network secret", secret=True)
    log_level = ask("Log level", "INFO").upper()
    default_db = (
        f"/var/lib/tcppeer/coordinator-{instance}/state.db"
        if instance else "/var/lib/tcppeer/coordinator/state.db"
    )
    state_db = Path(ask("Persistent device database", default_db))
    default_sock = (
        f"/run/tcppeer/coordinator-{instance}-admin.sock"
        if instance else "/run/tcppeer/coordinator-admin.sock"
    )
    admin_socket = Path(ask("Admin UNIX socket path", default_sock))
    config = CoordinatorConfig(
        listen_ipv4=ipv4, listen_ipv6=ipv6, port=port,
        networks={network: secret}, log_level=log_level,
        state_db=state_db, admin_socket=admin_socket,
    )
    if not 1 <= config.port <= 65535:
        raise ValueError("TCP port must be between 1 and 65535")
    return f"""# TCPeer coordinator configuration. Only the Secret Key proof is protected.
[listen]
ipv4 = {quote(ipv4)}
ipv6 = {quote(ipv6)}
port = {port}

[auth.networks]
{quote(network)} = {quote(secret)}

[paths]
state_db = {quote(str(state_db))}
admin_socket = {quote(str(admin_socket))}

[runtime]
log_level = {quote(log_level)}
max_message_size = 16384
keepalive_seconds = 15
""", state_db


def automatic_client_peer_id(instance: str | None = None) -> str:
    """Reuse an installed Client identity or generate an Android-style random ID."""
    name = f"client-{instance}.toml" if instance else "client.toml"
    existing = Path("/etc/tcppeer") / name
    try:
        import tomllib
        with existing.open("rb") as source:
            peer_id = str(tomllib.load(source).get("identity", {}).get("peer_id", "")).strip()
        if peer_id:
            return peer_id
    except (OSError, ValueError, TypeError):
        pass
    return f"linux_client-{uuid.uuid4()}"


def automatic_server_peer_id(instance: str | None = None) -> str:
    """Use the Linux device hostname (plus instance suffix if named) as the Server identity."""
    hostname = os.uname().nodename.strip()
    if instance:
        hostname = f"{hostname}-{instance}"
    peer_id = "".join(char if 32 <= ord(char) <= 126 else "-" for char in hostname)[:64]
    return peer_id or f"linux_server-{uuid.uuid4()}"


def client_text(instance: str | None = None) -> tuple[str, Path]:
    coordinator, coord_use_ips, coord_v4, coord_v6 = ask_coordinator_settings()
    coordinator_port = int(ask("Coordinator TCP port", "7443"))
    network = ask("Network name", "home")
    peer_id = automatic_client_peer_id(instance)
    secret = ask("Network secret", secret=True)
    target_peer = ask("Peer/Exit Node Peer ID used for address assignment")
    use_exit_node = ask_yes_no("Route Internet and DNS through this Exit Node", False)
    direct_ipv4 = ask("Direct IPv4 address (empty auto-detects)", "")
    direct_ipv6 = ask("Direct IPv6 address (empty auto-detects)", "")
    default_direct_port = "7444" if not instance else str(_next_available_port(7444))
    direct_port = int(ask("Direct TCP port", default_direct_port))
    default_tun = _next_available_tun() if instance else "tcppeer0"
    tun_name = ask("TUN interface", default_tun)
    mtu = int(ask("MTU", "1400"))
    default_db = (
        f"/var/lib/tcppeer/client-{instance}/state.db"
        if instance else "/var/lib/tcppeer/client/state.db"
    )
    state_db = Path(ask("SQLite state path", default_db))
    default_sock = (
        f"/run/tcppeer/{tun_name}-admin.sock"
        if tun_name != "tcppeer0" else "/run/tcppeer/client-admin.sock"
    )
    admin_socket = Path(ask("Admin UNIX socket path", default_sock))
    log_level = ask("Log level", "INFO").upper()
    ClientConfig(
        coordinator_address=coordinator,
        coordinator_port=coordinator_port,
        network=network,
        peer_id=peer_id,
        secret=secret,
        target_peer=target_peer,
        coordinator_use_ips=coord_use_ips,
        coordinator_ipv4=coord_v4 or None,
        coordinator_ipv6=coord_v6 or None,
        use_exit_node=use_exit_node,
        direct_ipv4=direct_ipv4 or None,
        direct_ipv6=direct_ipv6 or None,
        direct_port=direct_port,
        tun_name=tun_name,
        mtu=mtu,
        state_db=state_db,
        admin_socket=admin_socket,
        log_level=log_level,
    )
    return f"""# TCPeer Linux client configuration. Only the Secret Key proof is protected.
[coordinator]
address = {quote(coordinator)}
port = {coordinator_port}
use_ips = {str(coord_use_ips).lower()}
ipv4 = {quote(coord_v4)}
ipv6 = {quote(coord_v6)}

[identity]
network = {quote(network)}
peer_id = {quote(peer_id)}
secret = {quote(secret)}

[direct]
ipv4 = {quote(direct_ipv4)}
ipv6 = {quote(direct_ipv6)}
port = {direct_port}
target_peer = {quote(target_peer)}

[interface]
name = {quote(tun_name)}
mtu = {mtu}

[routing]
use_exit_node = {str(use_exit_node).lower()}

[paths]
state_db = {quote(str(state_db))}
admin_socket = {quote(str(admin_socket))}

[runtime]
log_level = {quote(log_level)}
""", state_db


def server_text(instance: str | None = None) -> tuple[str, Path]:
    coordinator, coord_use_ips, coord_v4, coord_v6 = ask_coordinator_settings()
    coordinator_port = int(ask("Coordinator TCP port", "7443"))
    network = ask("Network name", "home")
    peer_id = automatic_server_peer_id(instance)
    secret = ask("Network secret", secret=True)
    direct_ipv4 = ask("Direct IPv4 address (empty means none)", "")
    direct_ipv6 = ask("Direct IPv6 address (empty means none)", "")
    default_direct_port = "7444" if not instance else str(_next_available_port(7444))
    direct_port = int(ask("Direct TCP port", default_direct_port))
    target_peer = ask("Preferred peer ID (empty waits for coordination)", "")
    default_tun = _next_available_tun() if instance else "tcppeer0"
    tun_name = ask("TUN interface", default_tun)
    mtu = int(ask("MTU", "1400"))
    while True:
        subnet = ipaddress.ip_network(ask("Fallback IPv4 subnet (private RFC 1918 only)", "10.50.0.0/24"), strict=False)
        if not is_private_ipv4_subnet(subnet):
            print("Fallback IPv4 subnet must be within RFC 1918 private space (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16).")
            continue
        break
    def_srv4, def_start4, def_end4 = _default_ipv4_hosts(subnet)
    server4 = ipaddress.ip_address(ask("Server IPv4", def_srv4))
    pool_start = ipaddress.ip_address(ask("DHCP pool start", def_start4))
    pool_end = ipaddress.ip_address(ask("DHCP pool end", def_end4))
    lease = int(ask("DHCP lease time in seconds", "86400"))
    while True:
        prefix6 = ipaddress.ip_network(ask("Fallback IPv6 SLAAC /64 prefix (ULA or GUA)", "fdfe:cafe:cafe::/64"), strict=False)
        if not is_valid_ipv6_fallback_prefix(prefix6):
            print("Fallback IPv6 prefix must be a unicast /64 (ULA or GUA).")
            continue
        break
    def_srv6 = str(ipaddress.IPv6Address(int(prefix6.network_address) + 1))
    server6 = ipaddress.ip_address(ask("Server IPv6", def_srv6))
    ra_interval = int(ask("RA interval in seconds", "30"))
    router_lifetime = int(ask("Router lifetime in seconds", "1800"))
    preferred = int(ask("Prefix preferred lifetime in seconds", "3600"))
    valid = int(ask("Prefix valid lifetime in seconds", "86400"))
    exit_node_enabled = ask_yes_no("Share Internet through this Exit Node", True)
    if exit_node_enabled:
        dns = [
            item.strip()
            for item in ask(
                "DNS override, comma-separated (empty auto-detects upstream)",
                "",
            ).split(",")
            if item.strip()
        ]
        nat44 = ask_yes_no("Enable nftables NAT44 masquerade", True)
        nat66 = ask_yes_no("Enable nftables NAT66 masquerade", True)
        software_flow_offload = ask_yes_no("Enable nftables software flow offloading", True)
    else:
        dns = []
        nat44 = False
        nat66 = False
        software_flow_offload = False
    log_level = ask("Log level", "INFO").upper()
    default_db = (
        f"/var/lib/tcppeer/server-{instance}/state.db"
        if instance else "/var/lib/tcppeer/server/state.db"
    )
    state_db = Path(ask("SQLite state path", default_db))
    default_sock = (
        f"/run/tcppeer/{tun_name}-admin.sock"
        if tun_name != "tcppeer0" else "/run/tcppeer/server-admin.sock"
    )
    admin_socket = Path(ask("Admin UNIX socket path", default_sock))
    ServerConfig(
        coordinator_address=coordinator, coordinator_port=coordinator_port,
        coordinator_use_ips=coord_use_ips,
        coordinator_ipv4=coord_v4 or None, coordinator_ipv6=coord_v6 or None,
        network=network, peer_id=peer_id, secret=secret,
        direct_ipv4=direct_ipv4 or None, direct_ipv6=direct_ipv6 or None,
        direct_port=direct_port, tun_name=tun_name, mtu=mtu,
        ipv4_subnet=subnet, server_ipv4=server4, pool_start=pool_start,
        pool_end=pool_end, lease_seconds=lease, ipv6_prefix=prefix6,
        server_ipv6=server6, ra_interval_seconds=ra_interval,
        router_lifetime_seconds=router_lifetime,
        preferred_lifetime_seconds=preferred, valid_lifetime_seconds=valid,
        dns=tuple(dns), state_db=state_db, admin_socket=admin_socket, log_level=log_level,
        target_peer=target_peer or None,
        exit_node_enabled=exit_node_enabled, nat44=nat44, nat66=nat66,
        software_flow_offload=software_flow_offload,
    )
    dns_text = ", ".join(quote(item) for item in dns)
    content = f"""# TCPeer server configuration. Only the Secret Key proof is protected.
[coordinator]
address = {quote(coordinator)}
port = {coordinator_port}
use_ips = {str(coord_use_ips).lower()}
ipv4 = {quote(coord_v4)}
ipv6 = {quote(coord_v6)}

[identity]
network = {quote(network)}
peer_id = {quote(peer_id)}
secret = {quote(secret)}

[direct]
ipv4 = {quote(direct_ipv4)}
ipv6 = {quote(direct_ipv6)}
port = {direct_port}
target_peer = {quote(target_peer)}

[interface]
name = {quote(tun_name)}
mtu = {mtu}

[exit_node]
enabled = {str(exit_node_enabled).lower()}
nat44 = {str(nat44).lower()}
nat66 = {str(nat66).lower()}
software_flow_offload = {str(software_flow_offload).lower()}

[ipv4]
subnet = {quote(str(subnet))}
server = {quote(str(server4))}
pool_start = {quote(str(pool_start))}
pool_end = {quote(str(pool_end))}
lease_seconds = {lease}

[ipv6]
prefix = {quote(str(prefix6))}
server = {quote(str(server6))}
ra_interval_seconds = {ra_interval}
router_lifetime_seconds = {router_lifetime}
preferred_lifetime_seconds = {preferred}
valid_lifetime_seconds = {valid}
dns = [{dns_text}]

[paths]
state_db = {quote(str(state_db))}
admin_socket = {quote(str(admin_socket))}

[runtime]
log_level = {quote(log_level)}
"""
    return content, state_db


def install(component: str, content: str, state_db: Path | None, user: str, group: str, instance: str | None = None) -> None:
    pwd.getpwnam(user)
    grp.getgrnam(group)
    command_name = f"tcppeer-{component}"
    executable = shutil.which(command_name)
    devices_missing = component == "coordinator" and shutil.which("tcppeer-devices") is None
    if executable is None or devices_missing:
        project_root = Path(__file__).resolve().parents[2]
        if not (project_root / "pyproject.toml").is_file():
            raise FileNotFoundError(f"{command_name} is not installed and the TCPeer source tree was not found")
        print("Installing TCPeer command-line tools from the current source tree...")
        subprocess.run(
            (sys.executable, "-m", "pip", "install", "--break-system-packages", "--upgrade", str(project_root)),
            check=True,
        )
        executable = shutil.which(command_name)
    if executable is None or (component == "coordinator" and shutil.which("tcppeer-devices") is None):
        raise FileNotFoundError("TCPeer command-line installation completed but required commands are unavailable")
    config_dir = Path("/etc/tcppeer")
    config_dir.mkdir(mode=0o750, parents=True, exist_ok=True)
    config_dir.chmod(0o750)
    shutil.chown(config_dir, group=group)
    config_name = f"{component}-{instance}.toml" if instance else f"{component}.toml"
    config_path = config_dir / config_name
    config_path.write_text(content, encoding="ascii")
    config_path.chmod(0o640)
    if state_db is not None:
        state_db.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
        shutil.chown(state_db.parent, user=user, group=group)
    template_name = f"tcppeer-{component}@.service" if instance else f"tcppeer-{component}.service"
    unit_name = f"tcppeer-{component}@{instance}.service" if instance else f"tcppeer-{component}.service"
    unit_target = Path("/etc/systemd/system") / template_name
    unit_text = resources.files("tcppeer").joinpath("systemd", template_name).read_text(encoding="ascii")
    unit_text = unit_text.replace("User=tcppeer", f"User={user}").replace("Group=tcppeer", f"Group={group}")
    unit_text = unit_text.replace(f"/usr/local/bin/{command_name}", executable)
    unit_target.write_text(unit_text, encoding="ascii")
    shutil.chown(config_path, group=group)
    if component in {"server", "client"}:
        sysctl_path = Path("/etc/sysctl.d/90-tcppeer.conf")
        sysctl_path.write_text(
            "# TCPeer direct TCP socket buffers\n"
            "net.core.rmem_max = 8388608\n"
            "net.core.wmem_max = 8388608\n",
            encoding="ascii",
        )
        sysctl_path.chmod(0o644)
        subprocess.run(("sysctl", "-q", "-p", str(sysctl_path)), check=True)
    subprocess.run(("systemctl", "daemon-reload"), check=True)
    print(f"Installed {config_path} and {unit_target}.")
    if ask_yes_no(f"Enable and start {unit_name} now"):
        subprocess.run(("systemctl", "enable", "--now", unit_name), check=True)
    if component in {"server", "client"}:
        import tomllib
        peer_id = str(tomllib.loads(content)["identity"]["peer_id"])
        role = "Exit Node / Server" if component == "server" else "Linux Client"
        print(f"{role} Peer ID: {peer_id}")


def main() -> None:
    if os.geteuid() != 0:
        raise SystemExit(
            "TCPeer configurator must run as root. Use: sudo python3 configure.py"
        )
    print("Which component do you want to configure?")
    print("1. Coordinator")
    print("2. Exit Node / Server")
    print("3. Client")
    selection = ask("Selection")
    if selection not in {"1", "2", "3"}:
        raise SystemExit("Selection must be 1, 2, or 3.")
    component = {"1": "coordinator", "2": "server", "3": "client"}[selection]
    config_dir = Path("/etc/tcppeer")
    default_exists = (config_dir / f"{component}.toml").is_file()
    if default_exists:
        n = 2
        while (config_dir / f"{component}-{n}.toml").is_file():
            n += 1
        suggested_instance = str(n)
        raw_instance = ask(
            f"Instance name ({component}.toml already exists; use 'default' to overwrite)",
            suggested_instance,
        )
        instance = None if raw_instance == "default" else ("".join(c for c in raw_instance if c.isalnum() or c in "-_") or suggested_instance)
    else:
        raw_instance = ask("Instance name (empty for default)", "")
        instance = "".join(c for c in raw_instance if c.isalnum() or c in "-_") or None
    user = ask("Linux user", "tcppeer")
    group = ask("Linux group", "tcppeer")
    try:
        if component == "coordinator":
            content, state_db = coordinator_text(instance)
            install(component, content, state_db, user, group, instance)
        elif component == "server":
            content, state_db = server_text(instance)
            install(component, content, state_db, user, group, instance)
        else:
            content, state_db = client_text(instance)
            install(component, content, state_db, user, group, instance)
    except (ValueError, OSError, subprocess.CalledProcessError, KeyError) as exc:
        raise SystemExit(f"Configuration failed: {exc}") from exc


if __name__ == "__main__":
    main()
