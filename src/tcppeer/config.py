"""TOML configuration models and validation."""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
from pathlib import Path
import tomllib
import sys
from typing import Any


_RFC1918_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def is_private_ipv4_subnet(subnet: ipaddress.IPv4Network) -> bool:
    return any(subnet.subnet_of(net) for net in _RFC1918_NETWORKS)


def is_valid_ipv6_fallback_prefix(prefix: ipaddress.IPv6Network) -> bool:
    if prefix.prefixlen != 64:
        return False
    return not (
        prefix.is_multicast
        or prefix.is_link_local
        or prefix.is_loopback
        or prefix.is_unspecified
    )


def _validate_coordinator_settings(
    address: str,
    use_ips: bool,
    ipv4: str | None,
    ipv6: str | None,
) -> None:
    if use_ips:
        if not ipv4 and not ipv6:
            raise ConfigurationError("at least one of coordinator IPv4 or IPv6 is required when use_ips is enabled")
        if ipv4:
            try:
                parsed4 = ipaddress.ip_address(ipv4.strip())
            except ValueError as exc:
                raise ConfigurationError(f"invalid coordinator IPv4 address: {ipv4}") from exc
            if not isinstance(parsed4, ipaddress.IPv4Address):
                raise ConfigurationError(f"coordinator.ipv4 must be an IPv4 address: {ipv4}")
        if ipv6:
            cleaned6 = ipv6.strip().strip("[]")
            try:
                parsed6 = ipaddress.ip_address(cleaned6)
            except ValueError as exc:
                raise ConfigurationError(f"invalid coordinator IPv6 address: {ipv6}") from exc
            if not isinstance(parsed6, ipaddress.IPv6Address):
                raise ConfigurationError(f"coordinator.ipv6 must be an IPv6 address: {ipv6}")
        return

    cleaned = address.strip()
    if not cleaned:
        raise ConfigurationError("coordinator DNS name is required")
    if "://" in cleaned:
        raise ConfigurationError("coordinator address must be a DNS name, not a URL")
    try:
        ipaddress.ip_address(cleaned.strip("[]"))
    except ValueError:
        return
    raise ConfigurationError(
        "coordinator.address only accepts a DNS name; enable coordinator.use_ips for literal IPv4/IPv6 addresses"
    )


class ConfigurationError(ValueError):
    """Raised when a TCPeer configuration is invalid."""


def _table(data: dict[str, Any], name: str) -> dict[str, Any]:
    value = data.get(name, {})
    if not isinstance(value, dict):
        raise ConfigurationError(f"{name} must be a TOML table")
    return value


def _port(value: Any, name: str) -> int:
    try:
        result = int(value)
    except (TypeError, ValueError) as exc:
        raise ConfigurationError(f"{name} must be an integer") from exc
    if not 1 <= result <= 65535:
        raise ConfigurationError(f"{name} must be between 1 and 65535")
    return result


@dataclass(frozen=True)
class CoordinatorConfig:
    listen_ipv4: str | None = "0.0.0.0"
    listen_ipv6: str | None = "::"
    port: int = 7443
    networks: dict[str, str] = field(default_factory=dict)
    log_level: str = "INFO"
    max_message_size: int = 16384
    keepalive_seconds: int = 15
    state_db: Path = Path("/var/lib/tcppeer/coordinator/state.tpsf")
    admin_socket: Path | None = None

    def effective_admin_socket(self) -> Path:
        if self.admin_socket is not None:
            return self.admin_socket
        if self.port != 7443:
            return Path(f"/run/tcppeer/coordinator-{self.port}-admin.sock")
        return Path("/run/tcppeer/coordinator-admin.sock")
    @classmethod
    def from_file(cls, path: str | Path) -> "CoordinatorConfig":
        with Path(path).open("rb") as source:
            data = tomllib.load(source)
        listen = _table(data, "listen")
        auth = _table(data, "auth")
        runtime = _table(data, "runtime")
        paths = _table(data, "paths")
        networks = auth.get("networks", {})
        if not isinstance(networks, dict) or not networks:
            raise ConfigurationError("auth.networks must contain at least one network secret")
        return cls(
            listen_ipv4=listen.get("ipv4"),
            listen_ipv6=listen.get("ipv6"),
            port=_port(listen.get("port", 7443), "listen.port"),
            networks={str(k): str(v) for k, v in networks.items()},
            log_level=str(runtime.get("log_level", "INFO")).upper(),
            max_message_size=int(runtime.get("max_message_size", 16384)),
            keepalive_seconds=int(runtime.get("keepalive_seconds", 15)),
            state_db=Path(paths.get("state_db", "/var/lib/tcppeer/coordinator/state.tpsf")),
            admin_socket=Path(paths["admin_socket"]) if paths.get("admin_socket") else None,
        )


@dataclass(frozen=True)
class ServerConfig:
    coordinator_address: str
    coordinator_port: int
    network: str
    peer_id: str
    secret: str
    coordinator_use_ips: bool = False
    coordinator_ipv4: str | None = None
    coordinator_ipv6: str | None = None
    direct_ipv4: str | None = None
    direct_ipv6: str | None = None
    direct_port: int = 7444
    tun_name: str = "tcppeer0"
    mtu: int = 1400
    ipv4_subnet: ipaddress.IPv4Network = ipaddress.ip_network("10.50.0.0/24")
    server_ipv4: ipaddress.IPv4Address = ipaddress.ip_address("10.50.0.1")
    pool_start: ipaddress.IPv4Address = ipaddress.ip_address("10.50.0.10")
    pool_end: ipaddress.IPv4Address = ipaddress.ip_address("10.50.0.250")
    lease_seconds: int = 86400
    ipv6_prefix: ipaddress.IPv6Network = ipaddress.ip_network("fdfe:cafe:cafe::/64")
    server_ipv6: ipaddress.IPv6Address = ipaddress.ip_address("fdfe:cafe:cafe::1")
    ra_interval_seconds: int = 30
    router_lifetime_seconds: int = 1800
    preferred_lifetime_seconds: int = 3600
    valid_lifetime_seconds: int = 86400
    dns: tuple[str, ...] = ()
    state_db: Path = Path("/var/lib/tcppeer/server/state.tpsf")
    admin_socket: Path | None = None
    log_level: str = "INFO"
    target_peer: str | None = None
    exit_node_enabled: bool = True
    nat44: bool = True
    nat66: bool = True
    software_flow_offload: bool = True

    def effective_admin_socket(self, default_name: str = "server-admin.sock") -> Path:
        if self.admin_socket is not None:
            return self.admin_socket
        if self.tun_name != "tcppeer0":
            return Path(f"/run/tcppeer/{self.tun_name}-admin.sock")
        return Path(f"/run/tcppeer/{default_name}")

    def __post_init__(self) -> None:
        _validate_coordinator_settings(
            self.coordinator_address,
            self.coordinator_use_ips,
            self.coordinator_ipv4,
            self.coordinator_ipv6,
        )
        if not self.peer_id or any(ord(c) > 127 for c in self.peer_id):
            raise ConfigurationError("peer ID must be non-empty ASCII")
        if not is_private_ipv4_subnet(self.ipv4_subnet):
            raise ConfigurationError("IPv4 fallback subnet must be a private RFC 1918 network")
        if self.server_ipv4 not in self.ipv4_subnet:
            raise ConfigurationError("server IPv4 address is outside the IPv4 subnet")
        if self.pool_start not in self.ipv4_subnet or self.pool_end not in self.ipv4_subnet:
            raise ConfigurationError("DHCP pool is outside the IPv4 subnet")
        if int(self.pool_start) > int(self.pool_end):
            raise ConfigurationError("DHCP pool start is after its end")
        if self.server_ipv4 >= self.pool_start and self.server_ipv4 <= self.pool_end:
            raise ConfigurationError("DHCP pool contains the server IPv4 address")
        if not is_valid_ipv6_fallback_prefix(self.ipv6_prefix):
            raise ConfigurationError("SLAAC fallback prefix must be a unicast IPv6 /64 (ULA or GUA)")
        if self.server_ipv6 not in self.ipv6_prefix:
            raise ConfigurationError("server IPv6 address is outside the IPv6 prefix")
        if not 576 <= self.mtu <= 65535:
            raise ConfigurationError("MTU must be between 576 and 65535")

    @classmethod
    def from_file(cls, path: str | Path) -> "ServerConfig":
        with Path(path).open("rb") as source:
            data = tomllib.load(source)
        coordinator = _table(data, "coordinator")
        identity = _table(data, "identity")
        interface = _table(data, "interface")
        direct = _table(data, "direct")
        ipv4 = _table(data, "ipv4")
        ipv6 = _table(data, "ipv6")
        paths = _table(data, "paths")
        runtime = _table(data, "runtime")
        exit_node = _table(data, "exit_node")
        use_ips = bool(coordinator.get("use_ips", False))
        try:
            return cls(
                coordinator_address=str(coordinator.get("address", "") if use_ips else coordinator["address"]),
                coordinator_port=_port(coordinator.get("port", 7443), "coordinator.port"),
                coordinator_use_ips=use_ips,
                coordinator_ipv4=(str(coordinator["ipv4"]).strip() or None) if coordinator.get("ipv4") else None,
                coordinator_ipv6=(str(coordinator["ipv6"]).strip() or None) if coordinator.get("ipv6") else None,
                network=str(identity["network"]),
                peer_id=str(identity["peer_id"]),
                secret=str(identity["secret"]),
                direct_ipv4=direct.get("ipv4") or None,
                direct_ipv6=direct.get("ipv6") or None,
                direct_port=_port(direct.get("port", 7444), "direct.port"),
                tun_name=str(interface.get("name", "tcppeer0")),
                mtu=int(interface.get("mtu", 1400)),
                ipv4_subnet=ipaddress.ip_network(ipv4.get("subnet", "10.50.0.0/24")),
                server_ipv4=ipaddress.ip_address(ipv4.get("server", "10.50.0.1")),
                pool_start=ipaddress.ip_address(ipv4.get("pool_start", "10.50.0.10")),
                pool_end=ipaddress.ip_address(ipv4.get("pool_end", "10.50.0.250")),
                lease_seconds=int(ipv4.get("lease_seconds", 86400)),
                ipv6_prefix=ipaddress.ip_network(ipv6.get("prefix", "fdfe:cafe:cafe::/64")),
                server_ipv6=ipaddress.ip_address(ipv6.get("server", "fdfe:cafe:cafe::1")),
                ra_interval_seconds=int(ipv6.get("ra_interval_seconds", 30)),
                router_lifetime_seconds=int(ipv6.get("router_lifetime_seconds", 1800)),
                preferred_lifetime_seconds=int(ipv6.get("preferred_lifetime_seconds", 3600)),
                valid_lifetime_seconds=int(ipv6.get("valid_lifetime_seconds", 86400)),
                dns=tuple(str(item) for item in ipv6.get("dns", [])),
                state_db=Path(paths.get("state_db", "/var/lib/tcppeer/server/state.tpsf")),
                admin_socket=Path(paths["admin_socket"]) if paths.get("admin_socket") else None,
                log_level=str(runtime.get("log_level", "INFO")).upper(),
                target_peer=direct.get("target_peer") or None,
                exit_node_enabled=bool(exit_node.get("enabled", True)),
                nat44=bool(exit_node.get("nat44", True)),
                nat66=bool(exit_node.get("nat66", True)),
                software_flow_offload=bool(exit_node.get("software_flow_offload", True)),
            )
        except KeyError as exc:
            raise ConfigurationError(f"missing required setting: {exc.args[0]}") from exc


def _parse_toml_cli_value(raw: str) -> object:
    lowered = raw.strip().casefold()
    if lowered in {"true", "yes"}:
        return True
    if lowered in {"false", "no"}:
        return False
    if raw.strip().startswith("[") and raw.strip().endswith("]"):
        inner = raw.strip()[1:-1].strip()
        if not inner:
            return []
        return [_parse_toml_cli_value(item.strip().strip("\"'")) for item in inner.split(",")]
    try:
        return int(raw.strip())
    except ValueError:
        return raw


def _format_toml_cli_value(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, list):
        return "[" + ", ".join(_format_toml_cli_value(item) for item in value) + "]"
    escaped = str(value).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def apply_toml_settings(
    config_path: Path,
    updates: list[str],
    *,
    validator=None,
) -> dict[str, object]:
    """Update one or more section.key=value (or unambiguous key=value) entries in a TOML config."""
    text = config_path.read_text(encoding="utf-8")
    parsed = tomllib.loads(text)
    applied: dict[str, object] = {}
    lines = text.splitlines(keepends=True)

    for item in updates:
        if "=" not in item:
            raise ConfigurationError(f"Expected KEY=VALUE in --change-settings, got {item!r}")
        raw_key, raw_val = item.split("=", 1)
        raw_key = raw_key.strip()
        value = _parse_toml_cli_value(raw_val)
        if "." in raw_key:
            section, key = raw_key.split(".", 1)
        else:
            matches = [
                sec for sec, table in parsed.items()
                if isinstance(table, dict) and raw_key in table
            ]
            if len(matches) == 1:
                section, key = matches[0], raw_key
            elif len(matches) > 1:
                raise ConfigurationError(
                    f"Ambiguous setting {raw_key!r}; specify section.key ({', '.join(f'{m}.{raw_key}' for m in matches)})"
                )
            else:
                raise ConfigurationError(
                    f"Unknown setting {raw_key!r}; specify section.key=value"
                )

        formatted = f"{key} = {_format_toml_cli_value(value)}\n"
        current_section: str | None = None
        replaced = False
        section_end_idx: int | None = None
        for idx, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith("[") and stripped.endswith("]") and not stripped.startswith("[["):
                if current_section == section:
                    section_end_idx = idx
                    break
                current_section = stripped[1:-1].strip()
                continue
            if current_section == section and not stripped.startswith("#") and "=" in stripped:
                existing_key = stripped.split("=", 1)[0].strip()
                if existing_key == key:
                    lines[idx] = formatted
                    replaced = True
                    break
        if not replaced:
            if section_end_idx is not None:
                lines.insert(section_end_idx, formatted)
            elif current_section == section:
                lines.append(formatted)
            else:
                if lines and not lines[-1].endswith("\n"):
                    lines[-1] += "\n"
                lines.append(f"\n[{section}]\n{formatted}")
        parsed.setdefault(section, {})
        if isinstance(parsed[section], dict):
            parsed[section][key] = value
        applied[f"{section}.{key}"] = value

    new_text = "".join(lines)
    tmp_path = config_path.with_name(f".{config_path.name}.tmp")
    tmp_path.write_text(new_text, encoding="utf-8")
    try:
        if validator is not None:
            validator(tmp_path)
        else:
            tomllib.loads(new_text)
        tmp_path.replace(config_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return applied


@dataclass(frozen=True)
class ClientConfig:
    coordinator_address: str
    coordinator_port: int
    network: str
    peer_id: str
    secret: str
    target_peer: str
    coordinator_use_ips: bool = False
    coordinator_ipv4: str | None = None
    coordinator_ipv6: str | None = None
    use_exit_node: bool = False
    direct_ipv4: str | None = None
    direct_ipv6: str | None = None
    direct_port: int = 7444
    tun_name: str = "tcppeer0"
    mtu: int = 1400
    state_db: Path = Path("/var/lib/tcppeer/client/state.tpsf")
    admin_socket: Path | None = None
    log_level: str = "INFO"

    def effective_admin_socket(self, default_name: str = "client-admin.sock") -> Path:
        if self.admin_socket is not None:
            return self.admin_socket
        if self.tun_name != "tcppeer0":
            return Path(f"/run/tcppeer/{self.tun_name}-admin.sock")
        return Path(f"/run/tcppeer/{default_name}")

    def __post_init__(self) -> None:
        _validate_coordinator_settings(
            self.coordinator_address,
            self.coordinator_use_ips,
            self.coordinator_ipv4,
            self.coordinator_ipv6,
        )
        if not self.peer_id or any(ord(c) > 127 for c in self.peer_id):
            raise ConfigurationError("peer ID must be non-empty ASCII")
        if not self.target_peer:
            raise ConfigurationError("a peer/Exit Node ID is required to receive PeerNet addresses")
        if not 576 <= self.mtu <= 65535:
            raise ConfigurationError("MTU must be between 576 and 65535")

    @classmethod
    def from_file(cls, path: str | Path) -> "ClientConfig":
        with Path(path).open("rb") as source:
            data = tomllib.load(source)
        coordinator = _table(data, "coordinator")
        identity = _table(data, "identity")
        direct = _table(data, "direct")
        interface = _table(data, "interface")
        routing = _table(data, "routing")
        paths = _table(data, "paths")
        runtime = _table(data, "runtime")
        use_ips = bool(coordinator.get("use_ips", False))
        try:
            return cls(
                coordinator_address=str(coordinator.get("address", "") if use_ips else coordinator["address"]),
                coordinator_port=_port(coordinator.get("port", 7443), "coordinator.port"),
                coordinator_use_ips=use_ips,
                coordinator_ipv4=(str(coordinator["ipv4"]).strip() or None) if coordinator.get("ipv4") else None,
                coordinator_ipv6=(str(coordinator["ipv6"]).strip() or None) if coordinator.get("ipv6") else None,
                network=str(identity["network"]), peer_id=str(identity["peer_id"]),
                secret=str(identity["secret"]), target_peer=str(direct["target_peer"]),
                use_exit_node=bool(routing.get("use_exit_node", False)),
                direct_ipv4=direct.get("ipv4") or None, direct_ipv6=direct.get("ipv6") or None,
                direct_port=_port(direct.get("port", 7444), "direct.port"),
                tun_name=str(interface.get("name", "tcppeer0")), mtu=int(interface.get("mtu", 1400)),
                state_db=Path(paths.get("state_db", "/var/lib/tcppeer/client/state.tpsf")),
                admin_socket=Path(paths["admin_socket"]) if paths.get("admin_socket") else None,
                log_level=str(runtime.get("log_level", "INFO")).upper(),
            )
        except KeyError as exc:
            raise ConfigurationError(f"missing required setting: {exc.args[0]}") from exc


def _parse_toml_cli_value(raw: str) -> object:
    lowered = raw.strip().casefold()
    if lowered in {"true", "yes"}:
        return True
    if lowered in {"false", "no"}:
        return False
    if raw.strip().startswith("[") and raw.strip().endswith("]"):
        inner = raw.strip()[1:-1].strip()
        if not inner:
            return []
        return [_parse_toml_cli_value(item.strip().strip("\"'")) for item in inner.split(",")]
    try:
        return int(raw.strip())
    except ValueError:
        return raw


def _format_toml_cli_value(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, list):
        return "[" + ", ".join(_format_toml_cli_value(item) for item in value) + "]"
    escaped = str(value).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def apply_toml_settings(
    config_path: Path,
    updates: list[str],
    *,
    validator=None,
) -> dict[str, object]:
    """Update one or more section.key=value (or unambiguous key=value) entries in a TOML config."""
    text = config_path.read_text(encoding="utf-8")
    parsed = tomllib.loads(text)
    applied: dict[str, object] = {}
    lines = text.splitlines(keepends=True)

    for item in updates:
        if "=" not in item:
            raise ConfigurationError(f"Expected KEY=VALUE in --change-settings, got {item!r}")
        raw_key, raw_val = item.split("=", 1)
        raw_key = raw_key.strip()
        value = _parse_toml_cli_value(raw_val)
        if "." in raw_key:
            section, key = raw_key.split(".", 1)
        else:
            matches = [
                sec for sec, table in parsed.items()
                if isinstance(table, dict) and raw_key in table
            ]
            if len(matches) == 1:
                section, key = matches[0], raw_key
            elif len(matches) > 1:
                raise ConfigurationError(
                    f"Ambiguous setting {raw_key!r}; specify section.key ({', '.join(f'{m}.{raw_key}' for m in matches)})"
                )
            else:
                raise ConfigurationError(
                    f"Unknown setting {raw_key!r}; specify section.key=value"
                )

        formatted = f"{key} = {_format_toml_cli_value(value)}\n"
        current_section: str | None = None
        replaced = False
        section_end_idx: int | None = None
        for idx, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith("[") and stripped.endswith("]") and not stripped.startswith("[["):
                if current_section == section:
                    section_end_idx = idx
                    break
                current_section = stripped[1:-1].strip()
                continue
            if current_section == section and not stripped.startswith("#") and "=" in stripped:
                existing_key = stripped.split("=", 1)[0].strip()
                if existing_key == key:
                    lines[idx] = formatted
                    replaced = True
                    break
        if not replaced:
            if section_end_idx is not None:
                lines.insert(section_end_idx, formatted)
            elif current_section == section:
                lines.append(formatted)
            else:
                if lines and not lines[-1].endswith("\n"):
                    lines[-1] += "\n"
                lines.append(f"\n[{section}]\n{formatted}")
        parsed.setdefault(section, {})
        if isinstance(parsed[section], dict):
            parsed[section][key] = value
        applied[f"{section}.{key}"] = value

    new_text = "".join(lines)
    tmp_path = config_path.with_name(f".{config_path.name}.tmp")
    tmp_path.write_text(new_text, encoding="utf-8")
    try:
        if validator is not None:
            validator(tmp_path)
        else:
            tomllib.loads(new_text)
        tmp_path.replace(config_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return applied
