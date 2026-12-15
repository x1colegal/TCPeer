"""Administration CLI for the coordinator's persistent device directory."""

from __future__ import annotations

import argparse
import asyncio
from datetime import datetime
from pathlib import Path
import sys

from tcppeer.config import ConfigurationError, CoordinatorConfig, apply_toml_settings

DEFAULT_SOCKET = Path("/run/tcppeer/coordinator-admin.sock")


async def request(command: str, socket_path: Path) -> list[str]:
    try:
        reader, writer = await asyncio.open_unix_connection(socket_path)
    except OSError as exc:
        raise RuntimeError(f"cannot contact the coordinator at {socket_path}: {exc}") from exc
    try:
        writer.write((command + "\n").encode("ascii"))
        await writer.drain()
        lines: list[str] = []
        while True:
            raw = await reader.readline()
            if not raw:
                break
            line = raw.decode("ascii").rstrip("\n")
            if line == "OK":
                return lines
            if line.startswith("OK "):
                lines.append(line)
                return lines
            if line.startswith("ERROR "):
                raise RuntimeError(line[6:])
            lines.append(line)
        raise RuntimeError("coordinator closed the admin connection without a result")
    finally:
        writer.close()
        await writer.wait_closed()


def parser() -> argparse.ArgumentParser:
    epilog = """Commands:
  list                   List all known devices persisted by the coordinator
  remove PEER_ID         Remove a known device by exact Peer-ID
    --network NAME       Disambiguate PeerNet if Peer-ID exists in multiple networks
    --yes                Skip confirmation prompt

--change-settings KEY=VALUE ... (updates coordinator.toml):
  [coordinator] listen_ipv4, listen_ipv6, port, admin_socket, stale_after_seconds
  [storage]     db

Examples:
  sudo tcppeer-devices list
  sudo tcppeer-devices --instance 2 list
  sudo tcppeer-devices remove PHONE_PEER_ID --network home --yes
  sudo tcppeer-devices --change-settings port=7453 stale_after_seconds=90
  sudo tcppeer-devices --instance 2 --change-settings coordinator.port=7455
"""
    result = argparse.ArgumentParser(
        description="Manage devices persisted by the TCPeer coordinator",
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    result.add_argument("--config", type=Path, help="coordinator config file (default: /etc/tcppeer/coordinator.toml)")
    result.add_argument("--instance", help="named coordinator instance (e.g. '2' for coordinator-2.toml)")
    result.add_argument("--socket", type=Path, help=argparse.SUPPRESS)
    result.add_argument(
        "--change-settings", nargs="+", metavar="KEY=VALUE",
        help="update one or more coordinator config settings (see list below)",
    )
    commands = result.add_subparsers(dest="command", required=False)
    commands.add_parser("list", help="list all known devices")
    remove = commands.add_parser("remove", help="remove a known device by Peer-ID")
    remove.add_argument("peer_id", help="exact Peer-ID to remove")
    remove.add_argument("--network", help="PeerNet name, required only when the Peer-ID is ambiguous")
    remove.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    return result


def _resolve_socket(args: argparse.Namespace) -> Path:
    if args.socket is not None:
        return args.socket
    if args.config is not None:
        return CoordinatorConfig.from_file(args.config).effective_admin_socket()
    if args.instance:
        return CoordinatorConfig.from_file(Path(f"/etc/tcppeer/coordinator-{args.instance}.toml")).effective_admin_socket()
    default_cfg = Path("/etc/tcppeer/coordinator.toml")
    if default_cfg.is_file():
        return CoordinatorConfig.from_file(default_cfg).effective_admin_socket()
    return DEFAULT_SOCKET


def _resolve_config_path(args: argparse.Namespace) -> Path:
    if args.config is not None:
        return args.config
    if args.instance:
        return Path(f"/etc/tcppeer/coordinator-{args.instance}.toml")
    return Path("/etc/tcppeer/coordinator.toml")


def main() -> None:
    args = parser().parse_args()
    try:
        if args.change_settings:
            cfg_path = _resolve_config_path(args)
            applied = apply_toml_settings(cfg_path, args.change_settings, validator=CoordinatorConfig.from_file)
            for key, value in applied.items():
                print(f"Updated {key} = {value}")
            if not args.command:
                return
        if not args.command:
            parser().print_help()
            raise SystemExit(2)
        socket_path = _resolve_socket(args)
        if args.command == "list":
            lines = asyncio.run(request("LIST", socket_path))
            if not lines:
                print("No known devices.")
                return
            print("NETWORK\tPEER-ID\tNAME\tSTATUS\tROLE\tPLATFORM\tPRINCIPAL IPv4\tPRINCIPAL IPv6\tOVERLAY IPv4\tOVERLAY IPv6\tLAST SEEN")
            for line in lines:
                fields = line.split("\t")
                if fields and fields[0] == "DEVICE":
                    try:
                        fields[-1] = datetime.fromtimestamp(int(fields[-1])).astimezone().isoformat(timespec="seconds")
                    except (ValueError, OSError):
                        pass
                    print("\t".join(fields[1:]))
            return
        if not args.yes:
            answer = input(f"Remove device {args.peer_id!r} permanently? [y/N]: ").strip().casefold()
            if answer not in {"y", "yes"}:
                print("Cancelled.")
                return
        command = f"DELETE {args.network} {args.peer_id}" if args.network else f"DELETE-ID {args.peer_id}"
        for line in asyncio.run(request(command, socket_path)):
            print(line[3:] if line.startswith("OK ") else line)
    except (RuntimeError, UnicodeError, OSError, ConfigurationError) as exc:
        raise SystemExit(f"tcppeer-devices: {exc}") from exc


if __name__ == "__main__":
    main()
