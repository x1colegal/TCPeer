"""CP1252 TCPeer Storage File (.tpsf) persistence for server and client state."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import time

TPSF_HEADER = "# TPSF/1 TCPeer Storage File\n"


@dataclass(frozen=True)
class Lease:
    client_id: str
    address: ipaddress.IPv4Address
    starts_at: int
    expires_at: int
    state: str


def resolve_tpsf_path(configured_path: str | Path) -> tuple[Path, Path | None]:
    """Normalize a configured .db or .tpsf path to (.tpsf, optional legacy .db)."""
    raw = Path(configured_path)
    if raw.suffix.lower() == ".db":
        return raw.with_suffix(".tpsf"), raw
    if raw.suffix.lower() == ".tpsf":
        return raw, raw.with_suffix(".db")
    return raw.with_suffix(".tpsf"), raw.with_suffix(".db")


def read_tpsf(path: Path) -> dict:
    raw = path.read_text(encoding="cp1252", errors="replace")
    if raw.startswith("# TPSF/"):
        _, _, payload = raw.partition("\n")
    else:
        payload = raw
    data = json.loads(payload) if payload.strip() else {}
    return data if isinstance(data, dict) else {}


def write_tpsf(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = TPSF_HEADER + json.dumps(data, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    encoded = text.encode("cp1252", errors="replace")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_name, 0o640)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


class StateStore:
    """Own persistent .tpsf state for TCPeer servers and clients."""

    def __init__(self, path: str | Path, *, read_only: bool = False):
        self.path, legacy_db = resolve_tpsf_path(path)
        self.addresses_path = self.path.with_name("addresses.tpsf")
        self._read_only = read_only
        self._lock = threading.RLock()
        self._data: dict[str, object] = {
            "metadata": {},
            "peers": {},
            "sessions": {},
        }
        self._peer_addresses: dict[str, dict] = {}
        if self.addresses_path.exists():
            loaded_addrs = read_tpsf(self.addresses_path)
            if isinstance(loaded_addrs.get("peer_addresses"), dict):
                self._peer_addresses = loaded_addrs["peer_addresses"]
        if self.path.exists():
            loaded = read_tpsf(self.path)
            for key in self._data:
                if isinstance(loaded.get(key), dict):
                    self._data[key] = loaded[key]
            migrated_addrs = isinstance(loaded.get("peer_addresses"), dict)
            if migrated_addrs and not self._peer_addresses:
                self._peer_addresses = loaded["peer_addresses"]
                if not read_only:
                    self._save_addresses()
            had_legacy = "leases" in loaded or migrated_addrs or len(self._data["sessions"]) > 50
            if self._prune_sessions() or had_legacy:
                if not read_only:
                    self._save()
        elif legacy_db is not None and legacy_db.exists():
            self._migrate_from_sqlite(legacy_db)
            self._prune_sessions()
            if not read_only:
                self._save()
        elif not read_only:
            self._save()

    def _migrate_from_sqlite(self, db_path: Path) -> None:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        try:
            tables = {
                row[0]
                for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
            if "metadata" in tables:
                self._data["metadata"] = {
                    str(row["key"]): str(row["value"])
                    for row in conn.execute("SELECT key, value FROM metadata")
                }
            if "peers" in tables:
                peers: dict[str, dict] = {}
                for row in conn.execute("SELECT * FROM peers"):
                    record = dict(row)
                    peer_id = str(record["peer_id"])
                    peers[peer_id] = record
                self._data["peers"] = peers
            if "sessions" in tables:
                sessions: dict[str, dict] = {}
                for row in conn.execute("SELECT * FROM sessions ORDER BY started_at DESC LIMIT 50"):
                    record = dict(row)
                    sessions[str(record["session_id"])] = record
                self._data["sessions"] = sessions
        finally:
            conn.close()

    def _prune_sessions(self, max_disconnected: int = 50) -> bool:
        sessions = self._data["sessions"]
        if not isinstance(sessions, dict) or len(sessions) <= max_disconnected:
            return False
        active = {
            sid: row for sid, row in sessions.items()
            if isinstance(row, dict) and row.get("state") == "connected"
        }
        disconnected = sorted(
            (
                (sid, row) for sid, row in sessions.items()
                if isinstance(row, dict) and row.get("state") != "connected"
            ),
            key=lambda item: int(item[1].get("started_at") or 0),
            reverse=True,
        )[:max_disconnected]
        kept = dict(active)
        kept.update(disconnected)
        if len(kept) == len(sessions):
            return False
        self._data["sessions"] = kept
        return True

    def _save(self) -> None:
        if not self._read_only:
            write_tpsf(self.path, self._data)

    def _save_addresses(self) -> None:
        if not self._read_only:
            write_tpsf(self.addresses_path, {"peer_addresses": self._peer_addresses})

    def close(self) -> None:
        with self._lock:
            if not self._read_only:
                self._save()
                if self._peer_addresses:
                    self._save_addresses()

    def metadata(self, key: str, default: str = "") -> str:
        with self._lock:
            return str(self._data["metadata"].get(key, default))

    def set_metadata(self, key: str, value: str) -> None:
        with self._lock:
            self._data["metadata"][key] = str(value)
            self._save()

    def peer_addresses(self) -> dict[str, tuple[str | None, int | None]]:
        with self._lock:
            result: dict[str, tuple[str | None, int | None]] = {}
            for peer_id, entry in self._peer_addresses.items():
                if not isinstance(entry, dict):
                    continue
                ipv4 = str(entry["ipv4"]) if entry.get("ipv4") else None
                iid6: int | None = None
                if entry.get("ipv6"):
                    try:
                        iid6 = int(ipaddress.IPv6Address(str(entry["ipv6"]))) & ((1 << 64) - 1)
                    except ValueError:
                        iid6 = None
                elif entry.get("iid6") is not None:
                    iid6 = int(entry["iid6"])
                result[str(peer_id)] = (ipv4, iid6)
            return result

    def peer_ipv4_prefixes(self) -> dict[str, int]:
        with self._lock:
            result: dict[str, int] = {}
            for peer_id, entry in self._peer_addresses.items():
                if not isinstance(entry, dict):
                    continue
                raw_prefix = entry.get("ipv4_prefix")
                if raw_prefix is not None:
                    try:
                        result[str(peer_id)] = int(raw_prefix)
                    except (TypeError, ValueError):
                        pass
            return result

    def set_peer_address(
        self,
        peer_id: str,
        ipv4: str | None,
        ipv6: str | None,
        *,
        ipv4_prefix: int | None = None,
    ) -> None:
        entry: dict[str, object] = {
            "ipv4": ipv4 or "",
            "ipv6": ipv6 or "",
        }
        if ipv4_prefix is not None:
            entry["ipv4_prefix"] = int(ipv4_prefix)
        with self._lock:
            if self._peer_addresses.get(peer_id) == entry:
                return
            self._peer_addresses[peer_id] = entry
            self._save_addresses()

    def remove_peer_address(self, peer_id: str) -> None:
        with self._lock:
            if self._peer_addresses.pop(peer_id, None) is not None:
                self._save_addresses()

    def start_session(
        self,
        session_id: str,
        peer_id: str,
        family: int,
        endpoint: str,
        started_at: int,
    ) -> None:
        with self._lock:
            self._data["sessions"][session_id] = {
                "session_id": session_id,
                "peer_id": peer_id,
                "family": family,
                "endpoint": endpoint,
                "state": "connected",
                "started_at": started_at,
                "ended_at": None,
            }
            self._prune_sessions()
            self._save()

    def end_session(self, session_id: str, ended_at: int) -> None:
        with self._lock:
            if self._data["sessions"].pop(session_id, None) is not None:
                self._save()

    def delete_client(self, peer_id: str) -> None:
        with self._lock:
            if self._peer_addresses.pop(peer_id, None) is not None:
                self._save_addresses()
            self._data["peers"].pop(peer_id, None)
            sessions = self._data["sessions"]
            for sid in [k for k, v in sessions.items() if isinstance(v, dict) and v.get("peer_id") == peer_id]:
                sessions.pop(sid, None)
            self._save()

    def reset_direct_connections(self) -> None:
        with self._lock:
            changed = bool(self._data["sessions"])
            if changed:
                self._data["sessions"].clear()
            for peer in self._data["peers"].values():
                if isinstance(peer, dict):
                    if peer.get("transport") != "-" or peer.get("endpoint") is not None:
                        peer["transport"] = "-"
                        peer["endpoint"] = None
                        changed = True
            if changed:
                self._save()

    def list_table(self, table: str) -> list[dict]:
        if table == "leases":
            return []
        if table == "peer_addresses":
            with self._lock:
                return [dict(row) for row in self._peer_addresses.values() if isinstance(row, dict)]
        if table not in {"peers", "sessions", "metadata"}:
            raise ValueError("unsupported state table")
        with self._lock:
            section = self._data[table]
            if table == "metadata":
                return [{"key": k, "value": v} for k, v in section.items()]
            return [dict(row) for row in section.values() if isinstance(row, dict)]

    def update_peer(self, peer_id: str, **values: object) -> None:
        allowed = {
            "display_name", "online", "overlay_ipv4", "overlay_ipv6",
            "transport", "endpoint", "rx_bytes", "tx_bytes", "connected_at",
        }
        unknown = set(values) - allowed
        if unknown:
            raise ValueError(f"unsupported peer fields: {', '.join(sorted(unknown))}")
        now = int(time.time())
        with self._lock:
            peer = self._data["peers"].setdefault(
                peer_id,
                {
                    "peer_id": peer_id,
                    "display_name": None,
                    "online": 0,
                    "overlay_ipv4": None,
                    "overlay_ipv6": None,
                    "transport": "-",
                    "endpoint": None,
                    "rx_bytes": 0,
                    "tx_bytes": 0,
                    "connected_at": None,
                    "updated_at": now,
                },
            )
            for key, value in values.items():
                peer[key] = value
            peer["updated_at"] = now
            self._save()

    def increment_peer_counters(self, pending: dict[tuple[str, str], int]) -> None:
        if not pending:
            return
        now = int(time.time())
        with self._lock:
            changed = False
            for (peer_id, column), amount in pending.items():
                if column not in {"rx_bytes", "tx_bytes"}:
                    raise ValueError("invalid counter")
                peer = self._data["peers"].get(peer_id)
                if isinstance(peer, dict):
                    peer[column] = int(peer.get(column, 0) or 0) + amount
                    peer["updated_at"] = now
                    changed = True
            if changed:
                self._save()
