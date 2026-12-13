"""CP1252 TCPeer Storage File (.tpsf) persistence for coordinator device directory."""

from __future__ import annotations

from pathlib import Path
import sqlite3
import threading

from tcppeer.state import read_tpsf, resolve_tpsf_path, write_tpsf


class CoordinatorStore:
    """CP1252 .tpsf-backed inventory; online state intentionally remains ephemeral."""

    FIELDS = (
        "network", "peer_id", "display_name", "role", "platform", "ipv4", "ipv6",
        "overlay_ipv4", "overlay_ipv6", "last_seen",
    )

    def __init__(self, path: str | Path, *, read_only: bool = False):
        self.path, legacy_db = resolve_tpsf_path(path)
        self._read_only = read_only
        self._lock = threading.RLock()
        self._peers: dict[str, dict[str, object]] = {}
        if self.path.exists():
            loaded = read_tpsf(self.path)
            raw_peers = loaded.get("known_peers")
            if isinstance(raw_peers, dict):
                self._peers = {str(k): dict(v) for k, v in raw_peers.items() if isinstance(v, dict)}
        elif legacy_db is not None and legacy_db.exists():
            self._migrate_from_sqlite(legacy_db)
            if not read_only:
                self._save()
        elif not read_only:
            self._save()

    @staticmethod
    def _key(network: str, peer_id: str) -> str:
        return f"{network}\t{peer_id}"

    def _migrate_from_sqlite(self, db_path: Path) -> None:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        try:
            tables = {
                row[0]
                for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
            if "known_peers" not in tables:
                return
            for row in conn.execute("SELECT * FROM known_peers ORDER BY network, peer_id"):
                record = {field: row[field] if field in row.keys() else "" for field in self.FIELDS}
                self._peers[self._key(str(record["network"]), str(record["peer_id"]))] = record
        finally:
            conn.close()

    def _save(self) -> None:
        if not self._read_only:
            write_tpsf(self.path, {"known_peers": self._peers})

    def load(self) -> list[dict[str, object]]:
        with self._lock:
            return [
                dict(self._peers[k])
                for k in sorted(
                    self._peers,
                    key=lambda item: (
                        str(self._peers[item].get("network", "")),
                        str(self._peers[item].get("peer_id", "")),
                    ),
                )
            ]

    def upsert(self, values: dict[str, object]) -> None:
        unknown = set(values) - set(self.FIELDS)
        if unknown or "network" not in values or "peer_id" not in values:
            raise ValueError("invalid persistent peer fields")
        network = str(values["network"])
        peer_id = str(values["peer_id"])
        key = self._key(network, peer_id)
        with self._lock:
            existing = self._peers.setdefault(
                key,
                {
                    "network": network,
                    "peer_id": peer_id,
                    "display_name": "",
                    "role": "Client",
                    "platform": "Unknown",
                    "ipv4": "",
                    "ipv6": "",
                    "overlay_ipv4": "",
                    "overlay_ipv6": "",
                    "last_seen": 0,
                },
            )
            for field, value in values.items():
                existing[field] = value
            self._save()

    def delete(self, network: str, peer_id: str) -> bool:
        key = self._key(network, peer_id)
        with self._lock:
            existed = self._peers.pop(key, None) is not None
            if existed:
                self._save()
            return existed

    def close(self) -> None:
        with self._lock:
            if not self._read_only:
                self._save()
