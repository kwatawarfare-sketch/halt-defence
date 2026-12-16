"""Append-only, hash-chained audit log.

Each line is a JSON object holding the SHA-256 of the previous line, so any edit or deletion breaks
the chain and `verify()` reports it. Production writes the same structure to the `audit_log` table.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64
_lock = threading.Lock()


def _digest(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: str | os.PathLike | None = None):
        self.path = Path(path or os.environ.get("HALT_AUDIT_LOG", "audit.log.jsonl"))

    def _last_hash(self) -> str:
        if not self.path.exists():
            return GENESIS
        last = GENESIS
        with self.path.open() as f:
            for line in f:
                if line.strip():
                    last = json.loads(line)["hash"]
        return last

    def write(self, actor: str, action: str, entity: str = "", entity_id: str = "", **details) -> dict:
        with _lock:
            entry = {
                "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "actor": actor,
                "action": action,
                "entity": entity,
                "entity_id": entity_id,
                "details": details,
                "prev_hash": self._last_hash(),
            }
            entry["hash"] = _digest(entry)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a") as f:
                f.write(json.dumps(entry, sort_keys=True) + "\n")
            return entry

    def verify(self) -> tuple[bool, int]:
        """Return (ok, number_of_entries). ok is False at the first broken link."""
        prev, n = GENESIS, 0
        if not self.path.exists():
            return True, 0
        with self.path.open() as f:
            for line in f:
                if not line.strip():
                    continue
                e = json.loads(line)
                if e["prev_hash"] != prev or _digest(e) != e["hash"]:
                    return False, n
                prev, n = e["hash"], n + 1
        return True, n
