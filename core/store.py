"""Storage: Supabase (PostgREST, service role) when SUPABASE_URL + key are set, else local JSON files."""
from __future__ import annotations

import json
import os
import urllib.parse
import urllib.error
import urllib.request
from pathlib import Path

from core.config import ROOT

LOCAL = ROOT / "data" / "out"


class Store:
    def __init__(self):
        self.url = os.environ.get("SUPABASE_URL", "").rstrip("/")
        self.key = os.environ.get("SUPABASE_SERVICE_ROLE_KEY", "")
        self.remote = bool(self.url and self.key)

    # ── remote ──
    def _req(self, method: str, path: str, body=None, headers: dict | None = None):
        h = {"apikey": self.key, "Authorization": f"Bearer {self.key}", "Content-Type": "application/json", **(headers or {})}
        data = json.dumps(body, default=str).encode() if body is not None else None
        req = urllib.request.Request(f"{self.url}/rest/v1/{path}", data=data, headers=h, method=method)
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                raw = r.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"{method} {path.split('?')[0]} -> {e.code}: {e.read().decode('utf-8', 'ignore')[:300]}") from None

    def upsert(self, table: str, rows: list[dict], on_conflict: str, ignore_duplicates: bool = False) -> int:
        if not rows:
            return 0
        if not self.remote:
            return self._local_upsert(table, rows, on_conflict)
        pref = "resolution=ignore-duplicates" if ignore_duplicates else "resolution=merge-duplicates"
        n = 0
        for i in range(0, len(rows), 400):
            chunk = rows[i:i + 400]
            keys = sorted({k for r in chunk for k in r})
            chunk = [{k: r.get(k) for k in keys} for r in chunk]       # PostgREST needs uniform keys
            self._req("POST", f"{table}?on_conflict={on_conflict}", chunk,
                      {"Prefer": f"{pref},return=minimal"})
            n += len(chunk)
        return n

    def select(self, table: str, query: str = "select=*", limit: int = 20000) -> list[dict]:
        if not self.remote:
            p = LOCAL / f"{table}.json"
            return list(json.loads(p.read_text()).values()) if p.exists() else []
        out, offset = [], 0
        while offset < limit:
            page = self._req("GET", f"{table}?{query}&limit=1000&offset={offset}")
            out += page
            if len(page) < 1000:
                break
            offset += 1000
        return out

    def insert(self, table: str, row: dict) -> dict | None:
        if not self.remote:
            return self._local_upsert(table, [row], None) and row
        res = self._req("POST", table, row, {"Prefer": "return=representation"})
        return res[0] if res else None

    def rpc(self, fn: str, args: dict):
        if not self.remote:
            return None
        return self._req("POST", f"rpc/{fn}", args)

    def audit(self, actor: str, action: str, entity: str, entity_id, details: dict | None = None):
        """Append to the hash-chained audit log (the DB trigger computes prev_hash/hash)."""
        if not self.remote:
            return self._local_upsert("audit_log", [{"actor": actor, "action": action, "entity": entity,
                                                     "entity_id": str(entity_id), "details": details or {}}], None)
        try:
            self.rpc("audit_service", {"p_actor": actor, "p_action": action, "p_entity": entity,
                                       "p_entity_id": str(entity_id), "p_details": details or {}})
        except Exception as e:  # audit failures are reported, never silently dropped
            print(f"AUDIT WRITE FAILED {action}: {e}", flush=True)
            raise

    def update(self, table: str, match: str, patch: dict):
        if self.remote:
            self._req("PATCH", f"{table}?{match}", patch, {"Prefer": "return=minimal"})

    # ── local fallback ──
    def _local_upsert(self, table: str, rows: list[dict], on_conflict: str | None) -> int:
        LOCAL.mkdir(parents=True, exist_ok=True)
        p = LOCAL / f"{table}.json"
        cur = json.loads(p.read_text()) if p.exists() else {}
        keys = (on_conflict or "").split(",")
        for r in rows:
            k = "|".join(str(r.get(x)) for x in keys) if on_conflict else str(len(cur))
            cur[k] = {**cur.get(k, {}), **r}
        p.write_text(json.dumps(cur, default=str, indent=1))
        return len(rows)
