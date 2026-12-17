"""Ransomware leak-site claims via ransomware.live (aggregates 200+ leak sites, incl. Tor sites).

Free API v2: 1 request / minute / endpoint, personal use. Set RANSOMWARE_LIVE_API_KEY to use API PRO
(free key, business use allowed per its terms, no 1/min limit).

    python3 -m collectors.ransomware_live BW
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import time

from core.http import get_json

V2 = "https://api.ransomware.live/v2"
PRO = "https://api-pro.ransomware.live"
_last_call = 0.0


def _call(path: str):
    global _last_call
    key = os.environ.get("RANSOMWARE_LIVE_API_KEY")
    if key:
        return get_json(f"{PRO}{path}", headers={"X-API-KEY": key})
    wait = 62 - (time.monotonic() - _last_call)
    if _last_call and wait > 0:
        time.sleep(wait)
    _last_call = time.monotonic()
    data = get_json(f"{V2}{path}")
    if isinstance(data, dict) and "message" in data and "minute" in str(data["message"]):
        time.sleep(62)
        _last_call = time.monotonic()
        data = get_json(f"{V2}{path}")
    if isinstance(data, dict):
        data = data.get("victims") or data.get("data") or []
    return data


def normalise(v: dict) -> dict:
    victim = (v.get("post_title") or v.get("victim") or "").strip()
    group = (v.get("group_name") or v.get("group") or "").strip()
    discovered = v.get("discovered") or v.get("published")
    fp = hashlib.sha256(f"{group.lower()}|{victim.lower()}|{str(discovered)[:10]}".encode()).hexdigest()[:32]
    domain = (v.get("website") or v.get("domain") or "").strip().lower() or None
    if domain:
        domain = domain.replace("https://", "").replace("http://", "").split("/")[0]
    return {
        "fingerprint": fp,
        "source": "ransomware.live",
        "kind": "ransomware_claim",
        "group_name": group,
        "victim": victim,
        "domain": domain,
        "country": (v.get("country") or "").upper() or None,
        "sector": v.get("activity") or None,
        "description": (v.get("description") or "")[:2000] or None,
        "claimed_at": v.get("attackdate") or v.get("published") or discovered,
        "discovered_at": discovered,
        "post_url": v.get("claim_url") or v.get("url") or None,   # tracker/claim page, never a download link
        "data_size": v.get("data_size"),
        "raw": {k: v.get(k) for k in ("ransom", "infostealer", "screenshot", "press") if v.get(k) is not None},
    }


def country_victims(cc: str) -> list[dict]:
    return [normalise(v) for v in _call(f"/countryvictims/{cc.upper()}") or []]


def recent_victims() -> list[dict]:
    return [normalise(v) for v in _call("/recentvictims") or []]


if __name__ == "__main__":
    cc = sys.argv[1] if len(sys.argv) > 1 else "BW"
    print(json.dumps(country_victims(cc), indent=2, default=str))
