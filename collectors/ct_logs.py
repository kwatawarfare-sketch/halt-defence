"""Certificate Transparency (crt.sh): .bw attack-surface inventory and brand-impersonation certificates.

    python3 -m collectors.ct_logs inventory
    python3 -m collectors.ct_logs brand fnbbotswana fnbbotswana.co.bw
"""
from __future__ import annotations

import json
import re
import sys
import urllib.parse

from collectors.lookalike import split_domain
from core.http import get_json

CRT = "https://crt.sh/?q={q}&output=json"
SUSPICIOUS_WORDS = ("login", "secure", "verify", "update", "account", "portal", "online", "auth", "pay", "wallet",
                    "bank", "support", "signin", "reset", "kyc", "mobile", "app")
# Brand tokens too generic to search on their own
GENERIC = {"gov", "orange", "absa", "bank", "post", "mail", "btc", "bse", "bpc", "wuc", "bmc", "bhc", "bbs"}


def _hosts(rows: list[dict]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for r in rows:
        for name in str(r.get("name_value", "")).lower().split("\n"):
            name = name.strip().lstrip("*.")
            if not name or " " in name:
                continue
            cur = out.get(name)
            nb = r.get("not_before")
            if not cur or (nb and nb > (cur.get("last") or "")):
                out[name] = {"issuer": r.get("issuer_name"), "first": min(filter(None, [nb, (cur or {}).get("first")]), default=nb),
                             "last": max(filter(None, [nb, (cur or {}).get("last")]), default=nb)}
    return out


def inventory_bw() -> list[dict]:
    rows = get_json(CRT.format(q=urllib.parse.quote("%.bw")), timeout=180)
    assets = []
    for host, meta in _hosts(rows).items():
        if not host.endswith(".bw"):
            continue
        label, zone = split_domain(host)
        assets.append({"host": host, "root": f"{label}.{zone}", "issuer": (meta["issuer"] or "")[:200],
                       "first_seen": meta["first"], "last_seen": meta["last"], "source": "crt.sh"})
    return assets


def brand_token(domain: str) -> str | None:
    label, _ = split_domain(domain)
    label = re.sub(r"[^a-z0-9]", "", label)
    return label if len(label) >= 5 and label not in GENERIC else None


def brand_impersonation(brand_domain: str, brand_name: str = "") -> list[dict]:
    token = brand_token(brand_domain)
    if not token:
        return []
    rows = get_json(CRT.format(q=urllib.parse.quote(f"%{token}%")), timeout=180)
    legit_root = brand_domain.lower()
    out = []
    for host, meta in _hosts(rows).items():
        if host == legit_root or host.endswith("." + legit_root) or token not in host.replace("-", "").replace(".", ""):
            continue
        label, zone = split_domain(host)
        root = f"{label}.{zone}"
        if root == legit_root:
            continue
        technique = "combosquat" if any(w in host for w in SUSPICIOUS_WORDS) else (
            "tld-swap" if label == token else "brand-in-host")
        risk = {"combosquat": 9, "tld-swap": 8, "brand-in-host": 6}[technique]
        out.append({"host": host, "brand": brand_name or legit_root, "brand_domain": legit_root,
                    "issuer": (meta["issuer"] or "")[:200], "not_before": meta["last"], "technique": technique, "risk": risk})
    return out


if __name__ == "__main__":
    if sys.argv[1] == "inventory":
        a = inventory_bw()
        print(len(a), "hosts;", len({x["root"] for x in a}), "roots")
    else:
        print(json.dumps(brand_impersonation(sys.argv[3] if len(sys.argv) > 3 else sys.argv[2]), indent=2))
