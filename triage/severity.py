"""Entity extraction (rules) and severity scoring."""
from __future__ import annotations

import math
import re

from core.models import Match

COUNT_RE = re.compile(
    r"\b(\d{1,3}(?:,\d{3})+|\d+(?:\.\d+)?)\s*(k|m|mil|million|thousand)?\+?\s+(?:[\w.@-]+\s+){0,3}?"
    r"(?:records|rows|lines|users|accounts|combos|emails|logs|entries|customers|clients|ids)\b", re.I)
PRICE_RE = re.compile(r"(?:(\$|US\$|USD)\s?(\d[\d,]*(?:\.\d+)?)|(\d[\d,]*(?:\.\d+)?)\s?(USD|USDT|\$|BTC|XMR|BWP|P)\b)", re.I)
SELLER_RE = re.compile(r"(?:contact|tg|telegram|dm|pm|seller|jabber|session)\s*[:\-]?\s*@([A-Za-z0-9_]{3,32})", re.I)

DATA_WEIGHTS = {"data.access": 35, "data.stealer": 30, "data.credentials": 25, "data.dump": 20}


def _to_int(num: str, unit: str | None) -> int:
    n = float(num.replace(",", ""))
    unit = (unit or "").lower()
    if unit in ("k", "thousand"):
        n *= 1_000
    elif unit in ("m", "mil", "million"):
        n *= 1_000_000
    return int(n)


def extract_entities(text: str, matches: list[Match], author: str = "") -> dict:
    counts = [_to_int(m.group(1), m.group(2)) for m in COUNT_RE.finditer(text)]
    price = None
    if pm := PRICE_RE.search(text):
        price = (pm.group(1) or "") + (pm.group(2) or pm.group(3) or "") + (" " + pm.group(4) if pm.group(4) else "")
    seller = None
    if sm := SELLER_RE.search(text):
        seller = "@" + sm.group(1)
    elif author:
        seller = author
    return {
        "organisations": sorted({m.value for m in matches if m.category in ("org", "critical_infra")}),
        "domains": sorted({m.value for m in matches if m.category in ("domain", "client")}),
        "data_types": sorted({m.rule for m in matches if m.category == "data_type"}),
        "record_count": max(counts) if counts else None,
        "price": price.strip() if price else None,
        "seller": seller,
        "for_sale": any(m.category == "sale" for m in matches) or price is not None,
    }


def score(matches: list[Match], entities: dict, critical_infra: bool) -> tuple[int, str]:
    s = 0
    rules = {m.rule for m in matches}
    s += max((w for r, w in DATA_WEIGHTS.items() if r in rules), default=5)
    if "national_id.omang" in rules:
        s += 20
    if entities.get("for_sale"):
        s += 10
    if rc := entities.get("record_count"):
        s += min(20, int(math.log10(max(rc, 1)) * 4))
    if "client.domain" in rules:
        s += 15
    if critical_infra:
        s += 20
    s = min(100, s)
    sev = "critical" if s >= 70 else "high" if s >= 50 else "medium" if s >= 25 else "low"
    if critical_infra and sev in ("low", "medium"):
        sev = "high"
    return s, sev
