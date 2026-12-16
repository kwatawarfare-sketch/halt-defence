"""Watchlist matcher: finds Botswana signals in a (redacted) text.

Usage:
    python3 -m triage.matcher "selling 12k @demobank.co.bw combos"
    python3 -m triage.matcher --client demobank.co.bw "..."
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from dataclasses import asdict
from functools import lru_cache
from pathlib import Path

from core.models import Match

WATCHLIST_PATH = Path(__file__).with_name("watchlist.toml")
GENERIC_BW_ZONES = {"co.bw", "org.bw", "gov.bw", "ac.bw", "net.bw", "me.bw"}


@lru_cache(maxsize=4)
def load_watchlist(path: str | None = None) -> dict:
    with open(path or WATCHLIST_PATH, "rb") as f:
        wl = tomllib.load(f)
    compiled = []
    for kw in wl.get("keyword", []):
        terms = sorted(kw["terms"], key=len, reverse=True)
        # Case-sensitive for short all-caps acronyms (BW, BPS, BoB) to avoid matching ordinary words.
        ci = [t for t in terms if not (len(t) <= 4 and t.upper() == t or t in ("BoB",))]
        cs = [t for t in terms if t not in ci]
        rx = []
        if ci:
            rx.append(re.compile(r"(?<![\w.])(" + "|".join(map(re.escape, ci)) + r")(?![\w])", re.I))
        if cs:
            rx.append(re.compile(r"(?<![\w.])(" + "|".join(map(re.escape, cs)) + r")(?![\w])"))
        compiled.append({**kw, "_rx": rx})
    wl["_keywords"] = compiled
    p = wl["patterns"]
    wl["_domain"] = re.compile(p["domain_bw"], re.I)
    wl["_phone"] = re.compile(p["phone_bw"])
    wl["_omang"] = re.compile(p["omang"])
    wl["_omang_ctx"] = re.compile(p["omang_context"])
    return wl


def _mask_phone(num: str) -> str:
    digits = re.sub(r"\D", "", num)
    return "+267 " + "*" * max(0, len(digits) - 5) + digits[-2:]


def match_text(text: str, client_domains: list[str] | None = None, watchlist: dict | None = None) -> list[Match]:
    wl = watchlist or load_watchlist()
    out: list[Match] = []
    pending_context: list[Match] = []

    # .bw domains (skip bare generic zones like "co.bw")
    for d in {m.group(0).lower() for m in wl["_domain"].finditer(text)}:
        if d in GENERIC_BW_ZONES or d == "bw":
            continue
        out.append(Match("domain.bw", d, "domain", 4))

    for m in {m.group(0) for m in wl["_phone"].finditer(text)}:
        out.append(Match("phone.bw", _mask_phone(m), "phone", 3))

    omangs = {m.group(0) for m in wl["_omang"].finditer(text)}
    if omangs and (wl["_omang_ctx"].search(text) or len(omangs) >= 3):
        out.append(Match("national_id.omang", f"{len(omangs)} Omang-format IDs", "national_id", 5))

    for kw in wl["_keywords"]:
        found = set()
        for rx in kw["_rx"]:
            found |= {m.group(1) for m in rx.finditer(text)}
        for value in sorted(found):
            mt = Match(kw["id"], value, kw["category"], kw.get("weight", 1))
            # Short acronyms (BPS, BSE, WUC...) are ambiguous worldwide: they only count with other BW signals.
            short_acronym = (len(value) <= 4 and value == value.upper()) or value == "BoB"
            ambiguous = kw.get("requires_context") or (short_acronym and kw["category"] not in ("data_type", "sale"))
            (pending_context if ambiguous else out).append(mt)

    for dom in client_domains or []:
        dom = dom.lower()
        if re.search(r"(?<![\w-])" + re.escape(dom) + r"\b", text, re.I):
            out.append(Match("client.domain", dom, "client", 6))

    has_bw = any(m.category in {"geo", "domain", "phone", "national_id", "critical_infra", "client", "org"} for m in out)
    if has_bw:
        out.extend(pending_context)
    return out


def is_botswana_relevant(matches: list[Match]) -> bool:
    return any(m.category in {"geo", "domain", "phone", "national_id", "critical_infra", "client", "org"} for m in matches)


def is_critical(matches: list[Match], watchlist: dict | None = None) -> bool:
    wl = watchlist or load_watchlist()
    critical_ids = {k["id"] for k in wl["_keywords"] if k.get("critical")}
    if any(m.rule in critical_ids for m in matches):
        return True
    return any(m.category == "domain" and m.value.endswith(".gov.bw") for m in matches)


def looks_setswana(text: str, watchlist: dict | None = None) -> bool:
    wl = watchlist or load_watchlist()
    t = text.lower()
    hits = sum(1 for w in wl.get("setswana", {}).get("markers", []) if re.search(r"\b" + re.escape(w) + r"\b", t))
    return hits >= 2


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Match Botswana watchlist terms in text")
    ap.add_argument("text", nargs="?", help="text to scan (stdin if omitted)")
    ap.add_argument("--client", action="append", default=[], help="client domain to watch (repeatable)")
    a = ap.parse_args(argv)
    text = a.text if a.text is not None else sys.stdin.read()
    ms = match_text(text, a.client)
    print(json.dumps({
        "botswana_relevant": is_botswana_relevant(ms),
        "critical_infra": is_critical(ms),
        "matches": [asdict(m) for m in ms],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
