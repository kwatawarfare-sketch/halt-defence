"""Loads config/sources.toml and exposes the watched-organisation registry."""
from __future__ import annotations

import tomllib
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


@lru_cache(maxsize=1)
def sources() -> dict:
    with open(ROOT / "config" / "sources.toml", "rb") as f:
        return tomllib.load(f)


def orgs() -> list[dict]:
    return sources().get("org", [])


def org_for_domain(domain: str) -> dict | None:
    """Longest-suffix match of a domain/host to a watched organisation (www.wuc.bw -> Water Utilities)."""
    d = (domain or "").lower().strip().rstrip(".")
    if d.startswith("www."):
        d = d[4:]
    best, best_len = None, 0
    for o in orgs():
        for od in o["domains"]:
            if (d == od or d.endswith("." + od)) and len(od) > best_len:
                best, best_len = o, len(od)
    return best
