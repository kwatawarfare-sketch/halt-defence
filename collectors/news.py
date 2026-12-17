"""Security news (RSS/Atom) to track how attacks evolve: actors, techniques, CVEs, regions.

    python3 -m collectors.news
"""
from __future__ import annotations

import html
import json
import re
import xml.etree.ElementTree as ET
from email.utils import parsedate_to_datetime

from core.config import sources
from core.http import get

ATOM = "{http://www.w3.org/2005/Atom}"
TAG_RE = re.compile(r"<[^>]+>")


def _text(el, *names) -> str:
    for n in names:
        x = el.find(n)
        if x is not None:
            if x.text and x.text.strip():
                return x.text.strip()
            if x.get("href"):
                return x.get("href")
    return ""


def _iso(s: str) -> str | None:
    if not s:
        return None
    try:
        return parsedate_to_datetime(s).isoformat()
    except Exception:
        return s if re.match(r"\d{4}-\d{2}-\d{2}", s) else None


def parse_feed(xml_bytes: bytes, source: str, limit: int = 40) -> list[dict]:
    root = ET.fromstring(xml_bytes)
    items = root.findall(".//item") or root.findall(f".//{ATOM}entry")
    out = []
    for it in items[:limit]:
        title = html.unescape(_text(it, "title", f"{ATOM}title"))
        link = _text(it, "link", f"{ATOM}link")
        summ = _text(it, "description", f"{ATOM}summary", f"{ATOM}content")
        summ = re.sub(r"\s+", " ", html.unescape(TAG_RE.sub(" ", summ))).strip()[:600]
        pub = _iso(_text(it, "pubDate", f"{ATOM}published", f"{ATOM}updated"))
        if title and link:
            out.append({"url": link, "source": source, "title": title[:300], "summary": summ, "published": pub})
    return out


def collect() -> tuple[list[dict], list[str]]:
    items, errors = [], []
    for f in sources()["news"]["feeds"]:
        try:
            items += parse_feed(get(f["url"], timeout=40, max_bytes=8_000_000), f["name"])
        except Exception as e:
            errors.append(f"news {f['name']}: {str(e)[:120]}")
    return items, errors


if __name__ == "__main__":
    it, err = collect()
    print(len(it), "items", err)
    print(json.dumps(it[:3], indent=2))
