"""Paste-site collector (stub).

Reads ONLY through a paste site's official, documented scraping/listing API where its terms allow
automated access (e.g. a whitelisted scraping endpoint). No scraping of HTML behind anti-bot walls.

Config (env):
    PASTE_LIST_URL   JSON endpoint returning [{"key", "title", "date", "scrape_url"}, ...]
    PASTE_LEGAL_BASIS  free text recorded in the audit log (required to enable)
"""
from __future__ import annotations

import json
import os
import urllib.request
from collections.abc import Iterator

from collectors.base import Collector


class PasteCollector(Collector):
    kind = "paste"
    name = "paste-feed"
    min_interval_s = 1.5

    def __init__(self, **kw):
        super().__init__(legal_basis=os.environ.get("PASTE_LEGAL_BASIS", ""), **kw)
        self.list_url = os.environ.get("PASTE_LIST_URL", "")
        self.enabled = bool(self.list_url)

    def _get(self, url: str) -> bytes:
        self.throttle()
        req = urllib.request.Request(url, headers={"User-Agent": "HaltDefence-Research/0.1 (+passive; contact security@blackhalt)"})
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.read(2_000_000)   # hard cap: never pull large dumps

    def fetch(self) -> Iterator[dict]:
        for p in json.loads(self._get(self.list_url)):
            body = self._get(p["scrape_url"]).decode("utf-8", "replace")
            yield {"text": f"{p.get('title', '')}\n{body}", "url": p.get("full_url", p["scrape_url"]),
                   "observed_at": p.get("date"), "meta": {"key": p.get("key")}}
