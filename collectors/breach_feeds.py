"""Public breach feeds.

1. `bw_public_breaches()`: the public Have I Been Pwned breach catalogue (no key needed), filtered to
   breaches whose domain is under .bw or whose description mentions Botswana. Working.
2. `HibpDomainCollector`: HIBP domain search for a client's VERIFIED domain (needs HIBP_API_KEY and the
   domain verified in the HIBP dashboard). Stub until the pilot client verifies.

    python3 -m collectors.breach_feeds
"""
from __future__ import annotations

import json
import os
import urllib.request
from collections.abc import Iterator

from collectors.base import Collector

HIBP = "https://haveibeenpwned.com/api/v3"
UA = {"User-Agent": "HaltDefence-Research/0.1"}


def _get_json(url: str, headers: dict | None = None):
    req = urllib.request.Request(url, headers={**UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read())


def bw_public_breaches() -> list[dict]:
    out = []
    for b in _get_json(f"{HIBP}/breaches"):
        dom = (b.get("Domain") or "").lower()
        desc = b.get("Description") or ""
        if dom.endswith(".bw") or "botswana" in desc.lower():
            out.append({k: b.get(k) for k in ("Name", "Title", "Domain", "BreachDate", "PwnCount", "DataClasses")})
    return out


class HibpDomainCollector(Collector):
    kind = "breach_feed"
    name = "hibp-domain"

    def __init__(self, domains: list[str], **kw):
        super().__init__(legal_basis=os.environ.get("HIBP_LEGAL_BASIS", ""), **kw)
        self.domains = domains
        self.key = os.environ.get("HIBP_API_KEY", "")
        self.enabled = bool(self.key)

    def fetch(self) -> Iterator[dict]:
        for d in self.domains:
            self.throttle()
            data = _get_json(f"{HIBP}/breacheddomain/{d}", {"hibp-api-key": self.key})
            for alias, breaches in data.items():
                yield {"text": f"{alias}@{d} appears in breaches: {', '.join(breaches)}",
                       "url": f"https://haveibeenpwned.com/DomainSearch", "meta": {"breaches": breaches}}


if __name__ == "__main__":
    print(json.dumps(bw_public_breaches(), indent=2))
