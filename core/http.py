"""Polite HTTP helper for collectors: identifying UA, timeouts, retries, response size cap."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

UA = "Mozilla/5.0 (compatible; HaltDefence-Research/0.2; passive threat intelligence; Botswana)"
MAX_BYTES = 60_000_000


def get(url: str, headers: dict | None = None, timeout: int = 60, retries: int = 2, max_bytes: int = MAX_BYTES) -> bytes:
    last = None
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read(max_bytes)
        except urllib.error.HTTPError as e:
            last = e
            if e.code in (429, 502, 503, 504) and attempt < retries:
                time.sleep(20 * (attempt + 1) if e.code == 429 else 5)
                continue
            raise
        except (urllib.error.URLError, TimeoutError) as e:
            last = e
            if attempt < retries:
                time.sleep(5)
                continue
            raise
    raise last  # pragma: no cover


def get_json(url: str, **kw):
    return json.loads(get(url, **kw))
