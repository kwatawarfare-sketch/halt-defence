"""Public Telegram channels via the public web preview https://t.me/s/<channel>.

No account, no joining, no messages sent: the same page any browser can open. Posts are redacted at
ingest and kept only when they carry a Botswana signal.

    python3 -m collectors.telegram_public <channel>
"""
from __future__ import annotations

import hashlib
import html
import json
import re
import sys
import time

from core.http import get
from core.privacy import redact

MSG_RE = re.compile(r'data-post="([^"]+)".*?(?:tgme_widget_message_text[^>]*>(.*?)</div>).*?datetime="([^"]+)"', re.S)
TAG_RE = re.compile(r"<[^>]+>")


def read_channel(channel: str) -> list[dict]:
    page = get(f"https://t.me/s/{channel}", timeout=30, max_bytes=3_000_000).decode("utf-8", "replace")
    out = []
    for post, body, dt in MSG_RE.findall(page):
        text = re.sub(r"\s+", " ", html.unescape(TAG_RE.sub(" ", body.replace("<br/>", "\n")))).strip()
        if text:
            out.append({"post": post, "url": f"https://t.me/{post}", "text": redact(text)[:3000], "at": dt})
    return out


def collect(channels: list[str], matcher) -> tuple[list[dict], list[str]]:
    """Return incident dicts for Botswana-relevant posts."""
    incidents, errors = [], []
    for i, ch in enumerate(channels):
        if i:
            time.sleep(3)
        try:
            for m in read_channel(ch):
                hits = matcher(m["text"])
                if not hits:
                    continue
                incidents.append({
                    "fingerprint": hashlib.sha256(m["url"].encode()).hexdigest()[:32],
                    "source": f"telegram:{ch}", "kind": "telegram_post", "group_name": f"@{ch}",
                    "victim": (hits[0] if isinstance(hits[0], str) else "Botswana mention")[:200],
                    "domain": None, "country": "BW", "sector": None, "description": m["text"],
                    "claimed_at": m["at"], "discovered_at": m["at"], "post_url": m["url"], "data_size": None, "raw": {},
                })
        except Exception as e:
            errors.append(f"telegram {ch}: {str(e)[:120]}")
    return incidents, errors


if __name__ == "__main__":
    print(json.dumps(read_channel(sys.argv[1])[:5], indent=2, ensure_ascii=False))
