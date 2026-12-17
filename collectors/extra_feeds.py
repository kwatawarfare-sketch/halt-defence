"""More 24/7 public feeds.

- RansomLook (ransomlook.io): second independent leak-site tracker -> cross-validates ransomware.live.
- RansomFeed (ransomfeed.it) RSS: third independent leak-site tracker.
- OpenPhish community feed + PhishStats API: live phishing URLs; we keep those touching .bw or watched brands.
- Phishing.Database (mitchellkrogza) active domains: large open list, filtered to .bw / watched brands.
- GitHub code search (needs GITHUB_TOKEN): public code that leaks .bw credentials/secrets; we store the file URL
  and a redacted line only, never the secret.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import urllib.parse
import xml.etree.ElementTree as ET

from collectors.ct_logs import brand_token
from core.config import orgs
from core.http import get, get_json
from core.privacy import redact


COUNTRY_CODES = {"botswana": "BW", "south africa": "ZA", "namibia": "NA", "zambia": "ZM", "zimbabwe": "ZW",
                 "mozambique": "MZ", "angola": "AO", "lesotho": "LS", "eswatini": "SZ", "malawi": "MW", "tanzania": "TZ",
                 "madagascar": "MG", "mauritius": "MU", "seychelles": "SC", "comoros": "KM", "usa": "US", "spain": "ES",
                 "united kingdom": "GB", "germany": "DE", "france": "FR", "italy": "IT", "canada": "CA", "brazil": "BR",
                 "india": "IN", "australia": "AU", "kenya": "KE", "nigeria": "NG", "ghana": "GH", "egypt": "EG", "morocco": "MA"}


def _fp(*parts) -> str:
    return hashlib.sha256("|".join(str(p).lower() for p in parts).encode()).hexdigest()[:32]


def ransomlook_recent() -> list[dict]:
    out = []
    for v in get_json("https://www.ransomlook.io/api/recent", timeout=60):
        victim = (v.get("post_title") or "").strip()
        group = (v.get("group_name") or "").strip()
        disc = v.get("discovered")
        out.append({"fingerprint": _fp(group, victim, str(disc)[:10]), "source": "ransomlook.io", "kind": "ransomware_claim",
                    "group_name": group, "victim": victim, "domain": None, "country": None, "sector": None,
                    "description": (v.get("description") or "")[:2000] or None, "claimed_at": disc, "discovered_at": disc,
                    "post_url": f"https://www.ransomlook.io/group/{urllib.parse.quote(group)}", "data_size": None, "raw": {}})
    return out


def ransomfeed_rss() -> list[dict]:
    root = ET.fromstring(get("https://ransomfeed.it/rss-complete.php", timeout=60, max_bytes=5_000_000))
    out = []
    for it in root.findall(".//item")[:300]:
        victim = (it.findtext("title") or "").strip()
        group = (it.findtext("category") or "").strip()
        desc = re.sub(r"<[^>]+>", "", it.findtext("description") or "")
        pub = it.findtext("pubDate")
        cm = re.search(r"comes from\s+([A-Za-z .'-]+?)\.", desc)
        country = COUNTRY_CODES.get(cm.group(1).strip().lower()) if cm else None
        out.append({"fingerprint": _fp(group, victim, (pub or "")[:16]), "source": "ransomfeed.it", "kind": "ransomware_claim",
                    "group_name": group.strip(), "victim": victim.strip(), "domain": None, "country": country, "sector": None,
                    "description": re.sub(r"\s+", " ", desc).strip()[:1500] or None, "claimed_at": None, "discovered_at": pub,
                    "post_url": it.findtext("link"), "data_size": None, "raw": {}})
    return out


def _brand_tokens() -> set[str]:
    return {t for o in orgs() for d in o["domains"] if (t := brand_token(d))} | {"botswana"}


def _bw_or_brand(url: str, tokens: set[str]) -> str | None:
    host = urllib.parse.urlparse(url if "://" in url else "http://" + url).hostname or ""
    if host.endswith(".bw"):
        return "bw-host"
    labels = [l.replace("-", "") for l in host.split(".")]
    return next((t for t in tokens for l in labels if t in l), None)


def phishing_hits() -> tuple[list[dict], list[str]]:
    tokens, hits, errors = _brand_tokens(), {}, []
    feeds = [("openphish", "https://openphish.com/feed.txt"),
             ("phishing.database", "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt")]
    for name, url in feeds:
        try:
            for line in get(url, timeout=90, max_bytes=40_000_000).decode("utf-8", "ignore").splitlines():
                line = line.strip()
                if line and (why := _bw_or_brand(line, tokens)):
                    hits[line] = {"url": line, "feed": name, "match": why}
        except Exception as e:
            errors.append(f"phish {name}: {str(e)[:100]}")
    try:
        q = urllib.parse.quote("(url,like,~.bw~)")
        for r in get_json(f"https://api.phishstats.info/api/phishing?_where={q}&_sort=-id&_size=100", timeout=60):
            u = r.get("url", "")
            if (why := _bw_or_brand(u, tokens)):
                hits[u] = {"url": u, "feed": "phishstats", "match": why, "ip": r.get("ip")}
    except Exception as e:
        errors.append(f"phishstats: {str(e)[:100]}")
    return list(hits.values()), errors


def github_secret_leaks(max_queries: int = 6) -> tuple[list[dict], list[str]]:
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        return [], ["github leaks: no GITHUB_TOKEN"]
    queries = ['"co.bw" password', '"gov.bw" password', '"co.bw" smtp', '"ac.bw" password', '"org.bw" api_key', '"bw" "mascom" password'][:max_queries]
    out, errors = [], []
    for q in queries:
        try:
            res = get_json(f"https://api.github.com/search/code?q={urllib.parse.quote(q)}&per_page=30",
                           headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github.text-match+json"})
            for it in res.get("items", []):
                frag = " ".join(m.get("fragment", "") for m in it.get("text_matches", []))[:400]
                out.append({"fingerprint": _fp("github", it["html_url"]), "source": "github-code-search", "kind": "secret_leak",
                            "group_name": None, "victim": it["repository"]["full_name"], "domain": None, "country": "BW",
                            "sector": None, "description": redact(re.sub(r"(?i)(pass(word)?|pwd|secret|api_?key|token)\s*[:=]\s*\S+", r"\1=[REDACTED]", frag)),
                            "claimed_at": None, "discovered_at": None, "post_url": it["html_url"], "data_size": None,
                            "raw": {"query": q, "path": it.get("path")}})
        except Exception as e:
            errors.append(f"github {q}: {str(e)[:100]}")
    return out, errors


if __name__ == "__main__":
    h, e = phishing_hits()
    print(len(h), e, json.dumps(h[:10], indent=1))
