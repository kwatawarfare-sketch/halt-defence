"""Generate SYNTHETIC demo data for the dashboard and the Halt Check page.

Every organisation, person, email, handle and number here is fictitious. The demo client is
"Demo Bank Botswana" (demobank.co.bw). Real Botswana organisations appear only as watchlist terms
inside invented posts, to exercise the critical-infrastructure path.

    python3 scripts/make_demo_data.py
"""
from __future__ import annotations

import json
import random
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from collectors.lookalike import generate  # noqa: E402
from core.audit import AuditLog  # noqa: E402
from core.models import RawFinding  # noqa: E402
from core.privacy import k_anon_split, redact  # noqa: E402
from triage.agent import TriageAgent  # noqa: E402

random.seed(267)
WEB = ROOT / "web" / "data"
CLIENT = "demobank.co.bw"
NOW = datetime(2026, 12, 16, 20, 0, tzinfo=timezone.utc)

POSTS = [
    ("telegram", "t.me/demo_leaks_channel", -2, "@demo_broker",
     "WTS fresh stealer logs Botswana, 3.4k logs incl. session cookies for demobank.co.bw internet banking. 450 USD, escrow ok. tg @demo_broker"),
    ("forum", "demo-forum / Databases", -5, "demo_seller77",
     "Selling Demo Bank Botswana customer database, 128,000 records: names, Omang, phone +267 71 000 001, balances. Price 3000 USDT. Omang ID sample 123419876 223428765 345612345"),
    ("paste", "paste-feed", -9, "",
     "combo list mixed africa\nm.demo@demobank.co.bw:Winter2026!\nt.sample@demobank.co.bw:pass1234\nk.fake@demobank.co.bw:Gaborone#77\n1,200 emails total"),
    ("market", "demo-market", -1, "@demo_access",
     "Initial access: VPN access to a Gaborone bank (demobank.co.bw), domain admin, 2,000 users. 8000 USD. PM me"),
    ("telegram", "t.me/demo_osint_bw", -3, "@demo_osint_bw",
     "Dumela rra, go rekisa tshedimosetso ya batho ba Botswana. 40k records Mascom numbers +267 72 000 002. madi: 200 USD"),
    ("forum", "demo-forum / Access", -0.5, "demo_ia_broker",
     "Selling RDP access to Sir Seretse Khama International Airport contractor network, BW, 1500 USD. tg @demo_ia_broker"),
    ("paste", "paste-feed", -12, "",
     "leaked gov.bw portal admin panel creds, 37 accounts, Botswana ministry staff, dump inside"),
    ("telegram", "t.me/demo_leaks_channel", -2, "@demo_broker",
     "WTS fresh stealer logs Botswana, 3.4k logs incl. session cookies for demobank.co.bw internet banking. 450 USD, escrow ok. tg @demo_broker"),
    ("forum", "demo-forum / General", -20, "random_user",
     "Anyone visited Maun and the Okavango Delta? Botswana trip tips please"),
    ("breach_feed", "hibp-domain (demo)", -30, "",
     "214 accounts @demobank.co.bw found in a third-party breach (demo shopping site). Data: email, password hashes"),
]


def build_findings(audit: AuditLog):
    agent = TriageAgent([CLIENT], audit)
    alerts = []
    for i, (kind, src, days, author, text) in enumerate(POSTS):
        f = RawFinding(kind, src, redact(text), author=author,
                       observed_at=(NOW + timedelta(days=days)).isoformat(timespec="minutes"))
        r = agent.triage(f)
        if r is None:
            continue
        status = "duplicate" if r.duplicate_of else ("pending_review" if r.needs_analyst else "sent")
        if r.severity == "low" and "client.domain" not in {m.rule for m in r.matches}:
            status = "logged"
        if r.critical_infra and not r.duplicate_of:
            status = "pending_review"
        alerts.append({
            "id": f"AL-{1001 + i}", "title": r.title, "severity": r.severity, "score": r.score,
            "critical_infra": r.critical_infra, "status": status, "source_kind": kind, "source": src,
            "observed_at": f.observed_at, "excerpt": f.text[:280], "entities": r.entities,
            "rules": sorted({m.rule for m in r.matches}), "draft": r.draft, "duplicate_of": r.duplicate_of,
        })
    return alerts


def build_lookalikes():
    cands = generate(CLIENT)
    top = [c for c in cands if c.fuzzer in ("homoglyph", "idn-homoglyph", "combosquat", "zone-swap", "tld-swap", "dotted-combo")][:40]
    # Synthetic "registered" flags for the demo (real scans use collectors.lookalike --resolve).
    live = {"demobank-login.com": ("2026-12-14", "198.51.100.23", "phishing kit suspected"),
            "dem0bank.co.bw": ("2026-12-09", "203.0.113.7", "parked"),
            "demobank-co-bw.com": ("2026-12-15", "198.51.100.88", "mirrors login page"),
            "demobank.org.bw": ("2025-03-02", "192.0.2.10", "registered, no content")}
    have = {c.domain for c in top}
    top += [c for c in cands if c.domain in live and c.domain not in have]
    out = []
    for c in top:
        reg = live.get(c.domain)
        out.append({"domain": c.domain, "unicode": c.unicode, "fuzzer": c.fuzzer, "risk": c.risk,
                    "registered": bool(reg), "first_seen": reg[0] if reg else None,
                    "ip": reg[1] if reg else None, "note": reg[2] if reg else None})
    out.sort(key=lambda x: (not x["registered"], -x["risk"], x["domain"]))
    return out, len(cands)


def build_check_index():
    first = ["kagiso", "neo", "lesedi", "tumelo", "boitumelo", "onalenna", "thato", "mpho", "kabelo", "naledi"]
    last = ["demo", "sample", "test", "fake"]
    domains = ["demobank.co.bw", "demomail.bw", "demotelco.co.bw"]
    emails = sorted({f"{random.choice(first)}.{random.choice(last)}@{random.choice(domains)}" for _ in range(60)})
    rng = WEB / "range"
    shutil.rmtree(rng, ignore_errors=True)
    rng.mkdir(parents=True)
    buckets: dict[str, list[str]] = {}
    for e in emails:
        p, s = k_anon_split(e)
        buckets.setdefault(p, []).append(f"{s}:{random.randint(1, 4)}")
    for p, lines in buckets.items():
        (rng / f"{p}.txt").write_text("\n".join(lines) + "\n")
    return emails


def main():
    WEB.mkdir(parents=True, exist_ok=True)
    audit_path = WEB / "demo-audit.jsonl"
    audit_path.unlink(missing_ok=True)
    audit = AuditLog(audit_path)
    alerts = build_findings(audit)
    looks, total = build_lookalikes()
    emails = build_check_index()
    ok, n = audit.verify()
    data = {
        "synthetic": True,
        "generated_at": NOW.isoformat(),
        "client": {"name": "Demo Bank Botswana", "domain": CLIENT, "sector": "bank", "plan": "Halt Watch pilot"},
        "alerts": alerts,
        "lookalikes": looks,
        "lookalike_candidates_total": total,
        "audit": {"entries": n, "chain_ok": ok},
        "stats": {
            "exposed_accounts": 1200 + 214 + 3400,
            "open_alerts": sum(a["status"] == "pending_review" for a in alerts),
            "critical_infra": sum(a["critical_infra"] and not a["duplicate_of"] for a in alerts),
            "registered_lookalikes": sum(l["registered"] for l in looks),
        },
    }
    (WEB / "demo.json").write_text(json.dumps(data, indent=2, ensure_ascii=False))
    (WEB / "check-demo-emails.json").write_text(json.dumps(emails[:6], indent=2))
    print(f"{len(alerts)} alerts, {len(looks)} look-alikes shown of {total}, {len(emails)} Halt Check emails, audit {n} entries ok={ok}")


if __name__ == "__main__":
    main()
