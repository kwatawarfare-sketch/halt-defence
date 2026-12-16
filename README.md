# HALT DEFENCE

**Threat intelligence for Botswana.** A Blackhalt product (a Motswana Intelligence defence division).

Halt Defence tells Botswana organisations and citizens when their data shows up where it should not: leaked
credentials, stolen session cookies, network access offered for sale, and phishing look-alike domains. It watches
passively, triages with AI, and puts a human analyst in front of every high-severity alert.

> Status: **pre-pilot MVP**. Private repository. Security tooling: do not make public without review.

---

## The four products

| Product | What it does | Who it is for |
|---|---|---|
| **Halt Watch** | Monitors a client's domains (e.g. `@bank.co.bw`) for leaked emails, passwords, session cookies and access-for-sale posts, and alerts fast. | Banks, telcos, ministries, enterprises |
| **Halt Check** | Free public page where anyone checks whether their email was leaked. k-anonymity lookup (only a 5-char hash prefix leaves the browser). Never shows passwords. | Every Motswana |
| **Halt Intel** | AI agents read hacker forums, Telegram channels, paste sites and leak markets around the clock for Botswana terms. An LLM triage agent translates (English / Setswana), extracts entities, scores severity, de-duplicates and drafts the alert. An analyst approves high-severity alerts. | Halt Watch clients, bwCSIRT, national security partners |
| **Halt Disclose** | Responsible-disclosure and bug-bounty desk with a safe-harbour policy. Researchers report; the client pays the bounty. **No ransom negotiation, ever.** Crimes go to bwCSIRT (BOCRA) and the Botswana Police Service. | Researchers and clients |

## Hard rules (non-negotiable)

1. **Passive, read-only collection.** We observe public or lawfully accessible sources. We never log in with stolen
   credentials, never exploit, never hack back.
2. **Never buy data. Never talk to sellers.** No purchases, no negotiation, no "proof" requests.
3. **Minimum data.** No full personal-data dumps. Only the verification samples needed to confirm an exposure,
   hashed or masked at ingest, deleted on schedule. Plain-text passwords are never stored or displayed.
4. **Critical infrastructure same day.** Findings about airports, government, energy, water, telecoms or the
   financial system are flagged for same-day reporting to bwCSIRT.
5. **Full audit log.** Every collection, triage decision, analyst action and disclosure is written to an
   append-only, hash-chained audit log.
6. **Legal review before launch.** A Botswana lawyer reviews the platform against the Cybercrime and Computer
   Related Crimes Act, 2018 and the Data Protection Act before any pilot data is processed.

See [docs/ETHICS-AND-LEGAL.md](docs/ETHICS-AND-LEGAL.md).

## Architecture

```
 sources (paste sites, breach feeds, public Telegram, forums, CT logs / DNS)
        │   passive, rate-limited, audit-logged
        ▼
 collectors/  ──►  raw findings (redacted at ingest)
        │
        ▼
 triage/      watchlist match ► entity extraction ► severity ► dedupe ► LLM draft
        │                                                    │
        │                                   high severity ──►  analyst review
        ▼                                                    ▼
 api/ (Supabase Postgres + RLS)  orgs · domains · exposures · alerts · sources · audit_log
        │
        ▼
 web/   client dashboard · Halt Check public page · (later) Disclose portal
```

Details in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Repository layout

```
core/         shared models, k-anonymity hashing, redaction, hash-chained audit log
collectors/   Python workers: paste sites, breach feeds, Telegram reader (Telethon stub), look-alike domain scanner
triage/       watchlist (Botswana terms), matcher, severity, dedupe, LLM triage agent
api/          Supabase SQL schema with RLS; edge function for Halt Check range lookups
web/          dashboard + Halt Check page (Blackhalt design: obsidian UI, signal orange for alerts only)
scripts/      demo-data generator, CLIs
tests/        unit tests (stdlib unittest)
```

## Quick start (MVP slice)

```bash
python3 -m unittest discover -s tests          # run tests (no dependencies needed)
python3 -m collectors.lookalike demobank.co.bw  # look-alike domains for a .bw domain
python3 -m collectors.lookalike demobank.co.bw --resolve   # also check which ones resolve in DNS
python3 -m triage.matcher "selling 12k @demobank.co.bw combos, +267 71 234 567"
python3 scripts/make_demo_data.py               # regenerate synthetic dashboard + Halt Check data
cd web && python3 -m http.server 8080           # open http://localhost:8080
```

All demo data is **synthetic**. `demobank.co.bw` and every person, email and number in `web/data/` is fictitious.

## Roadmap

| Phase | Window | Deliverables |
|---|---|---|
| **1. Pilot** | Months 0–3 | Halt Check public page; Halt Watch for one pilot client (a bank or telco): domain verification, breach-feed + paste monitoring, alerts by email; legal review; audit log |
| **2. Intel** | Months 3–6 | Public Telegram + forum monitoring, LLM triage in production with analyst queue, phishing look-alike domain alerts (CT logs + DNS), client dashboard |
| **3. Disclose** | Months 6–12 | Halt Disclose portal, safe-harbour policy, bounty payouts, bwCSIRT referral workflow |
| **4. SADC** | 12 months + | Watchlists and partners for South Africa, Namibia, Zambia, Zimbabwe |

---

© 2026 Blackhalt. All rights reserved. Proprietary and confidential.
