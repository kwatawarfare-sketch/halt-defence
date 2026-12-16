# Halt Defence architecture

## Principles

- **Passive by design.** Collectors only read. No component can post, buy, message or authenticate to a criminal
  service. Code review rejects any collector that writes to a source.
- **Redact at the edge.** Personal data is minimised the moment it is collected: emails are hashed (SHA-256 for
  storage, SHA-1 prefix buckets for Halt Check) and masked for display (`k***@demobank.co.bw`); passwords are reduced
  to a boolean `password_present` plus an optional strength class and are never stored.
- **Everything is audited.** Every component writes to the hash-chained audit log (`core/audit.py` locally,
  `audit_log` table in production). Each entry carries the SHA-256 of the previous entry, so tampering is detectable.
- **Humans approve what matters.** High and critical alerts wait in an analyst queue. Critical-infrastructure
  findings additionally raise a same-day bwCSIRT reporting task.

## Components

### collectors/ (Python workers)

| Worker | Source | Status |
|---|---|---|
| `paste.py` | Public paste-site feeds that permit automated reading (official scraping APIs only) | stub, disabled by default |
| `breach_feeds.py` | Commercial / public breach APIs (e.g. HIBP domain search for **verified** client domains) | stub, needs API key |
| `telegram_reader.py` | Public Telegram channels, read-only, via Telethon with a dedicated research account | stub, needs research credentials from the owner |
| `lookalike.py` | Domain permutations (typos, homoglyphs, TLD swaps such as `.co.bw` → `.com`) + DNS resolution | **working** |

Every collector inherits `collectors/base.py`: rate limiting, robots/ToS flag per source, redaction and audit logging
are applied by the base class, not by each worker.

### triage/

1. **Watchlist match** (`watchlist.toml`, `matcher.py`): Botswana keywords, `.bw` / `.co.bw` domains, `+267` numbers,
   Omang ID pattern, critical-infrastructure names, client domains. **Working.**
2. **Entity extraction**: organisation, record count, price, seller handle, data types (regex first, LLM second).
3. **Severity** (`severity.py`): 0–100 score from data type, record count, freshness, sale offer, client match and
   critical-infrastructure flag → `low | medium | high | critical`. **Working.**
4. **Dedupe**: normalised-text fingerprint plus entity key (org + data type + seller) within a 30-day window.
5. **LLM agent** (`agent.py`): translates Setswana ↔ English, fills gaps in extraction, writes the alert draft.
   Provider is pluggable (any OpenAI-compatible endpoint via env vars); falls back to rules when no key is set.
   The model never sees raw passwords and has no tools that reach the outside world.

### api/ (Supabase)

A **separate Supabase project** from Blackhalt Safety, so security data never shares a database with the family
safety app. Tables: `orgs`, `org_members`, `domains`, `sources`, `exposures`, `alerts`, `audit_log`,
`check_index`. Row Level Security on every table:

- Client users see only their own organisation's domains, exposures and alerts.
- Analysts (`analysts` table) see everything and approve alerts.
- Collectors and triage write with the service role only.
- `audit_log` is insert-only; a trigger blocks `UPDATE` and `DELETE` for everyone.
- `check_index` is not selectable; the public reaches it only through the `halt_check_range(prefix)` function,
  which returns hash suffixes for one 5-character prefix (k-anonymity).

### web/

- `index.html`: client dashboard (exposures, alerts, look-alike domains, critical-infra queue).
- `check.html`: Halt Check. The browser computes `SHA-1(lowercase(email))`, sends only the first 5 hex characters,
  receives every suffix in that bucket and compares locally. The server never learns which email was checked.
- Static, hostable on GitHub Pages; talks to Supabase with the anon key + RLS in production.

## Data flow for one finding

```
collector reads post ─► redact (hash/mask) ─► audit "collected"
  ─► matcher hits? no ─► discard (audit "discarded")
                 yes ─► extract ─► score ─► dedupe ─► LLM draft ─► audit "triaged"
  ─► severity ≥ high ─► analyst queue ─► approve/dismiss ─► audit "reviewed"
  ─► critical infra ─► bwCSIRT task (same day) ─► audit "reported"
  ─► alert to client (email / dashboard) ─► audit "notified"
```

## Retention

- Raw excerpts: 30 days, then deleted (only redacted text is ever stored).
- Verification samples: deleted once the client confirms or 14 days, whichever is first.
- Audit log: 7 years.
