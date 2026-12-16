"""Halt Intel triage agent.

Pipeline per finding: watchlist match -> entity extraction -> severity -> dedupe -> LLM enrichment -> draft.

The LLM step is optional and pluggable: set HALT_LLM_API_KEY (and optionally HALT_LLM_BASE_URL,
HALT_LLM_MODEL) for any OpenAI-compatible chat-completions endpoint. Without a key the agent uses
rules only. The model receives REDACTED text only and has no tools.
"""
from __future__ import annotations

import json
import os
import urllib.request
from datetime import datetime, timedelta, timezone

from core.audit import AuditLog
from core.models import RawFinding, TriageResult
from triage.matcher import is_botswana_relevant, is_critical, looks_setswana, match_text
from triage.severity import extract_entities, score

SYSTEM_PROMPT = """You are the Halt Intel triage analyst for Botswana. You receive a REDACTED post from a
public source plus rule-extracted entities. Reply with JSON only:
{"language": "en|tn|mixed|other", "translation_en": "...", "organisations": [...], "record_count": int|null,
 "price": str|null, "seller": str|null, "summary": "one sentence", "title": "short alert title",
 "recommended_actions": ["..."]}
Never invent facts. Never include passwords or full personal data. Botswana context: Setswana is common."""


class Deduper:
    """Fingerprint + entity-key dedupe within a time window."""

    def __init__(self, window_days: int = 30):
        self.window = timedelta(days=window_days)
        self.seen: dict[str, tuple[str, datetime]] = {}

    def check(self, fingerprint: str, entity_key: str) -> str | None:
        now = datetime.now(timezone.utc)
        for key in (fingerprint, entity_key):
            if key in self.seen and now - self.seen[key][1] < self.window:
                return self.seen[key][0]
        self.seen[fingerprint] = (fingerprint, now)
        if entity_key:
            self.seen[entity_key] = (fingerprint, now)
        return None


def _llm(text: str, entities: dict) -> dict | None:
    key = os.environ.get("HALT_LLM_API_KEY")
    if not key:
        return None
    base = os.environ.get("HALT_LLM_BASE_URL", "https://api.openai.com/v1").rstrip("/")
    body = {
        "model": os.environ.get("HALT_LLM_MODEL", "gpt-4o-mini"),
        "response_format": {"type": "json_object"},
        "temperature": 0,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": json.dumps({"post": text[:6000], "entities": entities})},
        ],
    }
    req = urllib.request.Request(base + "/chat/completions", data=json.dumps(body).encode(),
                                 headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(json.loads(r.read())["choices"][0]["message"]["content"])
    except Exception as e:  # never let enrichment block triage
        return {"error": str(e)[:200]}


def _rule_title(entities: dict, severity: str) -> str:
    what = {"data.access": "Network access offered", "data.stealer": "Stealer logs / session cookies",
            "data.credentials": "Leaked credentials", "data.dump": "Data leak"}
    kind = next((what[d] for d in ("data.access", "data.stealer", "data.credentials", "data.dump")
                 if d in entities["data_types"]),
                "Data offered for sale" if entities.get("for_sale") and entities.get("record_count") else "Botswana mention")
    target = (entities["domains"] or entities["organisations"] or ["Botswana"])[0]
    return f"[{severity.upper()}] {kind}: {target}"


def _rule_draft(f: RawFinding, entities: dict, severity: str, critical: bool) -> str:
    lines = [
        f"Source: {f.source_kind} / {f.source_name}" + (f" ({f.url})" if f.url else ""),
        f"Observed: {f.observed_at}",
        f"Organisations: {', '.join(entities['organisations']) or 'unknown'}",
        f"Domains: {', '.join(entities['domains']) or 'none'}",
        f"Data: {', '.join(d.split('.')[1] for d in entities['data_types']) or 'mention only'}",
        f"Records: {entities['record_count'] or 'unknown'}  Price: {entities['price'] or 'n/a'}  Seller: {entities['seller'] or 'unknown'}",
        "",
        "Recommended actions: force password resets for affected accounts, revoke active sessions, "
        "enable MFA, review sign-in logs for the listed domains.",
    ]
    if critical:
        lines.append("CRITICAL INFRASTRUCTURE: report to bwCSIRT (BOCRA) today.")
    lines.append("Halt Defence collects passively. We did not buy, download or contact the seller.")
    return "\n".join(lines)


class TriageAgent:
    def __init__(self, client_domains: list[str] | None = None, audit: AuditLog | None = None):
        self.client_domains = client_domains or []
        self.audit = audit or AuditLog()
        self.dedupe = Deduper()

    def triage(self, f: RawFinding) -> TriageResult | None:
        matches = match_text(f.text, self.client_domains)
        if not is_botswana_relevant(matches):
            self.audit.write("triage", "discarded", "finding", f.fingerprint(), reason="no Botswana signal")
            return None
        critical = is_critical(matches)
        entities = extract_entities(f.text, matches, f.author)
        entities["language_hint"] = "tn" if looks_setswana(f.text) else "en"
        s, sev = score(matches, entities, critical)
        ekey = "|".join([",".join(entities["domains"] or entities["organisations"]),
                         ",".join(entities["data_types"]), entities["seller"] or ""])
        dup = self.dedupe.check(f.fingerprint(), ekey if entities["seller"] else "")

        enrichment = _llm(f.text, entities) if sev in ("high", "critical") or entities["language_hint"] == "tn" else None
        title = (enrichment or {}).get("title") or _rule_title(entities, sev)
        draft = _rule_draft(f, entities, sev, critical)
        if enrichment and "summary" in enrichment:
            draft = enrichment["summary"] + "\n\n" + draft
            entities["llm"] = {k: enrichment.get(k) for k in ("language", "translation_en", "recommended_actions")}

        result = TriageResult(f, matches, entities, s, sev, critical, sev in ("high", "critical"), dup, title, draft)
        self.audit.write("triage", "triaged", "finding", f.fingerprint(), severity=sev, score=s,
                         critical_infra=critical, duplicate_of=dup, rules=sorted({m.rule for m in matches}))
        return result
