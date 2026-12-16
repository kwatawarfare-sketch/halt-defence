"""Plain dataclasses shared by collectors and triage. Mirrors api/schema.sql."""
from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class RawFinding:
    """What a collector hands to triage. `text` must already be redacted."""
    source_kind: str            # paste | telegram | forum | breach_feed | market | dns
    source_name: str
    text: str
    url: str = ""
    author: str = ""
    observed_at: str = field(default_factory=utcnow)
    meta: dict = field(default_factory=dict)

    def fingerprint(self) -> str:
        norm = re.sub(r"\s+", " ", re.sub(r"[^a-z0-9@.+ ]", "", self.text.lower())).strip()
        return hashlib.sha256(norm.encode()).hexdigest()[:32]


@dataclass
class Match:
    rule: str          # watchlist rule id, e.g. "domain.bw", "phone.bw", "keyword.critical"
    value: str         # matched text (already redacted where personal)
    category: str      # geo | domain | phone | national_id | org | critical_infra | client | data_type | sale
    weight: int = 1


@dataclass
class TriageResult:
    finding: RawFinding
    matches: list[Match]
    entities: dict
    score: int
    severity: str               # low | medium | high | critical
    critical_infra: bool
    needs_analyst: bool
    duplicate_of: str | None
    title: str
    draft: str

    def to_dict(self) -> dict:
        d = asdict(self)
        d["fingerprint"] = self.finding.fingerprint()
        return d
