"""Base class for every collector.

Enforces the hard rules centrally: read-only, rate limited, redacted at ingest, audit logged.
A collector subclass implements `fetch()` and yields raw (unredacted) items; the base class redacts
them before anything else sees them.
"""
from __future__ import annotations

import time
from abc import ABC, abstractmethod
from collections.abc import Iterator

from core.audit import AuditLog
from core.models import RawFinding
from core.privacy import redact


class Collector(ABC):
    kind: str = "generic"           # paste | telegram | forum | breach_feed | market | dns
    name: str = "collector"
    min_interval_s: float = 2.0     # politeness between requests to one source
    enabled: bool = False           # every source is off until its legal basis is recorded

    def __init__(self, audit: AuditLog | None = None, legal_basis: str = ""):
        self.audit = audit or AuditLog()
        self.legal_basis = legal_basis
        self._last = 0.0

    def throttle(self) -> None:
        wait = self.min_interval_s - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        self._last = time.monotonic()

    @abstractmethod
    def fetch(self) -> Iterator[dict]:
        """Yield dicts with at least 'text'; optional 'url', 'author', 'observed_at', 'meta'. READ ONLY."""

    def run(self) -> Iterator[RawFinding]:
        if not self.enabled or not self.legal_basis:
            self.audit.write(self.name, "skipped", "source", self.name, reason="disabled or no legal basis recorded")
            return
        self.audit.write(self.name, "run_started", "source", self.name, legal_basis=self.legal_basis)
        n = 0
        for item in self.fetch():
            f = RawFinding(self.kind, self.name, redact(item["text"]), item.get("url", ""), item.get("author", ""),
                           meta=item.get("meta", {}))
            if item.get("observed_at"):
                f.observed_at = item["observed_at"]
            n += 1
            self.audit.write(self.name, "collected", "finding", f.fingerprint(), url=f.url)
            yield f
        self.audit.write(self.name, "run_finished", "source", self.name, items=n)
