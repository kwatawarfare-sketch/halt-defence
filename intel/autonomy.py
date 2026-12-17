"""Autonomy policy: what Halt does on its own at each level.

L0 MANUAL      collect only when a human runs it
L1 COLLECT     scheduled collection + audit log
L2 TRIAGE      + scoring, correlation, actor profiling, trend detection, risk scores   (default)
L3 PUBLISH     + low/medium findings published to the dashboard automatically, bwCSIRT drafts prepared
L4 SELF-TUNE   + watchlist self-expansion (new .bw roots, new actor names), source health back-off

Human gates that NO level removes (hard rules): approving high/critical alerts, sending anything to a
client or bwCSIRT, any public statement, adding a source without a recorded legal basis.
"""
from __future__ import annotations

import os

LEVELS = ["L0", "L1", "L2", "L3", "L4"]
HUMAN_GATES = ("approve high/critical alerts", "send to client or bwCSIRT", "public statements", "new source legal basis")


def level() -> str:
    lv = os.environ.get("HALT_AUTONOMY", "L3").upper()
    return lv if lv in LEVELS else "L2"


def at_least(lv: str) -> bool:
    return LEVELS.index(level()) >= LEVELS.index(lv)


def status_for(severity: str, critical: bool) -> str:
    if severity in ("high", "critical") or critical:
        return "pending_review"            # always a human
    return "approved" if at_least("L3") else "draft"
