"""Infostealer exposure per watched domain (Hudson Rock Cavalier free OSINT endpoint).

Returns counts of infected machines that held credentials for the domain, split into employees,
users and third parties, plus the login URLs seen. No credentials are returned or stored.

    python3 -m collectors.infostealers wuc.bw
"""
from __future__ import annotations

import json
import sys
import time

from core.http import get_json

URL = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain={d}"


def lookup(domain: str) -> dict:
    d = get_json(URL.format(d=domain), timeout=45)
    data = d.get("data") or {}
    emp_urls = [{"url": u.get("url"), "n": u.get("occurrence")} for u in (data.get("employees_urls") or [])][:15]
    return {
        "domain": domain,
        "employees": int(d.get("employees") or 0),
        "users": int(d.get("users") or 0),
        "third_parties": int(d.get("third_parties") or 0),
        "total": int(d.get("total") or 0),
        "employee_urls": emp_urls,
    }


def lookup_many(domains: list[str], min_interval_s: float = 3.0) -> tuple[list[dict], list[str]]:
    out, errors = [], []
    for i, dom in enumerate(domains):
        if i:
            time.sleep(min_interval_s)
        try:
            out.append(lookup(dom))
        except Exception as e:  # keep going: one bad domain must not stop the run
            errors.append(f"infostealers {dom}: {str(e)[:120]}")
    return out, errors


if __name__ == "__main__":
    print(json.dumps(lookup(sys.argv[1]), indent=2))
