"""Reference datasets: CISA Known Exploited Vulnerabilities and MITRE ATT&CK (groups + techniques).

They feed the tagger (actor and technique vocabularies) and the KEV table.
"""
from __future__ import annotations

import json
from pathlib import Path

from core.config import ROOT, sources
from core.http import get, get_json

CACHE = ROOT / "data" / "cache"


def kev() -> list[dict]:
    d = get_json(sources()["datasets"]["cisa_kev"], timeout=60)
    return [{"cve": v["cveID"], "vendor": v.get("vendorProject"), "product": v.get("product"),
             "name": v.get("vulnerabilityName"), "date_added": v.get("dateAdded"),
             "ransomware_use": v.get("knownRansomwareCampaignUse"), "due_date": v.get("dueDate")}
            for v in d.get("vulnerabilities", [])]


def attack_vocab(refresh: bool = False) -> dict:
    """{'groups': {name_lower: {name, id, aliases}}, 'techniques': {name_lower: id}} cached on disk."""
    CACHE.mkdir(parents=True, exist_ok=True)
    path = CACHE / "attack_vocab.json"
    if path.exists() and not refresh:
        return json.loads(path.read_text())
    bundle = json.loads(get(sources()["datasets"]["mitre_attack"], timeout=180, max_bytes=120_000_000))
    groups, techniques = {}, {}
    for o in bundle.get("objects", []):
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ext = next((r.get("external_id") for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if o.get("type") == "intrusion-set":
            for n in [o["name"], *o.get("aliases", [])]:
                if len(n) >= 4:
                    groups[n.lower()] = {"name": o["name"], "id": ext}
        elif o.get("type") == "attack-pattern" and ext and not o.get("x_mitre_is_subtechnique"):
            techniques[o["name"].lower()] = ext
    vocab = {"groups": groups, "techniques": techniques}
    path.write_text(json.dumps(vocab))
    return vocab
