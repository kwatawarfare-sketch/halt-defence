"""Core intelligence algorithms.

1. Entity resolution      victim/domain -> watched organisation (suffix match + fuzzy name match)
2. Cross-claim correlation near-duplicate claims across groups/sources (token Jaccard + domain equality)
3. Incident scoring       severity from criticality, recency decay, actor momentum, data size, geography
4. Organisation risk      logistic model over infostealer exposure, incident history, impersonation
5. Trend detection        weekly counts with EWMA baseline and z-score anomalies
6. Actor profiling        victims, sectors, first/last seen, momentum (30d rate vs 180d baseline)
7. News tagging           actors (ATT&CK + ransomware groups), techniques, CVEs, regions, relevance
"""
from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta, timezone

from core.config import org_for_domain, orgs

CRITICAL_SECTORS = {"energy", "water", "government", "telecoms", "aviation", "central bank", "financial market",
                    "regulator", "energy & utilities", "government & defense", "healthcare", "transportation"}
SADC_NAMES = {"botswana": "BW", "south africa": "ZA", "namibia": "NA", "zambia": "ZM", "zimbabwe": "ZW",
              "mozambique": "MZ", "angola": "AO", "lesotho": "LS", "eswatini": "SZ", "swaziland": "SZ",
              "malawi": "MW", "tanzania": "TZ", "congo": "CD", "madagascar": "MG", "mauritius": "MU",
              "seychelles": "SC", "comoros": "KM"}
TECHNIQUES = {
    "ransomware": ["ransomware", "encrypt", "extortion", "leak site"],
    "infostealer": ["infostealer", "stealer", "lumma", "redline", "vidar", "raccoon", "stealc"],
    "phishing": ["phishing", "smishing", "vishing", "spear-phishing", "credential harvesting"],
    "zero-day": ["zero-day", "0-day", "zero day"],
    "supply-chain": ["supply chain", "supply-chain", "dependency", "npm", "pypi"],
    "bec": ["business email compromise", "bec "],
    "ddos": ["ddos", "denial-of-service", "denial of service"],
    "sim-swap": ["sim swap", "sim-swap", "sim swapping"],
    "mobile-money-fraud": ["mobile money", "m-pesa", "orange money", "airtime"],
    "data-breach": ["data breach", "breach", "leaked", "exposed database"],
    "initial-access-broker": ["initial access", "access broker", "iab"],
    "cloud-misconfig": ["misconfigur", "s3 bucket", "exposed bucket"],
    "ai-enabled": ["deepfake", "llm", "ai-generated", "generative ai", "ai agent"],
    "edge-device-exploit": ["vpn", "firewall", "fortinet", "ivanti", "citrix", "palo alto", "cisco asa"],
    "credential-stuffing": ["credential stuffing", "password spraying", "brute force"],
}
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)


def _dt(s) -> datetime | None:
    if not s:
        return None
    if isinstance(s, datetime):
        return s if s.tzinfo else s.replace(tzinfo=timezone.utc)
    s = str(s).replace(" ", "T").replace("+00:00", "").replace("Z", "")
    s = re.sub(r"\+00$", "", s)
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(s[:26], fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _tokens(s: str) -> set[str]:
    stop = {"the", "and", "of", "ltd", "pty", "limited", "inc", "co", "company", "group", "corporation", "botswana"}
    return {t for t in re.findall(r"[a-z0-9]+", (s or "").lower()) if len(t) > 2 and t not in stop}


def jaccard(a: set, b: set) -> float:
    return len(a & b) / len(a | b) if a and b else 0.0


# 1. Entity resolution ------------------------------------------------------------------------
def resolve_org(victim: str, domain: str | None) -> dict | None:
    if domain and (o := org_for_domain(domain)):
        return o
    vt = _tokens(victim)
    best, score = None, 0.0
    for o in orgs():
        s = jaccard(vt, _tokens(o["name"]))
        if s > score:
            best, score = o, s
    return best if score >= 0.6 else None


def is_critical(inc: dict, org: dict | None) -> bool:
    if org and org.get("critical"):
        return True
    d = (inc.get("domain") or "")
    if d.endswith(".gov.bw") or d == "gov.bw":
        return True
    return (inc.get("country") == "BW") and (inc.get("sector") or "").lower() in CRITICAL_SECTORS


# 2. Cross-claim correlation ------------------------------------------------------------------
def correlate(incidents: list[dict], threshold: float = 0.5) -> list[tuple[str, str, float]]:
    """Pairs (fp_a, fp_b, similarity) that describe the same victim across different groups/sources."""
    pairs = []
    for i, a in enumerate(incidents):
        ta = _tokens(a["victim"]) | _tokens(a.get("description") or "")
        for b in incidents[i + 1:]:
            if a.get("group_name") == b.get("group_name") and a.get("source") == b.get("source"):
                continue
            same_domain = a.get("domain") and a.get("domain") == b.get("domain")
            sim = 1.0 if same_domain else jaccard(_tokens(a["victim"]), _tokens(b["victim"]))
            if sim < threshold:
                sim = max(sim, 0.8 * jaccard(ta, _tokens(b["victim"]) | _tokens(b.get("description") or "")))
            if sim >= threshold:
                pairs.append((a["fingerprint"], b["fingerprint"], round(sim, 2)))
    return pairs


# 3. Incident scoring -------------------------------------------------------------------------
def score_incident(inc: dict, critical: bool, momentum: float = 1.0, now: datetime | None = None) -> tuple[int, str]:
    now = now or datetime.now(timezone.utc)
    s = 35.0                                              # a leak-site claim is serious by default
    if inc.get("country") == "BW":
        s += 15
    if critical:
        s += 25
    when = _dt(inc.get("discovered_at")) or now
    age_days = max(0.0, (now - when).total_seconds() / 86400)
    s += 15 * math.exp(-age_days / 60)                    # recency bonus: half-life ~6 weeks
    s -= min(25, age_days / 30)                           # staleness: -1 point per month, capped
    s += min(10, 5 * math.log2(max(momentum, 1.0)))       # actor currently surging
    blob = f"{inc.get('description') or ''} {inc.get('data_size') or ''}".lower()
    if any(w in blob for w in ("not paid", "exposed", "leaked", "published")):
        s += 5
    if re.search(r"\b\d{3},\d{3}\b|\bmillion\b|\b\d+(\.\d+)?\s?(gb|tb)\b", blob):
        s += 5
    if inc.get("kind") == "telegram_post":
        s -= 10
    s = int(max(0, min(100, s)))
    level = "critical" if s >= 80 else "high" if s >= 60 else "medium" if s >= 35 else "low"
    if critical and level in ("low", "medium"):
        level = "high"
    return s, level


# 4. Organisation risk ------------------------------------------------------------------------
def org_risk(org: dict, stealer: dict | None, incidents: list[dict], lookalikes: int, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    emp = (stealer or {}).get("employees", 0)
    users = (stealer or {}).get("users", 0)
    third = (stealer or {}).get("third_parties", 0)
    inc_weight = sum(math.exp(-max(0, (now - (_dt(i.get("discovered_at")) or now)).days) / 365) for i in incidents)
    # Logistic over log-scaled evidence; coefficients hand-set, to be fitted once labelled outcomes exist.
    z = (-3.0 + 1.6 * math.log1p(emp) + 0.35 * math.log1p(users) + 0.5 * math.log1p(third)
         + 2.2 * inc_weight + 0.4 * math.log1p(lookalikes) + (0.6 if org.get("critical") else 0))
    score = int(round(100 / (1 + math.exp(-z))))
    level = "critical" if score >= 80 else "high" if score >= 60 else "medium" if score >= 35 else "low"
    return {"domain": org["domains"][0], "org_name": org["name"], "sector": org.get("sector"),
            "critical": bool(org.get("critical")), "score": score, "level": level,
            "factors": {"stealer_employees": emp, "stealer_users": users, "stealer_third_parties": third,
                        "incident_weight": round(inc_weight, 2), "incidents": len(incidents), "lookalike_certs": lookalikes}}


# 5. Trend detection --------------------------------------------------------------------------
def weekly_series(incidents: list[dict], weeks: int = 52, now: datetime | None = None) -> list[tuple[date, int]]:
    now = now or datetime.now(timezone.utc)
    start = (now - timedelta(weeks=weeks)).date()
    start -= timedelta(days=start.weekday())
    counts = Counter()
    for i in incidents:
        d = _dt(i.get("discovered_at"))
        if d and d.date() >= start:
            wk = d.date() - timedelta(days=d.date().weekday())
            counts[wk] += 1
    return [(start + timedelta(weeks=k), counts.get(start + timedelta(weeks=k), 0)) for k in range(weeks + 1)]


def ewma_anomalies(series: list[tuple[date, int]], alpha: float = 0.3, z_thresh: float = 2.5, metric: str = "") -> list[dict]:
    out, mean, var = [], None, 0.0
    for period, v in series:
        if mean is None:
            mean = float(v)
            out.append({"metric": metric, "period": period.isoformat(), "value": v, "baseline": mean, "zscore": 0, "anomaly": False})
            continue
        sd = math.sqrt(var) if var > 0 else 1.0
        z = (v - mean) / sd
        anomaly = z >= z_thresh and v >= 3
        out.append({"metric": metric, "period": period.isoformat(), "value": v, "baseline": round(mean, 2),
                    "zscore": round(z, 2), "anomaly": anomaly})
        diff = v - mean
        mean += alpha * diff
        var = (1 - alpha) * (var + alpha * diff * diff)
    return out


# 6. Actor profiling --------------------------------------------------------------------------
def actor_profiles(incidents: list[dict], now: datetime | None = None, attack_groups: dict | None = None) -> list[dict]:
    now = now or datetime.now(timezone.utc)
    by = defaultdict(list)
    for i in incidents:
        if i.get("kind") == "ransomware_claim" and i.get("group_name"):
            by[i["group_name"].lower()].append(i)
    out = []
    for g, items in by.items():
        dates = [d for d in (_dt(i.get("discovered_at")) for i in items) if d]
        recent = sum(1 for d in dates if (now - d).days <= 30)
        base = sum(1 for d in dates if 30 < (now - d).days <= 210) / 6
        sectors = Counter((i.get("sector") or "unknown") for i in items)
        mitre = (attack_groups or {}).get(g, {})
        out.append({
            "name": items[0]["group_name"], "victims_total": len(items),
            "victims_sadc": sum(1 for i in items if i.get("country") in set(SADC_NAMES.values())),
            "victims_bw": sum(1 for i in items if i.get("country") == "BW"),
            "first_seen": min(dates).isoformat() if dates else None, "last_seen": max(dates).isoformat() if dates else None,
            "sectors": dict(sectors.most_common(6)), "momentum": round((recent + 1) / (base + 1), 2), "mitre_id": mitre.get("id"),
            "profile": {"recent_30d": recent, "baseline_per_30d": round(base, 2)},
        })
    return sorted(out, key=lambda a: (-a["victims_bw"], -a["victims_sadc"], -a["momentum"]))


# 7. News tagging -----------------------------------------------------------------------------
def tag_news(item: dict, actor_names: set[str], attack_groups: dict | None = None) -> dict:
    blob = f"{item['title']} {item.get('summary') or ''}"
    low = blob.lower()
    techniques = sorted(t for t, kws in TECHNIQUES.items() if any(k in low for k in kws))
    actors = set()
    for a in actor_names:
        if len(a) >= 4 and re.search(r"(?<![a-z0-9])" + re.escape(a.lower()) + r"(?![a-z0-9])", low):
            actors.add(a)
    for alias, g in (attack_groups or {}).items():
        if len(alias) >= 5 and re.search(r"(?<![a-z0-9])" + re.escape(alias) + r"(?![a-z0-9])", low):
            actors.add(g["name"])
    regions = sorted({cc for name, cc in SADC_NAMES.items() if name in low} | ({"AFRICA"} if "africa" in low else set()))
    cves = sorted({c.upper() for c in CVE_RE.findall(blob)})
    rel = 10 + 8 * min(len(techniques), 3) + 10 * min(len(actors), 3) + 4 * min(len(cves), 3)
    rel += 50 if "BW" in regions else 25 if (set(regions) - {"AFRICA"}) else 12 if "AFRICA" in regions else 0
    return {**item, "techniques": techniques, "actors": sorted(actors)[:12], "regions": regions, "cves": cves[:20],
            "tags": techniques[:6], "relevance": min(100, rel)}
