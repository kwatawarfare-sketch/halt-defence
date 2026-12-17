"""Halt Defence autonomous pipeline.

    python3 scripts/run_pipeline.py --mode hourly   # Botswana claims, global recent claims, news, Telegram, rescoring
    python3 scripts/run_pipeline.py --mode daily    # + SADC claims, infostealer exposure, CT inventory, impersonation, KEV, ATT&CK

Writes to Supabase when SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are set, else to data/out/*.json.
"""
from __future__ import annotations

import argparse
import sys
import traceback
from collections import defaultdict
from datetime import date, datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from collectors import ct_logs, datasets, extra_feeds, infostealers, news, ransomware_live, telegram_public  # noqa: E402
from core.config import org_for_domain, orgs, sources  # noqa: E402
from core.store import Store  # noqa: E402
from intel import algorithms as A  # noqa: E402
from intel import autonomy  # noqa: E402
from intel import watch  # noqa: E402
from triage.matcher import is_botswana_relevant, match_text  # noqa: E402

INCIDENT_COLS = ("fingerprint", "source", "kind", "group_name", "victim", "domain", "country", "sector", "org_name",
                 "description", "claimed_at", "discovered_at", "post_url", "data_size", "critical_infra", "severity",
                 "score", "status", "raw")


def canon_fp(group, victim) -> str:
    import hashlib, re as _re
    v = _re.sub(r"[^a-z0-9]", "", (victim or "").lower().replace("https://", "").replace("www.", ""))
    g = _re.sub(r"[^a-z0-9]", "", (group or "").lower())
    return hashlib.sha256(f"{g}|{v}".encode()).hexdigest()[:32]


def log(msg: str):
    print(f"[{datetime.now(timezone.utc):%H:%M:%S}] {msg}", flush=True)


class Run:
    def __init__(self, store: Store):
        self.store, self.stats, self.errors = store, defaultdict(int), []

    def safe(self, name, fn, *a, **k):
        try:
            return fn(*a, **k)
        except Exception as e:
            self.errors.append(f"{name}: {type(e).__name__}: {str(e)[:200]}")
            log(f"ERROR {name}: {e}")
            traceback.print_exc()
            return None

    def audit(self, action: str, **details):
        self.safe("audit", self.store.audit, "pipeline", action, "run", details.get("run_id", ""), details)


def collect_incidents(run: Run, mode: str) -> list[dict]:
    cfg = sources()["ransomware_live"]
    out = []
    countries = cfg["sadc"] if mode == "daily" else [cfg["home_country"]]
    for cc in countries:
        rows = run.safe(f"ransomware_live {cc}", ransomware_live.country_victims, cc) or []
        log(f"ransomware.live {cc}: {len(rows)}")
        out += rows
    recent = run.safe("ransomware_live recent", ransomware_live.recent_victims) or []
    log(f"ransomware.live recent (global): {len(recent)}")
    out += recent
    for name, fn in (("ransomlook", extra_feeds.ransomlook_recent), ("ransomfeed", extra_feeds.ransomfeed_rss)):
        rows = run.safe(name, fn) or []
        log(f"{name}: {len(rows)}")
        out += rows
    gh, errs = extra_feeds.github_secret_leaks()
    out += gh
    run.errors += [e for e in errs if "no GITHUB_TOKEN" not in e]
    tg = sources()["telegram_public"]
    if tg.get("enabled") and tg.get("channels"):
        def bw_hits(text):
            ms = match_text(text)
            return [m.value for m in ms if m.category in ("org", "critical_infra", "domain")] or (["Botswana mention"] if is_botswana_relevant(ms) else [])
        posts, errs = telegram_public.collect(tg["channels"], bw_hits)
        run.errors += errs
        out += posts
    # Canonical identity across trackers: same group + same victim = one incident, corroborated by N sources
    merged: dict[str, dict] = {}
    for i in out:
        if i.get("kind") == "ransomware_claim":
            i["fingerprint"] = canon_fp(i.get("group_name"), i.get("victim"))
        cur = merged.get(i["fingerprint"])
        if cur:
            srcs = sorted(set(cur["raw"].get("sources", [cur["source"]])) | {i["source"]})
            for k, v in i.items():
                if cur.get(k) in (None, "") and v not in (None, ""):
                    cur[k] = v
            cur["raw"] = {**cur.get("raw", {}), "sources": srcs, "corroboration": len(srcs)}
        else:
            i["raw"] = {**(i.get("raw") or {}), "sources": [i["source"]], "corroboration": 1}
            merged[i["fingerprint"]] = i
    out = list(merged.values())
    # Botswana relevance for global feeds that lack a country
    for i in out:
        if not i.get("country") and i.get("domain", "") and str(i["domain"]).endswith(".bw"):
            i["country"] = "BW"
    return out


def enrich_and_store_incidents(run: Run, fresh: list[dict]) -> list[dict]:
    existing = {i["fingerprint"]: i for i in run.safe("select incidents", run.store.select, "incidents",
                                                       "select=fingerprint,status,group_name,victim,domain,country,sector,description,discovered_at,kind,source,data_size") or []}
    allinc = {**existing, **{i["fingerprint"]: i for i in fresh}}
    profiles = A.actor_profiles(list(allinc.values()))
    momentum = {p["name"].lower(): p["momentum"] for p in profiles}
    rows = []
    for inc in fresh:
        org = A.resolve_org(inc["victim"], inc.get("domain"))
        crit = A.is_critical(inc, org)
        score, sev = A.score_incident(inc, crit, momentum.get((inc.get("group_name") or "").lower(), 1.0))
        prev = existing.get(inc["fingerprint"], {})
        status = prev.get("status") if prev.get("status") in ("approved", "sent", "dismissed") else autonomy.status_for(sev, crit)
        row = {**inc, "org_name": org["name"] if org else None, "critical_infra": crit, "severity": sev, "score": score,
               "status": status}
        rows.append({k: row.get(k) for k in INCIDENT_COLS})
    # cross-claim correlation (same victim, different group/source)
    for a, b, sim in A.correlate([r for r in rows if r.get("country") in set(A.SADC_NAMES.values())]):
        for r in rows:
            if r["fingerprint"] in (a, b):
                r["raw"] = {**(r.get("raw") or {}), "correlated_with": [x for x in (a, b) if x != r["fingerprint"]], "similarity": sim}
    n = run.safe("upsert incidents", run.store.upsert, "incidents", rows, "fingerprint") or 0
    run.stats["incidents_upserted"] += n
    run.stats["incidents_bw"] += sum(1 for r in rows if r.get("country") == "BW")
    run.stats["critical_infra"] += sum(1 for r in rows if r.get("critical_infra"))
    # actor table from full history
    run.safe("upsert actors", run.store.upsert, "threat_actors", profiles, "name")
    run.stats["actors"] = len(profiles)
    # trends
    every = list(allinc.values())
    sadc = [i for i in every if i.get("country") in set(A.SADC_NAMES.values())]
    trends = (A.ewma_anomalies(A.weekly_series(sadc), metric="victims_sadc_weekly")
              + A.ewma_anomalies(A.weekly_series([i for i in every if i.get("country") == "BW"]), metric="victims_bw_weekly")
              + A.ewma_anomalies(A.weekly_series(every), metric="victims_global_weekly"))
    run.safe("upsert trends", run.store.upsert, "trend_signals", trends, "metric,period")
    run.stats["anomalies"] = sum(1 for t in trends if t["anomaly"])
    return rows


def collect_news(run: Run):
    items, errs = news.collect()
    run.errors += errs
    actors = {a["name"] for a in (run.store.select("threat_actors", "select=name") if run.store.remote else [])}
    vocab = run.safe("attack vocab", datasets.attack_vocab) or {}
    tagged = [A.tag_news(i, actors, vocab.get("groups")) for i in items]
    run.stats["news"] = run.safe("upsert news", run.store.upsert, "news", tagged, "url") or 0


def collect_phishing(run: Run):
    hits, errs = extra_feeds.phishing_hits()
    run.errors += errs
    now = datetime.now(timezone.utc).isoformat()
    for h in hits:
        h["last_seen"] = now
    run.stats["phishing_urls"] = run.safe("upsert phishing", run.store.upsert, "phishing_urls", hits, "url") or 0


def daily_extras(run: Run):
    # infostealer exposure for every watched domain
    domains = [d for o in orgs() for d in o["domains"]]
    stats, errs = infostealers.lookup_many(domains, sources()["infostealers"].get("min_interval_s", 3))
    run.errors += errs
    today = date.today().isoformat()
    for s in stats:
        o = org_for_domain(s["domain"])
        s.update({"org_name": o["name"] if o else None, "day": today})
    run.safe("upsert stealers", run.store.upsert, "infostealer_stats", stats, "domain,day")
    run.stats["stealer_domains"] = len(stats)
    # CT inventory of .bw
    assets = run.safe("ct inventory", ct_logs.inventory_bw) or []
    run.safe("upsert assets", run.store.upsert, "assets", assets, "host")
    run.stats["bw_assets"] = len(assets)
    # brand impersonation certificates (rotate through orgs, 8 per day to respect crt.sh)
    cands = [o for o in orgs() if ct_logs.brand_token(o["domains"][0])]
    k = date.today().toordinal() % max(1, (len(cands) + 7) // 8)
    look = []
    for o in cands[k * 8:(k + 1) * 8]:
        look += run.safe(f"ct brand {o['name']}", ct_logs.brand_impersonation, o["domains"][0], o["name"]) or []
    run.safe("upsert lookalikes", run.store.upsert, "lookalike_certs", look, "host")
    run.stats["lookalike_certs"] = len(look)
    # datasets
    kev = run.safe("kev", datasets.kev) or []
    run.safe("upsert kev", run.store.upsert, "kev", kev, "cve")
    run.stats["kev"] = len(kev)
    run.safe("attack vocab refresh", datasets.attack_vocab, True)


def recompute_org_risk(run: Run):
    stealer = {}
    for s in run.store.select("infostealer_stats", "select=*&order=day.asc"):
        stealer[s["domain"]] = s
    incs = run.store.select("incidents", "select=victim,domain,org_name,discovered_at&country=eq.BW") if run.store.remote else []
    looks = run.store.select("lookalike_certs", "select=brand_domain") if run.store.remote else []
    look_n = defaultdict(int)
    for l in looks:
        look_n[l["brand_domain"]] += 1
    rows = []
    for o in orgs():
        d = o["domains"][0]
        mine = [i for i in incs if i.get("org_name") == o["name"] or (i.get("domain") and org_for_domain(i["domain"]) is o)]
        rows.append(A.org_risk(o, stealer.get(d), mine, look_n.get(d, 0)))
    run.safe("upsert org_risk", run.store.upsert, "org_risk", rows, "domain")
    run.stats["orgs_scored"] = len(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["hourly", "daily", "watch"], default="hourly")
    ap.add_argument("--no-dns", action="store_true", help="skip the live look-alike DNS scan in Watch")
    a = ap.parse_args()
    store = Store()
    run = Run(store)
    log(f"Halt pipeline mode={a.mode} autonomy={autonomy.level()} store={'supabase' if store.remote else 'local'}")
    rec = run.safe("start run", store.insert, "pipeline_runs", {"autonomy": autonomy.level(), "stats": {"mode": a.mode}}) or {}
    run.audit("run_started", mode=a.mode, autonomy=autonomy.level())
    if a.mode == "watch":
        ws = run.safe("watch", watch.run_watch, store, log, not a.no_dns) or {}
        run.errors += ws.pop("errors", []) if isinstance(ws, dict) else []
        run.stats.update({f"watch_{k}": v for k, v in ws.items()})
    elif autonomy.at_least("L1"):
        fresh = collect_incidents(run, a.mode)
        if autonomy.at_least("L2"):
            enrich_and_store_incidents(run, fresh)
        collect_news(run)
        collect_phishing(run)
        if a.mode == "daily":
            daily_extras(run)
        if autonomy.at_least("L2"):
            recompute_org_risk(run)
        if store.remote:
            ws = run.safe("watch", watch.run_watch, store, log, a.mode == "daily") or {}
            run.errors += ws.pop("errors", []) if isinstance(ws, dict) else []
            run.stats.update({f"watch_{k}": v for k, v in ws.items()})
    stats = {"mode": a.mode, **run.stats}
    if rec.get("id"):
        run.safe("finish run", store.update, "pipeline_runs", f"id=eq.{rec['id']}",
                 {"finished_at": datetime.now(timezone.utc).isoformat(), "stats": stats, "errors": run.errors[:50]})
    run.audit("run_finished", **stats, errors=len(run.errors))
    log(f"done {stats} errors={len(run.errors)}")


if __name__ == "__main__":
    main()
