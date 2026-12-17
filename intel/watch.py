"""Halt Watch: per-client monitoring, alerting and the e-mail outbox.

For every organisation with watch_enabled:
  1. verify pending domains (DNS TXT `halt-verify=<token>` on the apex or `_halt-verify.<domain>`, or
     https://<domain>/.well-known/halt-verify.txt containing the token);
  2. for verified domains, match public intel already collected (leak-site listings, infostealer counts,
     look-alike certificates, phishing blocklists, HIBP public breach catalogue) plus a live look-alike DNS scan;
  3. upsert exposures (no personal data: counts, hostnames, tracker links), raise one alert per new exposure.
     low/medium alerts are released automatically; high/critical wait for an analyst (DB trigger + review_alert RPC);
  4. send queued outbox e-mails. In pilot mode (HALT_MAIL_ALLOWLIST set) only allow-listed test contacts are mailed;
     everything else is marked 'blocked'. Without RESEND_API_KEY mails stay 'queued'.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import urllib.request
from datetime import datetime, timedelta, timezone

from collectors import infostealers, lookalike
from collectors.ct_logs import brand_token
from core.http import get, get_json

SEV_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def _fp(*parts) -> str:
    return hashlib.sha256("|".join(str(p).lower() for p in parts).encode()).hexdigest()[:40]


# ───────────────────────── verification ─────────────────────────
def _txt(name: str) -> list[str]:
    try:
        d = get_json(f"https://cloudflare-dns.com/dns-query?name={name}&type=TXT", headers={"accept": "application/dns-json"}, timeout=15)
        return [a.get("data", "").strip('"') for a in d.get("Answer", []) or []]
    except Exception:
        return []


def check_verification(domain: str, token: str) -> str | None:
    want = f"halt-verify={token}"
    for name in (domain, f"_halt-verify.{domain}"):
        if any(want in t for t in _txt(name)):
            return "dns_txt"
    for url in (f"https://{domain}/.well-known/halt-verify.txt", f"https://{domain}/halt-defence/.well-known/halt-verify.txt"):
        try:
            if token in get(url, timeout=15, retries=0, max_bytes=4096).decode("utf-8", "ignore"):
                return "http_file"
        except Exception:
            pass
    return None


# ───────────────────────── findings ─────────────────────────
def findings_for(domain: str, org: dict, intel: dict, live_dns: bool = True) -> list[dict]:
    out = []
    token = brand_token(domain)
    crit = bool(org.get("is_critical_infra"))

    for inc in intel["incidents"]:
        victim = (inc.get("victim") or "").lower()
        idom = (inc.get("domain") or "").lower()
        hit = idom == domain or idom.endswith("." + domain) or victim == domain or (
            token and len(token) >= 5 and re.search(rf"\b{re.escape(token)}\b", victim))
        if not hit or inc.get("status") == "dismissed":
            continue
        sev = "critical" if crit else ("high" if inc.get("severity") in ("high", "critical") else "medium")
        srcs = (inc.get("raw") or {}).get("sources") or [inc.get("source")]
        out.append({"kind": "leak_site_listing", "key": inc["fingerprint"], "severity": sev,
                    "title": f"{domain}: listed by {inc.get('group_name') or 'a leak site'} ({str(inc.get('discovered_at') or '')[:10]})",
                    "source_name": ", ".join(s for s in srcs if s), "source_url": inc.get("post_url"),
                    "details": {"group": inc.get("group_name"), "listed": inc.get("discovered_at"), "sources": srcs,
                                "wording": "Listed on a leak site; the group's claims are unverified."}})

    st = intel["stealers"].get(domain)
    if st and (st.get("employees") or st.get("users")):
        sev = "critical" if crit and st.get("employees") else ("high" if st.get("employees") else "medium")
        out.append({"kind": "infostealer", "key": f"stealer|{st.get('employees')}|{st.get('users')}|{st.get('third_parties')}",
                    "severity": sev, "title": f"{domain}: {st.get('employees', 0)} employee and {st.get('users', 0)} user machines with saved logins in infostealer logs",
                    "source_name": "Hudson Rock (public OSINT counts)", "source_url": None,
                    "details": {k: st.get(k) for k in ("employees", "users", "third_parties", "day")} |
                               {"login_hosts": sorted({re.sub(r"^https?://([^/]+).*", r"\1", u.get("url") or "") for u in st.get("employee_urls") or []})[:10]}})

    for c in intel["certs"]:
        if c.get("brand_domain") == domain:
            out.append({"kind": "lookalike_domain", "key": f"cert|{c['host']}", "severity": "high" if crit else "medium",
                        "title": f"Look-alike certificate issued: {c['host']}", "source_name": "Certificate Transparency (crt.sh)",
                        "source_url": f"https://crt.sh/?q={c['host']}", "details": {"host": c["host"], "issuer": c.get("issuer"), "technique": c.get("technique")}})

    for p in intel["phish"]:
        host = re.sub(r"^https?://", "", p["url"]).split("/")[0].lower()
        labels = [l.replace("-", "") for l in host.split(".")]
        if host == domain or host.endswith("." + domain) or (token and len(token) >= 5 and any(token in l for l in labels)):
            out.append({"kind": "phishing_url", "key": f"phish|{p['url']}", "severity": "high",
                        "title": f"Phishing blocklist entry mentions your brand: {host}", "source_name": p.get("feed"),
                        "source_url": None, "details": {"host": host, "feed": p.get("feed")}})

    for b in intel["hibp"]:
        if (b.get("Domain") or "").lower() == domain:
            out.append({"kind": "breach_catalogue", "key": f"hibp|{b['Name']}", "severity": "high",
                        "title": f"{b['Title']} breach catalogued by Have I Been Pwned ({b.get('BreachDate')})",
                        "source_name": "Have I Been Pwned (public catalogue)", "source_url": f"https://haveibeenpwned.com/PwnedWebsites#{b['Name']}",
                        "details": {"pwn_count": b.get("PwnCount"), "data_classes": b.get("DataClasses")}})

    if live_dns:
        try:
            cands = lookalike.resolve_all(lookalike.generate(domain), workers=32, timeout=2.5)
            for c in cands:
                short = len(lookalike.split_domain(domain)[0]) <= 4
                if c.resolves and c.risk >= 6 and not (short and c.fuzzer in ("tld-swap", "zone-swap")):
                    host = c.domain
                    if host == domain:
                        continue
                    out.append({"kind": "lookalike_domain", "key": f"dns|{host}", "severity": "high" if crit else "medium",
                                "title": f"Registered look-alike domain: {host}", "source_name": "Halt look-alike DNS scan",
                                "source_url": None, "details": {"host": host, "technique": c.fuzzer, "ips": c.ips}})
        except Exception as e:  # never let one scan stop the run
            out.append({"error": f"lookalike {domain}: {e}"})
    return out


def _render_alert(org: dict, f: dict) -> str:
    lines = [f"Halt Watch alert for {org['name']}", "", f["title"], "",
             f"Severity: {f['severity'].upper()}", f"Finding type: {f['kind'].replace('_', ' ')}",
             f"Source: {f.get('source_name') or 'Halt Defence'}"]
    if f.get("source_url"):
        lines.append(f"Reference: {f['source_url']}")
    d = f.get("details") or {}
    if f["kind"] == "leak_site_listing":
        lines += ["", "What this means: a criminal group has listed your organisation on its leak site. The group's",
                  "claims are unverified. Halt Defence has not downloaded or viewed any leaked data.",
                  "Recommended: activate incident response, check for data exfiltration, preserve logs,",
                  "notify the Information and Data Protection Commission within 72 hours if personal data is affected,",
                  "and report to bwCSIRT. Do not negotiate or pay."]
    elif f["kind"] == "infostealer":
        lines += ["", "What this means: machines that stored logins for your domain were infected with password-stealing",
                  "malware. Counts only; no credentials were collected by Halt Defence.",
                  "Recommended: force password resets and session revocation for affected services, enforce MFA,",
                  f"review sign-ins on: {', '.join(d.get('login_hosts') or []) or 'your login portals'}."]
    elif f["kind"] in ("lookalike_domain", "phishing_url"):
        lines += ["", "What this means: a domain that imitates yours exists or is on a phishing blocklist.",
                  "Recommended: warn staff and customers, request takedown via the registrar/hosting provider, add to mail filters."]
    elif f["kind"] == "breach_catalogue":
        lines += ["", f"Records in catalogue: {d.get('pwn_count')}; data types: {', '.join(d.get('data_classes') or [])}."]
    lines += ["", "Review it in your Halt Defence dashboard: https://kwatawarfare-sketch.github.io/halt-defence/console.html",
              "", "Halt Defence by Blackhalt. Passive, read-only monitoring of public sources. Reply to this e-mail to reach an analyst."]
    return "\n".join(lines)


def run_watch(store, run_log=print, live_dns: bool = True) -> dict:
    stats = {"orgs": 0, "domains_verified_now": 0, "exposures_new": 0, "alerts_new": 0, "errors": []}
    orgs = store.select("orgs", "select=*&watch_enabled=eq.true")
    if not orgs:
        return stats
    doms = store.select("domains", "select=*")
    now = datetime.now(timezone.utc)
    # verification pass
    for d in doms:
        if not d["verified"]:
            m = check_verification(d["domain"], d["verification_token"])
            store.update("domains", f"id=eq.{d['id']}", {"last_checked": now.isoformat(),
                         **({"verified": True, "verified_at": now.isoformat(), "verify_method": m} if m else {})})
            if m:
                d["verified"] = True
                stats["domains_verified_now"] += 1
                store.audit("watch", "domain_verified", "domain", d["id"], {"domain": d["domain"], "method": m})
    intel = {
        "incidents": store.select("incidents", "select=fingerprint,victim,domain,group_name,discovered_at,post_url,severity,status,source,raw"),
        "certs": store.select("lookalike_certs", "select=host,brand_domain,issuer,technique"),
        "phish": store.select("phishing_urls", "select=url,feed"),
        "stealers": {}, "hibp": [],
    }
    try:
        intel["hibp"] = get_json("https://haveibeenpwned.com/api/v3/breaches", headers={"user-agent": "HaltDefence"}, timeout=60)
    except Exception as e:
        stats["errors"].append(f"hibp catalogue: {e}")
    for s in store.select("infostealer_stats", "select=*&order=day.asc"):
        intel["stealers"][s["domain"]] = s
    existing = {a["fingerprint"] for a in store.select("alerts", "select=fingerprint&fingerprint=not.is.null")}
    for org in orgs:
        stats["orgs"] += 1
        for d in [x for x in doms if x["org_id"] == org["id"] and x["verified"]]:
            dom = d["domain"]
            # fresh infostealer counts for client domains (cheap, one request)
            last = intel["stealers"].get(dom)
            if not last or str(last.get("day")) < (now - timedelta(days=1)).date().isoformat():
                try:
                    s = infostealers.lookup(dom)
                    s.update({"org_name": org["name"], "day": now.date().isoformat()})
                    store.upsert("infostealer_stats", [s], "domain,day")
                    intel["stealers"][dom] = s
                except Exception as e:
                    stats["errors"].append(f"stealer {dom}: {str(e)[:80]}")
            for f in findings_for(dom, org, intel, live_dns=live_dns):
                if "error" in f:
                    stats["errors"].append(f["error"])
                    continue
                fp = _fp(org["id"], f["kind"], f["key"])
                row = {"org_id": org["id"], "domain_id": d["id"], "kind": f["kind"], "fingerprint": fp,
                       "severity": f["severity"], "critical_infra": bool(org.get("is_critical_infra")),
                       "source_name": f.get("source_name"), "source_url": f.get("source_url"), "title": f["title"],
                       "details": f.get("details") or {}, "last_seen": now.isoformat()}
                store.upsert("exposures", [row], "fingerprint")
                if fp in existing:
                    continue
                existing.add(fp)
                stats["exposures_new"] += 1
                exp = store.select("exposures", f"select=id&fingerprint=eq.{fp}")
                auto = SEV_RANK[f["severity"]] <= 1
                alert = {"org_id": org["id"], "exposure_id": exp[0]["id"] if exp else None, "severity": f["severity"],
                         "title": f["title"], "body": _render_alert(org, f), "critical_infra": bool(org.get("is_critical_infra")),
                         "fingerprint": fp, "status": "approved" if auto else "draft",
                         **({"reviewed_by": "auto-release (low/medium policy)"} if auto else {})}
                store.upsert("alerts", [alert], "fingerprint", ignore_duplicates=True)
                stats["alerts_new"] += 1
                store.audit("watch", "alert_raised", "alert", fp, {"org": org["name"], "severity": f["severity"], "kind": f["kind"],
                                                                     "auto_released": auto})
                if auto and org.get("contact_email"):
                    a = store.select("alerts", f"select=id&fingerprint=eq.{fp}")
                    store.insert("outbox", {"alert_id": a[0]["id"] if a else None, "org_id": org["id"], "to_email": org["contact_email"],
                                            "subject": f"[Halt Watch] {f['severity'].upper()}: {f['title']}", "body": alert["body"]})
    stats["mail"] = send_outbox(store)
    return stats


def send_outbox(store) -> dict:
    allow = {e.strip().lower() for e in os.environ.get("HALT_MAIL_ALLOWLIST", "").split(",") if e.strip()}
    key = os.environ.get("RESEND_API_KEY")
    sender = os.environ.get("HALT_MAIL_FROM", "Halt Watch <onboarding@resend.dev>")
    res = {"sent": 0, "blocked": 0, "queued": 0, "failed": 0}
    for m in store.select("outbox", "select=*&status=eq.queued&order=created_at.asc", limit=200):
        if allow and m["to_email"].lower() not in allow:
            store.update("outbox", f"id=eq.{m['id']}", {"status": "blocked", "detail": "pilot mode: recipient not on test allow-list"})
            res["blocked"] += 1
            continue
        if not key:
            store.update("outbox", f"id=eq.{m['id']}", {"detail": "waiting: no mail provider configured (RESEND_API_KEY)"})
            res["queued"] += 1
            continue
        try:
            req = urllib.request.Request("https://api.resend.com/emails", method="POST",
                                         data=json.dumps({"from": sender, "to": [m["to_email"]], "subject": m["subject"], "text": m["body"]}).encode(),
                                         headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=30) as r:
                pid = json.loads(r.read()).get("id")
            store.update("outbox", f"id=eq.{m['id']}", {"status": "sent", "sent_at": datetime.now(timezone.utc).isoformat(), "detail": pid})
            if m.get("alert_id"):
                store.update("alerts", f"id=eq.{m['alert_id']}", {"status": "sent"})
            store.audit("watch", "alert_emailed", "outbox", m["id"], {"to_domain": m["to_email"].split("@")[-1]})
            res["sent"] += 1
        except Exception as e:
            store.update("outbox", f"id=eq.{m['id']}", {"status": "failed", "detail": str(e)[:200]})
            res["failed"] += 1
    return res
