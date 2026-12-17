// Halt Disclose intake (public). POST JSON -> case reference + one-time tracking code.
// Safe-harbour acknowledgement is required. Any payment / ransom demand is refused and flagged for police referral.
import { admin, allowed, audit, cors, json, sha256 } from "../_shared/common.ts";

const EXTORTION = /\b(pay(ment)?\s+(me|us|or)|ransom|bitcoin|monero|xmr|usdt|wallet address|or (i|we) (will )?(leak|publish|sell|release)|deadline|price for (the )?(data|silence))\b/i;
const CRITICAL = /\b(airport|air botswana|caab|bank of botswana|bocra|burs|wuc|water utilities|bpc|power corporation|ministry|gov\.bw|police|bdf|hospital|btc|mascom|orange)\b/i;
const MAX = { alias: 80, contact: 200, org: 200, asset: 300, type: 80, summary: 4000, steps: 8000, impact: 3000 };

function clean(v: unknown, n: number) {
  return typeof v === "string" ? v.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, "").trim().slice(0, n) : "";
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: cors });
  if (req.method !== "POST") return json({ error: "POST only" }, 405);
  if (!(await allowed(req, "disclose", 5, 3600))) return json({ error: "rate limit: 5 reports per hour" }, 429);
  let b: Record<string, unknown>;
  try { b = await req.json(); } catch { return json({ error: "invalid JSON" }, 400); }
  if (clean(b.website, 50)) return json({ ok: true, ref: "HD-RECEIVED" }); // honeypot: silently drop bots
  if (b.accept_policy !== true) return json({ error: "you must accept the safe-harbour policy" }, 400);
  const r = {
    reporter_alias: clean(b.alias, MAX.alias) || null,
    reporter_contact: clean(b.contact, MAX.contact) || null,
    target_org: clean(b.target_org, MAX.org),
    target_asset: clean(b.target_asset, MAX.asset),
    vuln_type: clean(b.vuln_type, MAX.type),
    summary: clean(b.summary, MAX.summary),
    steps: clean(b.steps, MAX.steps) || null,
    impact: clean(b.impact, MAX.impact) || null,
    personal_data_seen: b.personal_data_seen === true,
  };
  if (!r.target_org || !r.target_asset || !r.vuln_type || r.summary.length < 30) {
    return json({ error: "organisation, asset, type and a summary of at least 30 characters are required" }, 400);
  }
  const text = [r.summary, r.steps, r.impact].join(" ");
  const extortion = EXTORTION.test(text) || b.payment_demanded === true;
  const critical = CRITICAL.test(`${r.target_org} ${r.target_asset}`);
  const code = Array.from(crypto.getRandomValues(new Uint8Array(12)), (x) => x.toString(16).padStart(2, "0")).join("");
  const { data: ref } = await admin.rpc("disclose_next_ref");
  const { data: c, error } = await admin.from("disclosure_cases").insert({
    ...r, ref, tracking_hash: await sha256(code), extortion_flag: extortion, critical_infra: critical,
    status: extortion ? "triage" : "new", severity: critical ? "high" : null,
  }).select("id, ref").single();
  if (error || !c) return json({ error: "could not record the report" }, 500);
  await admin.from("disclosure_events").insert([
    { case_id: c.id, actor: "system", kind: "received", body: "Report received. An analyst will acknowledge within 2 business days.", public: true },
    ...(extortion ? [{ case_id: c.id, actor: "system", kind: "note", public: false,
        body: "EXTORTION FLAG: payment language detected. No negotiation. Not bounty-eligible. Consider police referral." }] : []),
    ...(critical ? [{ case_id: c.id, actor: "system", kind: "note", public: false,
        body: "CRITICAL INFRASTRUCTURE: same-day bwCSIRT referral required once validated." }] : []),
  ]);
  await audit("disclose-intake", "case_received", "disclosure_case", c.ref, { extortion, critical_infra: critical });
  return json({
    ok: true, ref: c.ref, tracking_code: code,
    notice: extortion
      ? "Your report mentions payment. Blackhalt never pays or negotiates for undisclosed findings; this report is not eligible for a bounty and may be referred to the Botswana Police Service."
      : "Keep your reference and tracking code. They are the only way to check status; we do not store the code.",
  }, 201);
});
