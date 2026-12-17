// Halt Check (public). Routes:
//   GET /halt-check/range/{5 hex}   k-anonymity lookup in the Halt index (SHA-1 of the lower-cased e-mail).
//   GET /halt-check/hibp/{6 hex}    k-anonymity lookup in Have I Been Pwned (only when HIBP_API_KEY is configured).
//   GET /halt-check/domain/{domain} public exposure summary for a domain (leak-site listings, infostealer counts).
// The function never receives a full e-mail address or a full hash, and stores nothing about the caller.
import { admin, allowed, cors, json } from "../_shared/common.ts";

function pad(lines: string[], n = 32) {
  while (lines.length < n) {
    const b = crypto.getRandomValues(new Uint8Array(18));
    lines.push(Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("").toUpperCase().slice(0, 35) + ":0");
  }
  return lines;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: cors });
  const parts = new URL(req.url).pathname.split("/").filter(Boolean);
  const i = parts.indexOf("halt-check");
  const [route, arg] = [parts[i + 1] ?? "", decodeURIComponent(parts[i + 2] ?? "")];
  if (!(await allowed(req, "check", 60, 3600))) return json({ error: "rate limit: 60 checks per hour" }, 429);

  if (route === "range") {
    if (!/^[0-9A-Fa-f]{5}$/.test(arg)) return json({ error: "prefix must be 5 hex characters" }, 400);
    const { data, error } = await admin.rpc("halt_check_range", { prefix: arg });
    if (error) return json({ error: "lookup failed" }, 502);
    const lines = (data ?? []).map((r: { suffix: string; count: number }) => `${r.suffix}:${r.count}`);
    return new Response(pad(lines).sort().join("\n"), { headers: { ...cors, "Content-Type": "text/plain" } });
  }

  if (route === "hibp") {
    const key = Deno.env.get("HIBP_API_KEY");
    if (!key) return json({ available: false, reason: "HIBP subscription not configured" }, 200);
    if (!/^[0-9A-Fa-f]{6}$/.test(arg)) return json({ error: "prefix must be 6 hex characters" }, 400);
    const r = await fetch(`https://haveibeenpwned.com/api/v3/breachedaccount/range/${arg.toUpperCase()}`, {
      headers: { "hibp-api-key": key, "user-agent": "HaltDefence-HaltCheck" },
    });
    if (r.status === 404) return json({ available: true, results: [] });
    if (!r.ok) return json({ error: `hibp ${r.status}` }, 502);
    return json({ available: true, results: await r.json() }); // suffixes + breach names; matching happens in the browser
  }

  if (route === "domain") {
    const { data, error } = await admin.rpc("halt_check_domain", { p_domain: arg });
    if (error) return json({ error: "invalid domain" }, 400);
    return json(data);
  }
  return json({ error: "unknown route" }, 404);
});
