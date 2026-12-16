// Supabase Edge Function: GET /halt-check/range/{prefix}
// k-anonymity range lookup for Halt Check. Returns "SUFFIX:COUNT" lines, like the HIBP range API.
// The function never receives a full email or a full hash.
import { createClient } from "npm:@supabase/supabase-js@2";

const supabase = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!);
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, OPTIONS",
  "Cache-Control": "public, max-age=3600",
};

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: cors });
  const prefix = new URL(req.url).pathname.split("/").pop() ?? "";
  if (!/^[0-9A-Fa-f]{5}$/.test(prefix)) {
    return new Response("prefix must be 5 hex characters", { status: 400, headers: cors });
  }
  const { data, error } = await supabase.rpc("halt_check_range", { prefix });
  if (error) return new Response("lookup failed", { status: 502, headers: cors });
  // Pad with decoy suffixes so response size does not leak bucket population.
  const lines = (data ?? []).map((r: { suffix: string; count: number }) => `${r.suffix}:${r.count}`);
  while (lines.length < 32) {
    const b = crypto.getRandomValues(new Uint8Array(18));
    lines.push(Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("").toUpperCase().slice(0, 35) + ":0");
  }
  return new Response(lines.join("\n"), { headers: { ...cors, "Content-Type": "text/plain" } });
});
