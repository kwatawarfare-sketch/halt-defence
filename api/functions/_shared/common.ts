// Shared helpers for Halt Defence edge functions.
import { createClient } from "npm:@supabase/supabase-js@2";

export const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, {
  auth: { persistSession: false },
});

export const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
};

export function json(body: unknown, status = 200, extra: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json", ...extra } });
}

export async function sha256(s: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return Array.from(new Uint8Array(d), (b) => b.toString(16).padStart(2, "0")).join("");
}

// IPs are never stored: only a salted, daily-rotating hash is used as the rate-limit bucket.
export async function clientBucket(req: Request, scope: string): Promise<string> {
  const ip = (req.headers.get("x-forwarded-for") ?? "").split(",")[0].trim() || "unknown";
  const day = new Date().toISOString().slice(0, 10);
  return `${scope}:${(await sha256(`${ip}|${day}|${Deno.env.get("SUPABASE_URL")}`)).slice(0, 24)}`;
}

export async function allowed(req: Request, scope: string, max: number, windowS: number): Promise<boolean> {
  const { data, error } = await admin.rpc("rate_hit", { p_bucket: await clientBucket(req, scope), p_max: max, p_window_s: windowS });
  return !error && data === true;
}

export async function audit(actor: string, action: string, entity: string, entityId: string, details: Record<string, unknown> = {}) {
  await admin.rpc("audit_service", { p_actor: actor, p_action: action, p_entity: entity, p_entity_id: entityId, p_details: details });
}
