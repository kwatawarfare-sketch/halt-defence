// Admin-only user management. POST {email, role: admin|analyst|client, org_id?, display_name?}
// Creates the auth user with a random temporary password (returned once to the admin, never stored by us)
// and records the role. Signup stays disabled; this is the only way accounts are created.
import { admin, audit, cors, json } from "../_shared/common.ts";

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: cors });
  const jwt = (req.headers.get("authorization") ?? "").replace(/^Bearer\s+/i, "");
  const { data: who } = await admin.auth.getUser(jwt);
  if (!who?.user) return json({ error: "sign in required" }, 401);
  const { data: me } = await admin.from("user_roles").select("role").eq("user_id", who.user.id).maybeSingle();
  if (me?.role !== "admin") return json({ error: "admins only" }, 403);

  if (req.method === "GET") {
    const { data: roles } = await admin.from("user_roles").select("user_id, role, display_name, created_at");
    const { data: members } = await admin.from("org_members").select("user_id, org_id, role");
    const { data: list } = await admin.auth.admin.listUsers({ perPage: 200 });
    const users = (list?.users ?? []).map((u) => ({
      id: u.id, email: u.email, last_sign_in_at: u.last_sign_in_at,
      role: roles?.find((r) => r.user_id === u.id)?.role ?? null,
      display_name: roles?.find((r) => r.user_id === u.id)?.display_name ?? null,
      orgs: (members ?? []).filter((m) => m.user_id === u.id).map((m) => m.org_id),
    }));
    return json({ users });
  }

  const b = await req.json().catch(() => ({}));
  const email = String(b.email ?? "").trim().toLowerCase();
  const role = String(b.role ?? "");
  if (!/^[^@\s]+@[^@\s]+\.[a-z]{2,}$/i.test(email)) return json({ error: "valid email required" }, 400);
  if (!["admin", "analyst", "client"].includes(role)) return json({ error: "role must be admin, analyst or client" }, 400);
  if (role === "client" && !b.org_id) return json({ error: "client users need an organisation" }, 400);

  const temp = Array.from(crypto.getRandomValues(new Uint8Array(14)), (x) => "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"[x % 56]).join("") + "!7";
  const { data: created, error } = await admin.auth.admin.createUser({ email, password: temp, email_confirm: true,
    user_metadata: { must_change_password: true } });
  if (error || !created.user) return json({ error: error?.message ?? "could not create user" }, 400);
  const uid = created.user.id;
  await admin.from("user_roles").insert({ user_id: uid, role, display_name: b.display_name ?? null });
  if (role !== "client") await admin.from("analysts").insert({ user_id: uid, name: b.display_name ?? email });
  if (role === "client") await admin.from("org_members").insert({ org_id: b.org_id, user_id: uid, role: "viewer" });
  await audit(who.user.email ?? "admin", "user_created", "user", uid, { email, role, org_id: b.org_id ?? null });
  return json({ id: uid, email, role, temporary_password: temp, note: "Shown once. Hand it over in person or by a separate channel; the user must change it at first sign-in." }, 201);
});
