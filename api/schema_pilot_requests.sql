-- Pilot requests from web/pilot.html. Stores requests; sends no email. Admin-readable only. Audited.

create table if not exists pilot_requests (
  id            uuid primary key default gen_random_uuid(),
  ref           text not null unique,
  org_name      text not null check (length(org_name) between 1 and 200),
  sector        text not null check (length(sector) <= 80),
  domains       text[] not null check (cardinality(domains) between 1 and 20),
  contact_name  text not null check (length(contact_name) between 1 and 120),
  contact_role  text not null check (length(contact_role) between 1 and 120),
  contact_email text not null check (contact_email ~* '^[^@\s]+@[^@\s]+\.[a-z]{2,}$'),
  status        text not null default 'new' check (status in ('new', 'contacted', 'scoping', 'contracted', 'declined', 'spam')),
  note          text,
  created_at    timestamptz not null default now()
);
alter table pilot_requests enable row level security;
drop policy if exists pilot_requests_admin on pilot_requests;
create policy pilot_requests_admin on pilot_requests for select using (is_admin());

create or replace function pilot_request(p_org_name text, p_sector text, p_domains text[], p_contact_name text,
                                         p_contact_role text, p_contact_email text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare
  ip  text := coalesce(split_part(current_setting('request.headers', true)::json ->> 'x-forwarded-for', ',', 1), 'unknown');
  v_ref text; d text; clean text[] := '{}';
begin
  -- 3 requests per network per hour (bucket is a hash, the IP is not stored)
  if not rate_hit('pilot:' || left(encode(extensions.digest(ip || current_date::text, 'sha256'), 'hex'), 24), 3, 3600) then
    raise exception 'rate limit: try again later';
  end if;
  foreach d in array coalesce(p_domains, '{}') loop
    d := lower(trim(d));
    if d !~ '^[a-z0-9.-]+\.[a-z]{2,}$' then raise exception 'invalid domain: %', d; end if;
    clean := array_append(clean, d);
  end loop;
  v_ref := 'PR-' || to_char(now(), 'YYYY') || '-' || upper(left(encode(extensions.gen_random_bytes(4), 'hex'), 6));
  insert into pilot_requests (ref, org_name, sector, domains, contact_name, contact_role, contact_email)
  values (v_ref, trim(p_org_name), trim(p_sector), clean, trim(p_contact_name), trim(p_contact_role), lower(trim(p_contact_email)));
  perform audit_service('public', 'pilot_requested', 'pilot_request', v_ref,
                        jsonb_build_object('org', p_org_name, 'sector', p_sector, 'domains', cardinality(clean)));
  return jsonb_build_object('ref', v_ref);
end $$;
revoke all on function pilot_request(text, text, text[], text, text, text) from public;
grant execute on function pilot_request(text, text, text[], text, text, text) to anon, authenticated;

create or replace function pilot_request_update(p_ref text, p_status text, p_note text default null)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not is_admin() then raise exception 'admins only'; end if;
  update pilot_requests set status = p_status, note = coalesce(p_note, note) where ref = p_ref;
  if not found then raise exception 'no such request'; end if;
  perform audit('pilot_request_updated', 'pilot_request', p_ref, jsonb_build_object('status', p_status, 'note', p_note));
end $$;
revoke all on function pilot_request_update(text, text, text) from public;
grant execute on function pilot_request_update(text, text, text) to authenticated;
