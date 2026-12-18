-- Halt Defence v0.3 (working pilot). Applied after schema.sql and schema_intel.sql.
-- Roles (admin / analyst / client), Watch onboarding + alerts outbox, review RPCs with audit,
-- Disclose case tracker, rate limits. Every user action goes through a security-definer RPC that
-- checks the caller's role and writes the hash-chained audit log in the same transaction.

-- ───────────────────────── enums ─────────────────────────
do $$ begin create type app_role as enum ('admin', 'analyst', 'client'); exception when duplicate_object then null; end $$;
do $$ begin
  create type case_status as enum ('new', 'triage', 'validated', 'org_notified', 'resolved', 'referred_bwcsirt',
                                   'referred_police', 'rejected', 'duplicate');
exception when duplicate_object then null; end $$;
alter type exposure_kind add value if not exists 'leak_site_listing';
alter type exposure_kind add value if not exists 'infostealer';
alter type exposure_kind add value if not exists 'phishing_url';
alter type exposure_kind add value if not exists 'breach_catalogue';

-- ───────────────────────── roles ─────────────────────────
create table if not exists user_roles (
  user_id      uuid primary key references auth.users(id) on delete cascade,
  role         app_role not null,
  display_name text,
  created_at   timestamptz not null default now()
);
alter table user_roles enable row level security;
insert into user_roles (user_id, role, display_name)
  select user_id, 'admin', name from analysts on conflict (user_id) do nothing;

create or replace function my_role() returns text
language sql stable security definer set search_path = public as $$
  select role::text from user_roles where user_id = auth.uid();
$$;
create or replace function is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from user_roles where user_id = auth.uid() and role = 'admin');
$$;
create or replace function is_analyst() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from user_roles where user_id = auth.uid() and role in ('admin', 'analyst'));
$$;
grant execute on function my_role(), is_admin(), is_analyst() to authenticated;

drop policy if exists roles_read on user_roles;
create policy roles_read on user_roles for select using (user_id = auth.uid() or is_admin());

-- ───────────────────────── audit helpers ─────────────────────────
create or replace function audit(p_action text, p_entity text, p_entity_id text, p_details jsonb default '{}')
returns void language plpgsql security definer set search_path = public as $$
begin
  insert into audit_log (actor, action, entity, entity_id, details, prev_hash, hash)
  values (coalesce(auth.email(), case when auth.role() = 'service_role' then 'service' else 'anon' end),
          p_action, p_entity, p_entity_id, coalesce(p_details, '{}'), '', '');
end $$;
revoke all on function audit(text, text, text, jsonb) from public, anon, authenticated;
grant execute on function audit(text, text, text, jsonb) to service_role;

-- Service writers (pipeline, edge functions) log with an explicit actor.
create or replace function audit_service(p_actor text, p_action text, p_entity text, p_entity_id text, p_details jsonb default '{}')
returns void language plpgsql security definer set search_path = public as $$
begin
  insert into audit_log (actor, action, entity, entity_id, details, prev_hash, hash)
  values (p_actor, p_action, p_entity, p_entity_id, coalesce(p_details, '{}'), '', '');
end $$;
revoke all on function audit_service(text, text, text, text, jsonb) from public, anon, authenticated;
grant execute on function audit_service(text, text, text, text, jsonb) to service_role;

-- Anyone signed in can check the chain is intact (analysts see the rows; clients only the verdict).
create or replace function audit_verify() returns jsonb
language plpgsql stable security definer set search_path = public, extensions as $$
declare r record; prev text := repeat('0', 64); n int := 0; bad bigint := null;
begin
  if not is_analyst() then raise exception 'analysts only'; end if;
  for r in select * from audit_log order by id loop
    n := n + 1;
    if r.prev_hash <> prev or r.hash <> encode(digest(concat_ws('|', r.at, r.actor, r.action, r.entity, r.entity_id,
        r.details::text, r.prev_hash), 'sha256'), 'hex') then bad := r.id; exit; end if;
    prev := r.hash;
  end loop;
  return jsonb_build_object('rows', n, 'intact', bad is null, 'first_bad_id', bad);
end $$;
grant execute on function audit_verify() to authenticated;

-- ───────────────────────── Watch: orgs, domains, findings ─────────────────────────
alter table orgs add column if not exists contact_name  text;
alter table orgs add column if not exists contact_email text;
alter table orgs add column if not exists watch_enabled boolean not null default true;
alter table orgs add column if not exists is_test       boolean not null default false;
alter table orgs add column if not exists notes         text;

alter table domains add column if not exists verify_method text;      -- dns_txt | http_file | contract (admin, audited)
alter table domains add column if not exists last_checked  timestamptz;

alter table exposures add column if not exists source_name text;
alter table exposures add column if not exists source_url  text;
alter table exposures add column if not exists title       text;
alter table exposures add column if not exists details     jsonb not null default '{}';

alter table alerts add column if not exists review_note text;
alter table alerts add column if not exists reviewed_by text;
alter table alerts add column if not exists bwcsirt_reference text;
alter table alerts add column if not exists fingerprint text;
create unique index if not exists alerts_fp_idx on alerts(fingerprint) where fingerprint is not null;

-- Outbound alert e-mail queue. Sent only by the pipeline; pilot mode sends to allow-listed test contacts only.
create table if not exists outbox (
  id          uuid primary key default gen_random_uuid(),
  alert_id    uuid references alerts(id) on delete cascade,
  org_id      uuid references orgs(id) on delete cascade,
  to_email    text not null,
  subject     text not null,
  body        text not null,
  status      text not null default 'queued' check (status in ('queued', 'sent', 'blocked', 'failed', 'held')),
  detail      text,
  created_at  timestamptz not null default now(),
  sent_at     timestamptz
);
alter table outbox enable row level security;
drop policy if exists outbox_read on outbox;
create policy outbox_read on outbox for select using (is_analyst());

-- clients may read their org's findings; analysts everything (existing policies cover exposures/alerts)

create or replace function admin_create_org(p_name text, p_sector text, p_critical boolean,
                                            p_contact_name text, p_contact_email text, p_is_test boolean default false)
returns uuid language plpgsql security definer set search_path = public as $$
declare v uuid;
begin
  if not is_admin() then raise exception 'admins only'; end if;
  if coalesce(trim(p_name), '') = '' then raise exception 'name required'; end if;
  if p_contact_email is not null and p_contact_email !~* '^[^@\s]+@[^@\s]+\.[a-z]{2,}$' then raise exception 'bad contact email'; end if;
  insert into orgs (name, sector, is_critical_infra, contact_name, contact_email, is_test)
  values (trim(p_name), p_sector, coalesce(p_critical, false), p_contact_name, lower(p_contact_email), coalesce(p_is_test, false))
  returning id into v;
  perform audit('org_created', 'org', v::text, jsonb_build_object('name', p_name, 'sector', p_sector, 'critical', p_critical, 'test', p_is_test));
  return v;
end $$;

create or replace function admin_add_domain(p_org uuid, p_domain text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare r domains;
begin
  if not is_admin() then raise exception 'admins only'; end if;
  insert into domains (org_id, domain) values (p_org, lower(trim(p_domain))) returning * into r;
  perform audit('domain_added', 'domain', r.id::text, jsonb_build_object('org', p_org, 'domain', r.domain));
  return jsonb_build_object('id', r.id, 'domain', r.domain, 'token', r.verification_token);
end $$;

-- Manual verification (signed contract / letter of authority). DNS TXT and HTTP-file checks run in the pipeline.
create or replace function admin_verify_domain(p_domain uuid, p_reason text)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not is_admin() then raise exception 'admins only'; end if;
  if coalesce(length(trim(p_reason)), 0) < 10 then raise exception 'give the authority for monitoring (min 10 chars)'; end if;
  update domains set verified = true, verified_at = now(), verify_method = 'contract' where id = p_domain;
  perform audit('domain_verified_manual', 'domain', p_domain::text, jsonb_build_object('reason', p_reason));
end $$;

create or replace function admin_set_watch(p_org uuid, p_enabled boolean)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not is_admin() then raise exception 'admins only'; end if;
  update orgs set watch_enabled = p_enabled where id = p_org;
  perform audit(case when p_enabled then 'watch_enabled' else 'watch_paused' end, 'org', p_org::text, '{}');
end $$;

-- Analyst review of a Watch alert. Approving a high/critical alert queues the e-mail to the org contact.
create or replace function review_alert(p_alert uuid, p_decision text, p_note text default null)
returns void language plpgsql security definer set search_path = public as $$
declare a alerts; o orgs;
begin
  if not is_analyst() then raise exception 'analysts only'; end if;
  if p_decision not in ('approve', 'dismiss') then raise exception 'decision must be approve or dismiss'; end if;
  select * into a from alerts where id = p_alert for update;
  if a.id is null then raise exception 'no such alert'; end if;
  if a.status in ('sent', 'dismissed') then raise exception 'alert already %', a.status; end if;
  insert into analysts (user_id, name) values (auth.uid(), coalesce(auth.email(), 'analyst')) on conflict do nothing;
  update alerts set status = case when p_decision = 'approve' then 'approved'::alert_status else 'dismissed'::alert_status end,
         approved_by = case when p_decision = 'approve' then auth.uid() end,
         approved_at = case when p_decision = 'approve' then now() end,
         review_note = p_note, reviewed_by = auth.email()
   where id = p_alert;
  if p_decision = 'approve' then
    select * into o from orgs where id = a.org_id;
    if o.contact_email is not null then
      insert into outbox (alert_id, org_id, to_email, subject, body)
      values (a.id, o.id, o.contact_email, '[Halt Watch] ' || upper(a.severity::text) || ': ' || a.title, a.body);
    end if;
  end if;
  perform audit(case when p_decision = 'approve' then 'alert_approved' else 'alert_dismissed' end, 'alert', p_alert::text,
                jsonb_build_object('severity', a.severity, 'note', p_note, 'critical_infra', a.critical_infra));
end $$;

create or replace function record_bwcsirt_report(p_alert uuid, p_reference text)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not is_analyst() then raise exception 'analysts only'; end if;
  update alerts set bwcsirt_reported_at = now(), bwcsirt_reference = p_reference where id = p_alert;
  perform audit('bwcsirt_reported', 'alert', p_alert::text, jsonb_build_object('reference', p_reference));
end $$;

-- Analyst review of an Intel incident (public leak-site claim).
create or replace function review_incident(p_incident uuid, p_decision text, p_note text default null)
returns void language plpgsql security definer set search_path = public as $$
declare i incidents;
begin
  if not is_analyst() then raise exception 'analysts only'; end if;
  if p_decision not in ('approve', 'dismiss') then raise exception 'decision must be approve or dismiss'; end if;
  select * into i from incidents where id = p_incident for update;
  if i.id is null then raise exception 'no such incident'; end if;
  update incidents set status = case when p_decision = 'approve' then 'approved'::alert_status else 'dismissed'::alert_status end,
         raw = raw || jsonb_build_object('review', jsonb_build_object('by', auth.email(), 'at', now(), 'note', p_note)),
         updated_at = now()
   where id = p_incident;
  perform audit(case when p_decision = 'approve' then 'incident_approved' else 'incident_dismissed' end, 'incident', p_incident::text,
                jsonb_build_object('victim', i.victim, 'group', i.group_name, 'severity', i.severity, 'note', p_note));
end $$;

-- Direct table updates are no longer allowed; reviews go through the RPCs above (so they are always audited).
drop policy if exists alerts_review on alerts;
drop policy if exists incidents_review on incidents;

-- ───────────────────────── Disclose ─────────────────────────
create sequence if not exists disclosure_seq;
create table if not exists disclosure_cases (
  id               uuid primary key default gen_random_uuid(),
  ref              text not null unique,
  tracking_hash    text not null,                      -- sha256 of the reporter's tracking code
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now(),
  status           case_status not null default 'new',
  severity         severity,
  reporter_alias   text,
  reporter_contact text,                               -- optional, analysts only
  target_org       text not null,
  target_asset     text not null,
  vuln_type        text not null,
  summary          text not null,
  steps            text,
  impact           text,
  personal_data_seen boolean not null default false,
  extortion_flag   boolean not null default false,     -- payment demand detected -> refused, referred to police
  critical_infra   boolean not null default false,
  bounty_status    text not null default 'not_assessed' check (bounty_status in ('not_assessed', 'eligible', 'ineligible', 'paid_by_client')),
  assigned_to      text
);
create table if not exists disclosure_events (
  id        bigint generated always as identity primary key,
  case_id   uuid not null references disclosure_cases(id) on delete cascade,
  at        timestamptz not null default now(),
  actor     text not null,
  kind      text not null check (kind in ('received', 'note', 'status', 'referral', 'message_to_reporter')),
  body      text,
  public    boolean not null default false
);
alter table disclosure_cases  enable row level security;
alter table disclosure_events enable row level security;
drop policy if exists cases_read on disclosure_cases;
create policy cases_read on disclosure_cases for select using (is_analyst());
drop policy if exists events_read on disclosure_events;
create policy events_read on disclosure_events for select using (is_analyst());

create or replace function disclose_next_ref() returns text
language sql security definer set search_path = public as $$
  select 'HD-' || to_char(now() at time zone 'Africa/Gaborone', 'YYYY') || '-' || lpad(nextval('disclosure_seq')::text, 4, '0');
$$;
revoke all on function disclose_next_ref() from public, anon, authenticated;
grant execute on function disclose_next_ref() to service_role;

-- Reporter status lookup: ref + tracking code (hashed client-side is not needed; hashed here, never stored raw).
create or replace function disclose_status(p_ref text, p_code text)
returns jsonb language plpgsql stable security definer set search_path = public, extensions as $$
declare c disclosure_cases;
begin
  select * into c from disclosure_cases where ref = upper(trim(p_ref))
     and tracking_hash = encode(digest(trim(p_code), 'sha256'), 'hex');
  if c.id is null then return jsonb_build_object('found', false); end if;
  return jsonb_build_object('found', true, 'ref', c.ref, 'status', c.status, 'received', c.created_at, 'updated', c.updated_at,
    'events', coalesce((select jsonb_agg(jsonb_build_object('at', e.at, 'kind', e.kind, 'body', e.body) order by e.at)
                        from disclosure_events e where e.case_id = c.id and e.public), '[]'::jsonb));
end $$;
grant execute on function disclose_status(text, text) to anon, authenticated;

create or replace function case_update(p_case uuid, p_status text, p_note text default null, p_public boolean default false,
                                       p_severity text default null, p_bounty text default null)
returns void language plpgsql security definer set search_path = public as $$
declare c disclosure_cases;
begin
  if not is_analyst() then raise exception 'analysts only'; end if;
  select * into c from disclosure_cases where id = p_case for update;
  if c.id is null then raise exception 'no such case'; end if;
  if c.extortion_flag and p_bounty in ('eligible', 'paid_by_client') then
    raise exception 'extortion-flagged cases are never eligible for a bounty';
  end if;
  update disclosure_cases set
    status = coalesce(p_status::case_status, status),
    severity = coalesce(p_severity::severity, severity),
    bounty_status = coalesce(p_bounty, bounty_status),
    assigned_to = coalesce(assigned_to, auth.email()),
    updated_at = now()
  where id = p_case;
  if p_status is not null and p_status::case_status <> c.status then
    insert into disclosure_events (case_id, actor, kind, body, public)
    values (p_case, auth.email(), 'status', 'Status changed to ' || p_status, true);
  end if;
  if coalesce(trim(p_note), '') <> '' then
    insert into disclosure_events (case_id, actor, kind, body, public)
    values (p_case, auth.email(), case when p_public then 'message_to_reporter' else 'note' end, p_note, p_public);
  end if;
  perform audit('case_updated', 'disclosure_case', c.ref,
                jsonb_build_object('status', p_status, 'severity', p_severity, 'bounty', p_bounty, 'public_note', p_public));
end $$;

-- Referral to bwCSIRT or the Botswana Police Service: records the referral and the reference given by the receiver.
-- Sending the actual report happens outside the system, after the Blackhalt lead approves it.
create or replace function case_refer(p_case uuid, p_to text, p_reference text, p_note text default null)
returns void language plpgsql security definer set search_path = public as $$
declare c disclosure_cases;
begin
  if not is_analyst() then raise exception 'analysts only'; end if;
  if p_to not in ('bwcsirt', 'police', 'organisation') then raise exception 'refer to bwcsirt, police or organisation'; end if;
  select * into c from disclosure_cases where id = p_case for update;
  update disclosure_cases set
    status = case p_to when 'bwcsirt' then 'referred_bwcsirt'::case_status when 'police' then 'referred_police'::case_status
                       else 'org_notified'::case_status end,
    updated_at = now()
  where id = p_case;
  insert into disclosure_events (case_id, actor, kind, body, public)
  values (p_case, auth.email(), 'referral', 'Referred to ' || p_to || coalesce(' (ref ' || nullif(p_reference, '') || ')', '')
          || coalesce(': ' || nullif(p_note, ''), ''), false);
  perform audit('case_referred', 'disclosure_case', c.ref, jsonb_build_object('to', p_to, 'reference', p_reference));
end $$;

grant execute on function admin_create_org(text, text, boolean, text, text, boolean), admin_add_domain(uuid, text),
  admin_verify_domain(uuid, text), admin_set_watch(uuid, boolean), review_alert(uuid, text, text),
  record_bwcsirt_report(uuid, text), review_incident(uuid, text, text),
  case_update(uuid, text, text, boolean, text, text), case_refer(uuid, text, text, text) to authenticated;

-- ───────────────────────── rate limits (edge functions) ─────────────────────────
create table if not exists rate_limits (
  bucket       text not null,
  window_start timestamptz not null,
  hits         integer not null default 0,
  primary key (bucket, window_start)
);
alter table rate_limits enable row level security;
create or replace function rate_hit(p_bucket text, p_max integer, p_window_s integer)
returns boolean language plpgsql security definer set search_path = public as $$
declare w timestamptz := to_timestamp(floor(extract(epoch from now()) / p_window_s) * p_window_s); n int;
begin
  insert into rate_limits (bucket, window_start, hits) values (p_bucket, w, 1)
  on conflict (bucket, window_start) do update set hits = rate_limits.hits + 1 returning hits into n;
  delete from rate_limits where window_start < now() - interval '2 days';
  return n <= p_max;
end $$;
revoke all on function rate_hit(text, integer, integer) from public, anon, authenticated;
grant execute on function rate_hit(text, integer, integer) to service_role;

-- ───────────────────────── Halt Check public domain summary ─────────────────────────
create or replace function halt_check_domain(p_domain text)
returns jsonb language plpgsql stable security definer set search_path = public as $$
declare d text := lower(trim(p_domain)); s infostealer_stats;
begin
  if d !~ '^[a-z0-9.-]+\.[a-z]{2,}$' then raise exception 'invalid domain'; end if;
  select * into s from infostealer_stats where domain = d order by day desc limit 1;
  return jsonb_build_object(
    'domain', d,
    'leak_site_listings', coalesce((select jsonb_agg(jsonb_build_object('group', group_name, 'listed', coalesce(discovered_at, claimed_at),
                                     'sources', raw->'sources') order by discovered_at desc)
                                    from incidents where kind = 'ransomware_claim' and status <> 'dismissed'
                                      and (domain = d or domain like '%.' || d or lower(victim) = d)), '[]'::jsonb),
    'infostealer', case when s.domain is null then null else jsonb_build_object('employees', s.employees, 'users', s.users,
                       'third_parties', s.third_parties, 'as_of', s.day) end,
    'lookalike_certs', (select count(*) from lookalike_certs where brand_domain = d),
    'phishing_urls', (select count(*) from phishing_urls where url like '%' || d || '%'));
end $$;
grant execute on function halt_check_domain(text) to anon, authenticated;

notify pgrst, 'reload schema';

-- Clients see low/medium findings at once; high/critical only after an analyst approved the alert.
drop policy if exists exposures_read on exposures;
create policy exposures_read on exposures for select using (
  is_analyst() or (is_member(org_id) and (severity in ('low', 'medium') or exists (
    select 1 from alerts a where a.exposure_id = exposures.id and a.status in ('approved', 'sent')))));

-- Domain check also matches leak-site victims named by brand (e.g. "Ekwiik" for ekwiik.com).
create or replace function halt_check_domain(p_domain text)
returns jsonb language plpgsql stable security definer set search_path = public as $$
declare d text := lower(trim(p_domain)); b text; s infostealer_stats;
begin
  if d !~ '^[a-z0-9.-]+\.[a-z]{2,}$' then raise exception 'invalid domain'; end if;
  b := split_part(d, '.', 1);
  select * into s from infostealer_stats where domain = d order by day desc limit 1;
  return jsonb_build_object(
    'domain', d,
    'leak_site_listings', coalesce((select jsonb_agg(jsonb_build_object('group', group_name, 'listed', coalesce(discovered_at, claimed_at),
                                     'sources', raw->'sources') order by discovered_at desc)
                                    from incidents where kind = 'ransomware_claim' and status <> 'dismissed'
                                      and (domain = d or domain like '%.' || d or lower(victim) = d
                                           or (length(b) >= 5 and b not in ('gmail','yahoo','outlook','hotmail','icloud','proton')
                                               and lower(victim) ~ ('(^|[^a-z])' || b || '([^a-z]|$)')))), '[]'::jsonb),
    'infostealer', case when s.domain is null then null else jsonb_build_object('employees', s.employees, 'users', s.users,
                       'third_parties', s.third_parties, 'as_of', s.day) end,
    'lookalike_certs', (select count(*) from lookalike_certs where brand_domain = d),
    'phishing_urls', (select count(*) from phishing_urls where url like '%' || d || '%'));
end $$;
grant execute on function halt_check_domain(text) to anon, authenticated;
notify pgrst, 'reload schema';

-- ON CONFLICT needs a real unique constraint (not a partial index).
drop index if exists alerts_fp_idx;
do $$ begin alter table alerts add constraint alerts_fingerprint_key unique (fingerprint);
exception when duplicate_table or duplicate_object then null; end $$;
