-- Halt Defence: Supabase / Postgres schema
-- Run in a DEDICATED Supabase project (never the Blackhalt Safety database).
-- Every table has Row Level Security. Collectors and triage write with the service role only.

create extension if not exists pgcrypto with schema extensions;

-- ───────────────────────── enums ─────────────────────────
do $$ begin
  create type member_role   as enum ('owner', 'admin', 'viewer');
  create type source_kind   as enum ('paste', 'telegram', 'forum', 'breach_feed', 'market', 'dns', 'ct_log', 'disclosure');
  create type exposure_kind as enum ('credential', 'session_cookie', 'access_sale', 'pii_dump', 'national_id', 'mention', 'lookalike_domain');
  create type severity      as enum ('low', 'medium', 'high', 'critical');
  create type alert_status  as enum ('draft', 'pending_review', 'approved', 'sent', 'dismissed');
exception when duplicate_object then null; end $$;

-- ───────────────────────── tables ─────────────────────────
create table if not exists orgs (
  id                uuid primary key default gen_random_uuid(),
  name              text not null,
  sector            text,                       -- bank, telco, government, aviation, ...
  is_critical_infra boolean not null default false,
  created_at        timestamptz not null default now()
);

create table if not exists org_members (
  org_id   uuid references orgs(id) on delete cascade,
  user_id  uuid references auth.users(id) on delete cascade,
  role     member_role not null default 'viewer',
  primary key (org_id, user_id)
);

create table if not exists analysts (
  user_id    uuid primary key references auth.users(id) on delete cascade,
  name       text not null,
  created_at timestamptz not null default now()
);

create table if not exists domains (
  id                 uuid primary key default gen_random_uuid(),
  org_id             uuid not null references orgs(id) on delete cascade,
  domain             text not null unique check (domain ~ '^[a-z0-9.-]+\.[a-z]{2,}$'),
  verified           boolean not null default false,       -- DNS TXT proof of ownership before monitoring
  verification_token text not null default encode(extensions.gen_random_bytes(16), 'hex'),
  verified_at        timestamptz,
  created_at         timestamptz not null default now()
);

create table if not exists sources (
  id          uuid primary key default gen_random_uuid(),
  kind        source_kind not null,
  name        text not null unique,
  url         text,
  active      boolean not null default false,
  legal_basis text,                                         -- required before active = true
  owner       text,
  notes       text,
  created_at  timestamptz not null default now(),
  constraint active_needs_basis check (not active or coalesce(length(legal_basis), 0) > 0)
);

create table if not exists exposures (
  id                uuid primary key default gen_random_uuid(),
  org_id            uuid references orgs(id) on delete set null,
  domain_id         uuid references domains(id) on delete set null,
  source_id         uuid references sources(id) on delete set null,
  kind              exposure_kind not null,
  identifier_hash   text,                     -- sha256(lower(email)); never the address
  identifier_masked text,                     -- k***@bank.co.bw
  password_present  boolean not null default false,
  password_strength text check (password_strength in ('weak', 'medium', 'strong')),
  record_count      integer,
  price_text        text,
  seller_handle     text,
  excerpt_redacted  text,                     -- passwords/emails already redacted; purged after 30 days
  fingerprint       text not null,
  severity          severity not null default 'low',
  critical_infra    boolean not null default false,
  first_seen        timestamptz not null default now(),
  last_seen         timestamptz not null default now(),
  unique (fingerprint)
);
create index if not exists exposures_org_idx on exposures(org_id, last_seen desc);

create table if not exists alerts (
  id                  uuid primary key default gen_random_uuid(),
  org_id              uuid references orgs(id) on delete cascade,
  exposure_id         uuid references exposures(id) on delete set null,
  severity            severity not null,
  status              alert_status not null default 'draft',
  title               text not null,
  body                text not null,
  critical_infra      boolean not null default false,
  bwcsirt_due_by      timestamptz,             -- same day for critical infrastructure
  bwcsirt_reported_at timestamptz,
  approved_by         uuid references analysts(user_id),
  approved_at         timestamptz,
  created_at          timestamptz not null default now(),
  -- high/critical alerts may only be sent after an analyst approved them
  constraint analyst_gate check (status <> 'sent' or severity in ('low', 'medium') or approved_by is not null)
);
create index if not exists alerts_org_idx on alerts(org_id, created_at desc);

-- Halt Check k-anonymity index: SHA-1(lower(email)) split into 5-char prefix + 35-char suffix.
create table if not exists check_index (
  hash_prefix  char(5)  not null check (hash_prefix ~ '^[0-9A-F]{5}$'),
  hash_suffix  char(35) not null check (hash_suffix ~ '^[0-9A-F]{35}$'),
  breach_count integer  not null default 1,
  primary key (hash_prefix, hash_suffix)
);

-- Append-only, hash-chained audit log.
create table if not exists audit_log (
  id        bigint generated always as identity primary key,
  at        timestamptz not null default now(),
  actor     text not null,
  action    text not null,
  entity    text,
  entity_id text,
  details   jsonb not null default '{}',
  prev_hash text not null,
  hash      text not null
);

-- ───────────────────────── helpers ─────────────────────────
create or replace function is_analyst() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from analysts where user_id = auth.uid());
$$;

create or replace function is_member(o uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from org_members where org_id = o and user_id = auth.uid());
$$;

-- Chain each audit row to the previous one.
create or replace function audit_chain() returns trigger
language plpgsql security definer set search_path = public as $$
declare last text;
begin
  perform pg_advisory_xact_lock(4242);
  select hash into last from audit_log order by id desc limit 1;
  new.prev_hash := coalesce(last, repeat('0', 64));
  new.hash := encode(extensions.digest(concat_ws('|', new.at, new.actor, new.action, new.entity, new.entity_id,
                                       new.details::text, new.prev_hash), 'sha256'), 'hex');
  return new;
end $$;

create or replace function audit_immutable() returns trigger
language plpgsql as $$
begin
  raise exception 'audit_log is append-only';
end $$;

drop trigger if exists audit_chain_trg on audit_log;
create trigger audit_chain_trg before insert on audit_log for each row execute function audit_chain();
drop trigger if exists audit_no_update on audit_log;
create trigger audit_no_update before update or delete on audit_log for each row execute function audit_immutable();

-- Same-day bwCSIRT deadline for critical infrastructure (23:59 Africa/Gaborone today).
create or replace function alerts_bwcsirt_due() returns trigger
language plpgsql as $$
begin
  if new.critical_infra and new.bwcsirt_due_by is null then
    new.bwcsirt_due_by := ((now() at time zone 'Africa/Gaborone')::date + time '23:59') at time zone 'Africa/Gaborone';
  end if;
  if new.severity in ('high', 'critical') and new.status = 'draft' then
    new.status := 'pending_review';
  end if;
  return new;
end $$;
drop trigger if exists alerts_due_trg on alerts;
create trigger alerts_due_trg before insert on alerts for each row execute function alerts_bwcsirt_due();

-- Public Halt Check lookup: returns only suffixes for one 5-char prefix.
create or replace function halt_check_range(prefix text)
returns table (suffix text, count integer)
language plpgsql stable security definer set search_path = public as $$
begin
  if prefix !~ '^[0-9A-Fa-f]{5}$' then
    raise exception 'prefix must be 5 hex characters';
  end if;
  return query select hash_suffix::text, breach_count from check_index where hash_prefix = upper(prefix);
end $$;
grant execute on function halt_check_range(text) to anon, authenticated;

-- ───────────────────────── row level security ─────────────────────────
alter table orgs        enable row level security;
alter table org_members enable row level security;
alter table analysts    enable row level security;
alter table domains     enable row level security;
alter table sources     enable row level security;
alter table exposures   enable row level security;
alter table alerts      enable row level security;
alter table check_index enable row level security;   -- no policies: reachable only via halt_check_range()
alter table audit_log   enable row level security;

drop policy if exists orgs_read on orgs;
create policy orgs_read on orgs for select using (is_member(id) or is_analyst());

drop policy if exists members_read on org_members;
create policy members_read on org_members for select using (user_id = auth.uid() or is_analyst());

drop policy if exists analysts_read on analysts;
create policy analysts_read on analysts for select using (is_analyst());

drop policy if exists domains_read on domains;
create policy domains_read on domains for select using (is_member(org_id) or is_analyst());
drop policy if exists domains_add on domains;
create policy domains_add on domains for insert with check (
  exists (select 1 from org_members m where m.org_id = domains.org_id and m.user_id = auth.uid() and m.role in ('owner', 'admin'))
  and verified = false);

drop policy if exists sources_read on sources;
create policy sources_read on sources for select using (is_analyst());

drop policy if exists exposures_read on exposures;
create policy exposures_read on exposures for select using (is_member(org_id) or is_analyst());

drop policy if exists alerts_read on alerts;
create policy alerts_read on alerts for select using (
  is_analyst() or (is_member(org_id) and status in ('approved', 'sent')) or
  (is_member(org_id) and severity in ('low', 'medium') and status <> 'dismissed'));
drop policy if exists alerts_review on alerts;
create policy alerts_review on alerts for update using (is_analyst()) with check (is_analyst());

drop policy if exists audit_read on audit_log;
create policy audit_read on audit_log for select using (is_analyst());
-- No insert/update/delete policies: only the service role writes, and the trigger forbids changes.
