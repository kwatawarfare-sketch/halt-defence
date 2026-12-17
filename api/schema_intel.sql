-- Halt Defence v0.2: real-intel tables. Applied after schema.sql.
-- Public-source intel (leak-site claims, news, actors, KEV, CT assets) is readable by anyone;
-- organisation exposure (infostealer stats, risk scores) is analysts-only.

create table if not exists incidents (
  id             uuid primary key default gen_random_uuid(),
  fingerprint    text not null unique,
  source         text not null,                 -- ransomware.live, telegram:<channel>, ...
  kind           text not null default 'ransomware_claim',
  group_name     text,
  victim         text not null,
  domain         text,
  country        text,
  sector         text,
  org_name       text,                          -- matched watched organisation
  description    text,
  claimed_at     timestamptz,
  discovered_at  timestamptz,
  post_url       text,
  data_size      text,
  critical_infra boolean not null default false,
  severity       severity not null default 'medium',
  score          integer not null default 0,
  status         alert_status not null default 'draft',
  raw            jsonb not null default '{}',
  created_at     timestamptz not null default now(),
  updated_at     timestamptz not null default now()
);
create index if not exists incidents_country_idx on incidents(country, discovered_at desc);

create table if not exists infostealer_stats (
  id              bigint generated always as identity primary key,
  domain          text not null,
  org_name        text,
  day             date not null default current_date,
  employees       integer not null default 0,
  users           integer not null default 0,
  third_parties   integer not null default 0,
  total           integer not null default 0,
  employee_urls   jsonb not null default '[]',   -- login URLs seen in stealer logs (no credentials)
  unique (domain, day)
);

create table if not exists assets (
  host        text primary key,
  root        text not null,
  issuer      text,
  first_seen  timestamptz,
  last_seen   timestamptz,
  source      text not null default 'crt.sh'
);
create index if not exists assets_root_idx on assets(root);

create table if not exists lookalike_certs (
  host        text primary key,
  brand       text not null,
  brand_domain text not null,
  issuer      text,
  not_before  timestamptz,
  technique   text,
  risk        integer not null default 5,
  resolves    boolean,
  first_seen  timestamptz not null default now()
);

create table if not exists news (
  url         text primary key,
  source      text not null,
  title       text not null,
  summary     text,
  published   timestamptz,
  tags        text[] not null default '{}',
  actors      text[] not null default '{}',
  techniques  text[] not null default '{}',
  cves        text[] not null default '{}',
  regions     text[] not null default '{}',
  relevance   integer not null default 0,     -- 0-100 relevance to Botswana / SADC defenders
  created_at  timestamptz not null default now()
);
create index if not exists news_pub_idx on news(published desc);

create table if not exists threat_actors (
  name            text primary key,
  victims_total   integer not null default 0,
  victims_sadc    integer not null default 0,
  victims_bw      integer not null default 0,
  first_seen      timestamptz,
  last_seen       timestamptz,
  sectors         jsonb not null default '{}',
  momentum        numeric,                      -- recent vs baseline activity ratio
  mitre_id        text,
  profile         jsonb not null default '{}',
  updated_at      timestamptz not null default now()
);

create table if not exists kev (
  cve             text primary key,
  vendor          text,
  product         text,
  name            text,
  date_added      date,
  ransomware_use  text,
  due_date        date
);

create table if not exists org_risk (
  domain      text primary key,
  org_name    text not null,
  sector      text,
  critical    boolean not null default false,
  score       integer not null,
  level       severity not null,
  factors     jsonb not null default '{}',
  updated_at  timestamptz not null default now()
);

create table if not exists trend_signals (
  id          bigint generated always as identity primary key,
  metric      text not null,          -- e.g. victims_sadc_weekly, group:<name>
  period      date not null,
  value       numeric not null,
  baseline    numeric,
  zscore      numeric,
  anomaly     boolean not null default false,
  note        text,
  unique (metric, period)
);

create table if not exists pipeline_runs (
  id          bigint generated always as identity primary key,
  started_at  timestamptz not null default now(),
  finished_at timestamptz,
  autonomy    text not null,
  stats       jsonb not null default '{}',
  errors      jsonb not null default '[]'
);

-- RLS
alter table incidents         enable row level security;
alter table infostealer_stats enable row level security;
alter table assets            enable row level security;
alter table lookalike_certs   enable row level security;
alter table news              enable row level security;
alter table threat_actors     enable row level security;
alter table kev               enable row level security;
alter table org_risk          enable row level security;
alter table trend_signals     enable row level security;
alter table pipeline_runs     enable row level security;

do $$ declare t text; begin
  foreach t in array array['incidents','assets','news','threat_actors','kev','trend_signals','pipeline_runs','lookalike_certs'] loop
    execute format('drop policy if exists public_read on %I', t);
    execute format('create policy public_read on %I for select using (true)', t);
  end loop;
  foreach t in array array['infostealer_stats','org_risk'] loop
    execute format('drop policy if exists analyst_read on %I', t);
    execute format('create policy analyst_read on %I for select using (is_analyst())', t);
  end loop;
end $$;

-- Analysts may change incident status (approve / dismiss); everything else is written by the service role.
drop policy if exists incidents_review on incidents;
create policy incidents_review on incidents for update using (is_analyst()) with check (is_analyst());

-- v0.2.1: live phishing URLs touching .bw hosts or watched brands
create table if not exists phishing_urls (
  url         text primary key,
  feed        text not null,
  match       text,
  ip          text,
  first_seen  timestamptz not null default now(),
  last_seen   timestamptz not null default now()
);
alter table phishing_urls enable row level security;
drop policy if exists public_read on phishing_urls;
create policy public_read on phishing_urls for select using (true);
