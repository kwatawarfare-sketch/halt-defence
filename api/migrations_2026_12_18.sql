-- 2026-12-18: canonical incident identity (group + victim) so trackers can't double-list.
create or replace function incident_canon_fp(p_group text, p_victim text)
returns text language sql immutable as $$
  select left(encode(sha256(convert_to(
    regexp_replace(lower(coalesce(p_group,'')), '[^a-z0-9]', '', 'g') || '|' ||
    regexp_replace(replace(replace(lower(coalesce(p_victim,'')), 'https://', ''), 'www.', ''), '[^a-z0-9]', '', 'g'),
    'UTF8')), 'hex'), 32)
$$;

-- Merge legacy rows into the canonical one: keep a reviewed status, union sources, then delete the legacy row.
with c as (
  select i.*, incident_canon_fp(group_name, victim) cfp from incidents i where kind = 'ransomware_claim'
), legacy as (
  select l.* from c l where l.fingerprint <> l.cfp and exists (select 1 from c k where k.fingerprint = l.cfp)
)
update incidents k set
  status = case when l.status in ('approved','sent','dismissed') and k.status not in ('approved','sent','dismissed') then l.status else k.status end,
  raw = k.raw || jsonb_build_object('merged_legacy', l.fingerprint)
from legacy l where k.fingerprint = l.cfp;

delete from incidents i where kind = 'ransomware_claim'
  and fingerprint <> incident_canon_fp(group_name, victim)
  and exists (select 1 from incidents k where k.fingerprint = incident_canon_fp(i.group_name, i.victim));

-- Legacy rows with no canonical twin: re-key them.
update incidents set fingerprint = incident_canon_fp(group_name, victim)
 where kind = 'ransomware_claim' and fingerprint <> incident_canon_fp(group_name, victim);

-- Durable guard: one row per (group, victim) claim, whatever fingerprint a collector computes.
create unique index if not exists incidents_claim_identity
  on incidents (incident_canon_fp(group_name, victim)) where kind = 'ransomware_claim';
