-- Migration 20261205072331 — cfc_collective_detection
-- Extraite de supabase_migrations.schema_migrations (projet CFC Sécurité), lecture seule.

-- =====================================================================================
-- Protection collective : les téléphones envoient automatiquement les menaces détectées
-- (empreinte d'APK, nom d'appli, domaine). Vu sur N téléphones différents → « suspect » pour tous.
-- Aucune donnée personnelle : ni message, ni numéro, ni URL complète.
-- =====================================================================================

alter table public.threats drop constraint threats_kind_check;
alter table public.threats add constraint threats_kind_check check (kind in ('phone', 'domain', 'app', 'sms_sender', 'apk'));
alter table public.threats add column source text not null default 'communaute' check (source in ('communaute', 'auto', 'cfc'));
alter table public.threats add column auto_devices integer not null default 0;
comment on column public.threats.source is 'communaute = signalements des membres ; auto = détections automatiques des téléphones ; cfc = ajouté par CFC';
update public.threats set source = 'cfc' where moderator_note like '%CFC-2026-11-WAVE-01%';

create or replace function public.cfc_normalize(p_kind text, p_raw text) returns text
language plpgsql immutable set search_path = '' as $$
declare v text := lower(btrim(coalesce(p_raw, '')));
begin
  if p_kind = 'phone' then
    v := regexp_replace(v, '[^0-9+]', '', 'g');
    if v like '00%' then v := '+' || substr(v, 3); end if;
    if v !~ '^\+' then
      if length(v) = 9 and substr(v, 1, 1) in ('7', '3') then v := '+221' || v;
      elsif length(v) = 12 and v like '221%' then v := '+' || v;
      else v := '+' || v;
      end if;
    end if;
    if v !~ '^\+[0-9]{6,15}$' then raise exception 'Numéro invalide'; end if;
  elsif p_kind = 'domain' then
    v := regexp_replace(v, '^[a-z]+://', '');
    v := split_part(split_part(split_part(v, '/', 1), '?', 1), '#', 1);
    v := split_part(v, '@', -1);
    v := split_part(v, ':', 1);
    v := regexp_replace(v, '^www\.', '');
    if v !~ '^[a-z0-9.-]+\.[a-z]{2,}$' then raise exception 'Site invalide'; end if;
  elsif p_kind = 'app' then
    if v !~ '^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$' then raise exception 'Nom d''application invalide'; end if;
  elsif p_kind = 'sms_sender' then
    v := regexp_replace(v, '\s', '', 'g');
    if length(v) < 2 or length(v) > 20 then raise exception 'Expéditeur invalide'; end if;
  elsif p_kind = 'apk' then
    if v !~ '^[0-9a-f]{64}$' then raise exception 'Empreinte de fichier invalide'; end if;
  else
    raise exception 'Type inconnu';
  end if;
  return v;
end $$;

create or replace function public.cfc_display(p_kind text, p_norm text) returns text
language sql immutable set search_path = '' as $$
  select case
    when p_kind = 'phone' then
      case when p_norm like '+221%' and length(p_norm) = 13
        then '+221 ' || substr(p_norm, 5, 2) || ' ••• •• ' || right(p_norm, 2)
        else left(p_norm, 4) || ' •••• ' || right(p_norm, 2) end
    when p_kind = 'apk' then 'Fichier APK ' || left(p_norm, 12) || '…'
    else p_norm end
$$;

insert into public.app_config (key, value, description) values
  ('auto_suspect_devices', '3', 'Nombre de téléphones différents qui doivent détecter la même menace pour qu''elle soit bloquée chez tous (suspect).')
on conflict (key) do nothing;

create table public.allowlist (
  kind text not null check (kind in ('domain', 'app', 'apk')),
  value text not null,
  note text,
  primary key (kind, value)
);
alter table public.allowlist enable row level security;
revoke all on public.allowlist from anon, authenticated;
insert into public.allowlist (kind, value, note) values
  ('domain', 'wave.com', 'Wave'), ('domain', 'sendwave.com', 'Wave'), ('domain', 'orange.sn', 'Orange'),
  ('domain', 'orangemoney.orange.sn', 'Orange Money'), ('domain', 'sonatel.sn', 'Sonatel'), ('domain', 'free.sn', 'Free'),
  ('domain', 'expresso.sn', 'Expresso'), ('domain', 'google.com', 'Google'), ('domain', 'youtube.com', 'YouTube'),
  ('domain', 'whatsapp.com', 'WhatsApp'), ('domain', 'wa.me', 'WhatsApp'), ('domain', 'facebook.com', 'Facebook'),
  ('domain', 'instagram.com', 'Instagram'), ('domain', 'tiktok.com', 'TikTok'), ('domain', 'gouv.sn', 'État du Sénégal'),
  ('domain', 'github.com', 'GitHub'), ('domain', 'supabase.co', 'Serveur CFC'),
  ('app', 'com.wave.personal', 'Wave'), ('app', 'com.wave.business', 'Wave Business'), ('app', 'sn.orange.orangemoney', 'Orange Money'),
  ('app', 'com.whatsapp', 'WhatsApp'), ('app', 'sn.cfc.sunuguard', 'CFC-Shield')
on conflict do nothing;

create table public.detections (
  device_hash text not null references public.devices(device_hash) on delete cascade,
  kind text not null check (kind in ('domain', 'app', 'apk')),
  value_hash text not null,
  level text not null check (level in ('danger', 'warn')),
  reason text,
  first_at timestamptz not null default now(),
  last_at timestamptz not null default now(),
  primary key (device_hash, kind, value_hash)
);
create index detections_value_idx on public.detections (kind, value_hash, last_at);
alter table public.detections enable row level security;
revoke all on public.detections from anon, authenticated;

create or replace function public.report_detections(p_hash text, p_items jsonb) returns integer
language plpgsql security definer set search_path = '' as $$
declare
  it jsonb; k text; norm text; h text; lvl text; n int; accepted int := 0;
  threshold int := coalesce((select value::int from public.app_config where key = 'auto_suspect_devices'), 3);
begin
  if auth.uid() is null then raise exception 'Connexion requise'; end if;
  if not exists (select 1 from public.devices d where d.device_hash = p_hash) then return 0; end if;
  if jsonb_typeof(p_items) <> 'array' or jsonb_array_length(p_items) > 50 then raise exception 'Lot invalide'; end if;
  if (select count(*) from public.detections d where d.device_hash = p_hash and d.last_at > now() - interval '24 hours') >= 200 then
    return 0;
  end if;
  for it in select * from jsonb_array_elements(p_items) loop
    k := it->>'kind';
    lvl := case when it->>'level' = 'danger' then 'danger' else 'warn' end;
    if k is null or k not in ('domain', 'app', 'apk') then continue; end if;
    begin
      norm := public.cfc_normalize(k, it->>'value');
    exception when others then continue;
    end;
    if exists (select 1 from public.allowlist a where a.kind = k
               and (a.value = norm or (k = 'domain' and norm like '%.' || a.value))) then continue; end if;
    h := public.cfc_hash(norm);
    insert into public.detections as d (device_hash, kind, value_hash, level, reason)
      values (p_hash, k, h, lvl, left(it->>'reason', 200))
      on conflict (device_hash, kind, value_hash) do update set last_at = now(),
        level = case when excluded.level = 'danger' then 'danger' else d.level end, reason = coalesce(excluded.reason, d.reason);
    accepted := accepted + 1;
    select count(distinct d.device_hash) into n from public.detections d
      where d.kind = k and d.value_hash = h and d.level = 'danger' and d.last_at > now() - interval '30 days';
    insert into public.threats as t (kind, value_hash, display, value, category, status, source, auto_devices)
      values (k, h, public.cfc_display(k, norm), norm,
              case when k = 'domain' then 'faux_lien' else 'appli_espionne' end,
              case when n >= threshold then 'suspect' else 'en_attente' end, 'auto', n)
      on conflict (kind, value_hash) do update set
        auto_devices = n, last_seen = now(),
        status = case when t.status = 'en_attente' and n >= threshold then 'suspect' else t.status end;
  end loop;
  return accepted;
end $$;
revoke all on function public.report_detections(text, jsonb) from public, anon;
grant execute on function public.report_detections(text, jsonb) to authenticated;

drop function if exists public.admin_threats(text, text, integer);
create function public.admin_threats(p_status text default null, p_search text default null, p_limit integer default 100)
returns table (id bigint, kind text, display text, value text, category text, status text, reporters integer,
               first_seen timestamptz, last_seen timestamptz, moderator_note text, reports bigint,
               source text, auto_devices integer)
language plpgsql stable security definer set search_path = '' as $$
declare h text;
begin
  perform public.cfc_require_moderator();
  if p_search is not null and btrim(p_search) <> '' and p_search ~ '^[0-9+ ().-]{6,}$' then
    h := coalesce((select public.cfc_hash(public.cfc_normalize('phone', p_search))), '');
  end if;
  return query
    select t.id, t.kind, t.display, t.value, t.category, t.status, t.reporters, t.first_seen, t.last_seen,
           t.moderator_note, (select count(*) from public.reports r where r.threat_id = t.id), t.source, t.auto_devices
    from public.threats t
    where (p_status is null or t.status = p_status)
      and (p_search is null or btrim(p_search) = '' or t.value_hash = h
           or t.value ilike '%' || btrim(p_search) || '%' or t.display ilike '%' || btrim(p_search) || '%')
    order by t.last_seen desc
    limit least(greatest(coalesce(p_limit, 100), 1), 500);
end $$;
revoke all on function public.admin_threats(text, text, integer) from public, anon;
grant execute on function public.admin_threats(text, text, integer) to authenticated;

create or replace function public.admin_allow(p_threat_id bigint, p_note text default null) returns void
language plpgsql security definer set search_path = '' as $$
declare t public.threats;
begin
  perform public.cfc_require_moderator();
  select * into t from public.threats where id = p_threat_id;
  if t.id is null or t.kind not in ('domain', 'app', 'apk') or t.value is null then raise exception 'Impossible pour ce type'; end if;
  insert into public.allowlist (kind, value, note) values (t.kind, t.value, p_note) on conflict do nothing;
  update public.threats set status = 'rejete', moderator_note = coalesce(p_note, 'Fausse alerte : liste blanche') where id = p_threat_id;
end $$;
revoke all on function public.admin_allow(bigint, text) from public, anon;
grant execute on function public.admin_allow(bigint, text) to authenticated;

create or replace function public.admin_dashboard() returns jsonb
language plpgsql stable security definer set search_path = '' as $$
begin
  perform public.cfc_require_moderator();
  return jsonb_build_object(
    'reports_pending', (select count(*) from public.reports where status = 'en_attente'),
    'reports_today', (select count(*) from public.reports where created_at > now() - interval '24 hours'),
    'reports_total', (select count(*) from public.reports),
    'threats_suspect', (select count(*) from public.threats where status = 'suspect'),
    'threats_confirmed', (select count(*) from public.threats where status = 'confirme'),
    'threats_waiting', (select count(*) from public.threats where status = 'en_attente'),
    'disputes_new', (select count(*) from public.disputes where status = 'nouveau'),
    'auto_suspects', (select count(*) from public.threats where source = 'auto' and status = 'suspect'),
    'detections_24h', (select count(*) from public.detections where last_at > now() - interval '24 hours'),
    'members', (select count(*) from auth.users),
    'members_7d', (select count(*) from auth.users where created_at > now() - interval '7 days'),
    'alerts_published', (select count(*) from public.alerts where published)
  );
end $$;;
