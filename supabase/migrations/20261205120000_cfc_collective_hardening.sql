-- Migration 20261205120000 — cfc_collective_hardening   (MISSION 01 — NON DÉPLOYÉE, en attente de validation)
--
-- Sécurise la protection collective sans la supprimer :
--   1. un téléphone (empreinte) est lié à UN compte, un compte à UN téléphone ;
--   2. report_detections vérifie que l'empreinte appartient bien à l'appelant ;
--   3. le niveau « danger » envoyé par le téléphone n'est plus qu'une indication : le serveur décide seul ;
--   4. seuls les téléphones et comptes « de confiance » (anciens, actifs, non bloqués) comptent pour passer en « suspect » ;
--   5. « suspect » = avertissement seulement ; le blocage exige « confirme » (décision d'un modérateur, tracée) ;
--   6. liste blanche et domaines trop génériques appliqués partout (signalements, détections, admin, nettoyage) ;
--   7. nettoyage des données existantes conformes aux nouvelles règles.

-- =====================================================================================
-- 0. Réglages
-- =====================================================================================
insert into public.app_config (key, value, description) values
  ('trust_min_days', '3', 'Ancienneté minimale (jours) d''un compte et d''un téléphone pour que ses signalements et détections comptent.'),
  ('trust_min_active_days', '2', 'Nombre minimal de jours différents d''utilisation d''un téléphone pour qu''il compte.')
on conflict (key) do nothing;

-- =====================================================================================
-- 1. Domaines protégés et trop génériques
-- =====================================================================================
create table if not exists public.generic_suffixes (suffix text primary key);
alter table public.generic_suffixes enable row level security;
revoke all on public.generic_suffixes from anon, authenticated;
comment on table public.generic_suffixes is 'Suffixes publics et hébergeurs partagés : bloquer ce nom bloquerait des milliers de sites sans rapport.';
insert into public.generic_suffixes (suffix) values
  ('com.sn'), ('org.sn'), ('gouv.sn'), ('edu.sn'), ('art.sn'), ('univ.sn'), ('co.uk'), ('org.uk'), ('gov.uk'), ('ac.uk'),
  ('com.ng'), ('com.gh'), ('co.za'), ('com.br'), ('com.au'), ('co.in'), ('co.jp'), ('com.cn'), ('co.ke'), ('com.eg'),
  ('github.io'), ('gitlab.io'), ('pages.dev'), ('workers.dev'), ('vercel.app'), ('netlify.app'), ('herokuapp.com'),
  ('blogspot.com'), ('wordpress.com'), ('wixsite.com'), ('weebly.com'), ('web.app'), ('firebaseapp.com'),
  ('onrender.com'), ('ngrok.io'), ('ngrok-free.app'), ('trycloudflare.com'), ('azurewebsites.net'), ('cloudfront.net'),
  ('amazonaws.com'), ('appspot.com'), ('fly.dev'), ('glitch.me'), ('repl.co'), ('000webhostapp.com'),
  ('duckdns.org'), ('no-ip.org'), ('ddns.net'), ('s3.amazonaws.com'), ('myshopify.com'), ('notion.site')
on conflict do nothing;

create or replace function public.cfc_domain_is_generic(p_host text) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.generic_suffixes s where s.suffix = p_host)
      or (array_length(string_to_array(p_host, '.'), 1) = 2
          and split_part(p_host, '.', 1) in ('com', 'co', 'net', 'org', 'gov', 'gouv', 'edu', 'ac', 'or', 'go', 'ne', 'mil', 'asso', 'nom', 'presse', 'univ')
          and length(split_part(p_host, '.', 2)) = 2)
$$;
revoke all on function public.cfc_domain_is_generic(text) from public, anon, authenticated;

-- Domaines officiels : mêmes entrées que le téléphone (LinkAnalyzer.officialDomains).
insert into public.allowlist (kind, value, note) values
  ('domain', 'orange.com', 'Orange'), ('domain', 'orange-sonatel.com', 'Orange Sonatel'), ('domain', 'orangemoney.sn', 'Orange Money'),
  ('domain', 'yas.sn', 'Yas'), ('domain', 'expressotelecom.sn', 'Expresso'), ('domain', 'senelec.sn', 'Senelec'),
  ('domain', 't.me', 'Telegram'), ('domain', 'telegram.org', 'Telegram'), ('domain', 'apple.com', 'Apple'),
  ('domain', 'microsoft.com', 'Microsoft')
on conflict do nothing;

create or replace function public.cfc_is_system_package(p_norm text) returns boolean
language sql immutable set search_path = '' as $$
  select p_norm = 'android' or p_norm like 'com.android.%' or p_norm like 'com.google.android.%'
      or p_norm like 'com.samsung.android.%'
$$;
revoke all on function public.cfc_is_system_package(text) from public, anon, authenticated;

-- Vrai si la valeur est officielle (liste blanche, sous-domaines compris) ou une appli système.
create or replace function public.cfc_is_protected(p_kind text, p_norm text) returns boolean
language sql stable security definer set search_path = '' as $$
  select coalesce(p_norm, '') <> '' and (
    exists (select 1 from public.allowlist a
            where a.kind = p_kind and (a.value = p_norm or (p_kind = 'domain' and p_norm like '%.' || a.value)))
    or (p_kind = 'app' and public.cfc_is_system_package(p_norm)))
$$;
revoke all on function public.cfc_is_protected(text, text) from public, anon, authenticated;

-- Normalisation : rejette désormais les noms mal formés et les domaines trop génériques.
create or replace function public.cfc_normalize(p_kind text, p_raw text) returns text
language plpgsql stable set search_path = '' as $$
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
    v := regexp_replace(v, '\.$', '');
    v := regexp_replace(v, '^www\.', '');
    if length(v) > 253 or v !~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$' then raise exception 'Site invalide'; end if;
    if public.cfc_domain_is_generic(v) then raise exception 'Domaine trop générique'; end if;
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

-- =====================================================================================
-- 2. Téléphone ↔ compte : liaison sécurisée
-- =====================================================================================
alter table public.devices
  add column if not exists bound_at timestamptz not null default now(),
  add column if not exists active_days integer not null default 1,
  add column if not exists last_day date not null default current_date,
  add column if not exists rebinds integer not null default 0;
comment on column public.devices.bound_at is 'Date où ce téléphone a été lié à son compte actuel (remise à zéro si un autre compte le reprend).';
comment on column public.devices.active_days is 'Nombre de jours différents où ce téléphone a contacté le serveur.';
-- Les téléphones existants ne gagnent pas de confiance gratuite : ancienneté = leur première apparition.
update public.devices set bound_at = first_seen, last_day = last_seen::date;

create or replace function public.device_ping(p_hash text, p_build integer, p_android text, p_brand text,
                                              p_country text, p_region text default null)
returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  uid uuid := auth.uid();
  cur public.devices;
  other public.devices;
begin
  if uid is null then raise exception 'Connexion requise'; end if;
  if p_hash !~ '^[0-9a-f]{64}$' then raise exception 'Empreinte invalide'; end if;
  if exists (select 1 from public.members m where m.user_id = uid and m.banned) then raise exception 'Compte bloqué'; end if;

  select * into cur from public.devices where device_hash = p_hash for update;

  -- Un compte = un seul téléphone. Changement de téléphone : au plus une fois tous les 30 jours.
  select * into other from public.devices where user_id = uid and device_hash <> p_hash limit 1;
  if other.device_hash is not null then
    if other.bound_at > now() - interval '30 days' then
      raise exception 'Ce compte est déjà lié à un autre téléphone';
    end if;
    update public.devices set user_id = null where device_hash = other.device_hash;
  end if;

  if cur.device_hash is null then
    insert into public.devices (device_hash, user_id, build, android, brand, country, region)
      values (p_hash, uid, p_build, left(p_android, 20), left(p_brand, 40), upper(left(p_country, 2)), left(p_region, 40));
  elsif cur.user_id is distinct from uid then
    -- Une empreinte ne passe à un autre compte que lors d'une réinstallation (jamais plus d'une fois par heure, 10 fois au total).
    if cur.user_id is not null then
      if cur.bound_at > now() - interval '1 hour' then raise exception 'Cette empreinte vient d''être liée à un autre compte'; end if;
      if cur.rebinds >= 10 then raise exception 'Cette empreinte a changé trop souvent de compte'; end if;
    end if;
    update public.devices set
      user_id = uid, bound_at = now(), active_days = 1, last_day = current_date,
      rebinds = cur.rebinds + case when cur.user_id is null then 0 else 1 end,
      last_seen = now(), build = p_build, android = left(p_android, 20), brand = left(p_brand, 40),
      country = coalesce(upper(left(p_country, 2)), cur.country), region = coalesce(left(p_region, 40), cur.region)
    where device_hash = p_hash;
  else
    update public.devices set
      last_seen = now(), build = p_build, android = left(p_android, 20), brand = left(p_brand, 40),
      country = coalesce(upper(left(p_country, 2)), cur.country), region = coalesce(left(p_region, 40), cur.region),
      active_days = cur.active_days + case when cur.last_day < current_date then 1 else 0 end,
      last_day = current_date
    where device_hash = p_hash;
  end if;
  return public.cfc_device_status(p_hash);
end $$;

-- Un téléphone « de confiance » : lié à un compte non bloqué, ancien, utilisé sur plusieurs jours, vu récemment.
create or replace function public.cfc_device_trusted(p_hash text) returns boolean
language plpgsql stable security definer set search_path = '' as $$
declare
  days int := coalesce((select value::int from public.app_config where key = 'trust_min_days'), 3);
  act int := coalesce((select value::int from public.app_config where key = 'trust_min_active_days'), 2);
begin
  return exists (
    select 1 from public.devices d
    join auth.users u on u.id = d.user_id
    where d.device_hash = p_hash
      and d.active_days >= act
      and d.bound_at <= now() - make_interval(days => days)
      and u.created_at <= now() - make_interval(days => days)
      and d.last_seen > now() - interval '30 days'
      and not exists (select 1 from public.members m where m.user_id = d.user_id and m.banned));
end $$;
revoke all on function public.cfc_device_trusted(text) from public, anon, authenticated;

create or replace function public.cfc_user_trusted(p_uid uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.devices d where d.user_id = p_uid and public.cfc_device_trusted(d.device_hash))
$$;
revoke all on function public.cfc_user_trusted(uuid) from public, anon, authenticated;

-- =====================================================================================
-- 3. Détections automatiques : observations non fiables, vérifiées par le serveur
-- =====================================================================================
alter table public.detections rename column level to claimed_level;
comment on column public.detections.claimed_level is 'Niveau annoncé par le téléphone : simple indication, jamais utilisé pour décider.';

alter table public.threats
  add column if not exists trusted_reporters integer not null default 0,
  add column if not exists confirmed_by uuid references auth.users(id) on delete set null,
  add column if not exists confirmed_at timestamptz;
comment on column public.threats.confirmed_by is 'Modérateur qui a confirmé la menace (trace de la validation).';

create or replace function public.report_detections(p_hash text, p_items jsonb) returns integer
language plpgsql security definer set search_path = '' as $$
declare
  uid uuid := auth.uid();
  it jsonb; k text; norm text; h text; claimed text; n int; accepted int := 0;
  threshold int := coalesce((select value::int from public.app_config where key = 'auto_suspect_devices'), 3);
begin
  if uid is null then raise exception 'Connexion requise'; end if;
  -- L'empreinte doit appartenir à CE compte.
  if not exists (select 1 from public.devices d where d.device_hash = p_hash and d.user_id = uid) then
    raise exception 'Empreinte non liée à ce compte';
  end if;
  if exists (select 1 from public.members m where m.user_id = uid and m.banned) then raise exception 'Compte bloqué'; end if;
  if jsonb_typeof(p_items) <> 'array' or jsonb_array_length(p_items) > 50 then raise exception 'Lot invalide'; end if;
  if (select count(*) from public.detections d where d.device_hash = p_hash and d.last_at > now() - interval '24 hours') >= 200 then
    return 0;
  end if;
  for it in select * from jsonb_array_elements(p_items) loop
    k := it->>'kind';
    claimed := case when it->>'level' = 'danger' then 'danger' else 'warn' end;
    if k is null or k not in ('domain', 'app', 'apk') then continue; end if;
    begin
      norm := public.cfc_normalize(k, it->>'value');   -- rejette aussi les domaines trop génériques
    exception when others then continue;
    end;
    if public.cfc_is_protected(k, norm) then continue; end if;
    h := public.cfc_hash(norm);
    insert into public.detections as d (device_hash, kind, value_hash, claimed_level, reason)
      values (p_hash, k, h, claimed, left(it->>'reason', 200))
      on conflict (device_hash, kind, value_hash) do update set last_at = now(),
        claimed_level = case when excluded.claimed_level = 'danger' then 'danger' else d.claimed_level end,
        reason = coalesce(excluded.reason, d.reason);
    accepted := accepted + 1;
    -- Seuls comptent les téléphones de confiance, quel que soit le niveau annoncé.
    select count(distinct d.device_hash) into n from public.detections d
      where d.kind = k and d.value_hash = h and d.last_at > now() - interval '30 days'
        and public.cfc_device_trusted(d.device_hash);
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

-- =====================================================================================
-- 4. Signalements des membres
-- =====================================================================================
create or replace function public.cfc_recount(p_threat bigint) returns void
language plpgsql security definer set search_path = '' as $$
declare
  n int; trusted int;
  t0 public.threats;
  threshold int := coalesce((select value::int from public.app_config where key = 'suspect_threshold'), 3);
begin
  select * into t0 from public.threats where id = p_threat;
  if t0.id is null then return; end if;
  select count(distinct r.user_id) into n
    from public.reports r where r.threat_id = p_threat and r.status <> 'rejete';
  select count(distinct r.user_id) into trusted
    from public.reports r where r.threat_id = p_threat and r.status <> 'rejete' and public.cfc_user_trusted(r.user_id);
  update public.threats t set
    reporters = n,
    trusted_reporters = trusted,
    status = case when t.status = 'en_attente' and trusted >= threshold
                       and not public.cfc_is_protected(t.kind, t.value)
                       and not (t.kind = 'domain' and t.value is not null and public.cfc_domain_is_generic(t.value))
                  then 'suspect' else t.status end
  where t.id = p_threat;
end $$;

create or replace function public.reports_before_insert() returns trigger
language plpgsql security definer set search_path = '' as $$
declare
  norm text;
  tid bigint;
  uid uuid := auth.uid();
begin
  if uid is null then raise exception 'Connexion requise'; end if;
  new.user_id := uid;
  new.status := 'en_attente';
  if exists (select 1 from public.members m where m.user_id = uid and m.banned) then
    raise exception 'Compte bloqué';
  end if;
  if (select count(*) from public.reports r where r.user_id = uid and r.created_at > now() - interval '24 hours') >= 20 then
    raise exception 'Trop de signalements aujourd''hui, réessayez demain';
  end if;
  if new.audio_path is not null and new.audio_path not like uid::text || '/%' then
    raise exception 'Fichier audio invalide';
  end if;
  norm := public.cfc_normalize(new.kind, new.value_raw);
  if public.cfc_is_protected(new.kind, norm) then
    raise exception 'Ce site ou cette appli est officiel et protégé. Si on l''imite, signalez l''imitation (autre nom).';
  end if;
  new.value_raw := norm;
  new.value_hash := public.cfc_hash(norm);
  insert into public.threats as t (kind, value_hash, display, value, category)
    values (new.kind, new.value_hash, public.cfc_display(new.kind, norm),
            case when new.kind = 'phone' then null else norm end, new.category)
    on conflict (kind, value_hash) do update set last_seen = now()
    returning t.id into tid;
  if exists (select 1 from public.reports r where r.user_id = uid and r.threat_id = tid
             and r.created_at > now() - interval '7 days') then
    raise exception 'Vous avez déjà signalé cela cette semaine';
  end if;
  new.threat_id := tid;
  insert into public.members (user_id) values (uid) on conflict do nothing;
  return new;
end $$;

-- =====================================================================================
-- 5. Validation par un modérateur : seule voie vers « confirmé » (donc vers le blocage)
-- =====================================================================================
create or replace function public.admin_set_threat(p_id bigint, p_status text, p_note text default null) returns void
language plpgsql security definer set search_path = '' as $$
declare t public.threats;
begin
  perform public.cfc_require_moderator();
  if p_status not in ('en_attente', 'suspect', 'confirme', 'conteste', 'rejete') then raise exception 'Statut invalide'; end if;
  select * into t from public.threats where id = p_id;
  if t.id is null then raise exception 'Menace introuvable'; end if;
  if p_status in ('suspect', 'confirme') and t.value is not null
     and (public.cfc_is_protected(t.kind, t.value) or (t.kind = 'domain' and public.cfc_domain_is_generic(t.value))) then
    raise exception 'Valeur officielle ou trop générique : impossible de la marquer dangereuse';
  end if;
  update public.threats set status = p_status, moderator_note = coalesce(p_note, moderator_note),
    confirmed_by = case when p_status = 'confirme' then auth.uid() else null end,
    confirmed_at = case when p_status = 'confirme' then now() else null end
  where id = p_id;
end $$;

create or replace function public.admin_add_threat(p_kind text, p_value text, p_category text default 'autre', p_note text default null)
returns bigint
language plpgsql security definer set search_path = '' as $$
declare norm text; tid bigint;
begin
  perform public.cfc_require_moderator();
  norm := public.cfc_normalize(p_kind, p_value);
  if public.cfc_is_protected(p_kind, norm) then
    raise exception 'Valeur officielle : impossible de la marquer dangereuse';
  end if;
  insert into public.threats as t (kind, value_hash, display, value, category, status, moderator_note, confirmed_by, confirmed_at)
    values (p_kind, public.cfc_hash(norm), public.cfc_display(p_kind, norm),
            case when p_kind = 'phone' then null else norm end, p_category, 'confirme', p_note, auth.uid(), now())
    on conflict (kind, value_hash) do update set status = 'confirme', category = excluded.category,
      moderator_note = coalesce(excluded.moderator_note, t.moderator_note),
      confirmed_by = auth.uid(), confirmed_at = now()
    returning t.id into tid;
  return tid;
end $$;

-- Quand une valeur entre dans la liste blanche, les menaces correspondantes sont rejetées aussitôt.
create or replace function public.allowlist_after_insert() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  update public.threats t set status = 'rejete',
    moderator_note = coalesce(t.moderator_note, 'Rejeté : valeur officielle (liste blanche)')
  where t.status <> 'rejete' and t.kind = new.kind and t.value is not null
    and (t.value = new.value or (new.kind = 'domain' and t.value like '%.' || new.value));
  return null;
end $$;
revoke all on function public.allowlist_after_insert() from public, anon, authenticated;
drop trigger if exists allowlist_ai on public.allowlist;
create trigger allowlist_ai after insert on public.allowlist for each row execute function public.allowlist_after_insert();

-- =====================================================================================
-- 6. Nettoyage des données existantes selon les nouvelles règles
-- =====================================================================================
-- (a) menaces officielles ou trop génériques, non confirmées : rejetées
update public.threats t set status = 'rejete',
  moderator_note = coalesce(t.moderator_note, 'Rejeté automatiquement : valeur officielle ou trop générique (mission 01)')
where t.status in ('en_attente', 'suspect') and t.value is not null
  and (public.cfc_is_protected(t.kind, t.value) or (t.kind = 'domain' and public.cfc_domain_is_generic(t.value)));

-- (b) suspects automatiques sans validation d'un modérateur : on repart des téléphones de confiance
with c as (
  select t.id, (select count(distinct d.device_hash) from public.detections d
                where d.kind = t.kind and d.value_hash = t.value_hash and d.last_at > now() - interval '30 days'
                  and public.cfc_device_trusted(d.device_hash)) as n
  from public.threats t where t.source = 'auto' and t.status = 'suspect' and t.moderator_note is null)
update public.threats t set auto_devices = c.n,
  status = case when c.n >= coalesce((select value::int from public.app_config where key = 'auto_suspect_devices'), 3)
                then 'suspect' else 'en_attente' end
from c where t.id = c.id;

-- (c) suspects issus de signalements de membres : recompte avec les comptes de confiance
do $$
declare r record;
begin
  for r in select id from public.threats where source = 'communaute' and status = 'suspect' and moderator_note is null loop
    update public.threats set status = 'en_attente' where id = r.id;
    perform public.cfc_recount(r.id);
  end loop;
end $$;

-- droits : les fonctions publiques gardent leurs droits ; les fonctions internes restent privées
revoke all on function public.device_ping(text, integer, text, text, text, text) from public, anon;
grant execute on function public.device_ping(text, integer, text, text, text, text) to authenticated;
revoke all on function public.report_detections(text, jsonb) from public, anon;
grant execute on function public.report_detections(text, jsonb) to authenticated;
revoke all on function public.admin_set_threat(bigint, text, text), public.admin_add_threat(text, text, text, text) from public, anon;
grant execute on function public.admin_set_threat(bigint, text, text), public.admin_add_threat(text, text, text, text) to authenticated;
revoke all on function public.cfc_recount(bigint) from public, anon, authenticated;
