-- ROLLBACK de la migration 20261205120000 (mission 01) — à n'utiliser qu'en cas de problème après déploiement.
-- Remet les anciennes fonctions. Les colonnes et tables ajoutées sont conservées (inoffensives) ;
-- les menaces rejetées par le nettoyage ne sont PAS remises : les rétablir à la main depuis l'administration si besoin.
drop trigger if exists allowlist_ai on public.allowlist;
alter table public.detections rename column claimed_level to level;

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

create or replace function public.device_ping(p_hash text, p_build integer, p_android text, p_brand text,
                                              p_country text, p_region text default null)
returns jsonb
language plpgsql security definer set search_path = '' as $$
begin
  if auth.uid() is null then raise exception 'Connexion requise'; end if;
  if p_hash !~ '^[0-9a-f]{64}$' then raise exception 'Empreinte invalide'; end if;
  insert into public.devices as d (device_hash, user_id, build, android, brand, country, region)
    values (p_hash, auth.uid(), p_build, left(p_android, 20), left(p_brand, 40), upper(left(p_country, 2)), left(p_region, 40))
    on conflict (device_hash) do update set
      user_id = auth.uid(), last_seen = now(), build = excluded.build, android = excluded.android,
      brand = excluded.brand, country = coalesce(excluded.country, d.country),
      region = coalesce(excluded.region, d.region);
  return public.cfc_device_status(p_hash);
end $$;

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

create or replace function public.cfc_recount(p_threat bigint) returns void
language plpgsql security definer set search_path = '' as $$
declare
  n int;
  threshold int := coalesce((select value::int from public.app_config where key = 'suspect_threshold'), 3);
begin
  select count(distinct r.user_id) into n
    from public.reports r where r.threat_id = p_threat and r.status <> 'rejete';
  update public.threats t set
    reporters = n,
    status = case when t.status = 'en_attente' and n >= threshold then 'suspect' else t.status end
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

create or replace function public.admin_set_threat(p_id bigint, p_status text, p_note text default null) returns void
language plpgsql security definer set search_path = '' as $$
begin
  perform public.cfc_require_moderator();
  if p_status not in ('en_attente', 'suspect', 'confirme', 'conteste', 'rejete') then raise exception 'Statut invalide'; end if;
  update public.threats set status = p_status, moderator_note = coalesce(p_note, moderator_note) where id = p_id;
end $$;

create or replace function public.admin_add_threat(p_kind text, p_value text, p_category text default 'autre', p_note text default null)
returns bigint
language plpgsql security definer set search_path = '' as $$
declare norm text; tid bigint;
begin
  perform public.cfc_require_moderator();
  norm := public.cfc_normalize(p_kind, p_value);
  insert into public.threats as t (kind, value_hash, display, value, category, status, moderator_note)
    values (p_kind, public.cfc_hash(norm), public.cfc_display(p_kind, norm),
            case when p_kind = 'phone' then null else norm end, p_category, 'confirme', p_note)
    on conflict (kind, value_hash) do update set status = 'confirme', category = excluded.category,
      moderator_note = coalesce(excluded.moderator_note, t.moderator_note)
    returning t.id into tid;
  return tid;
end $$;

revoke all on function public.device_ping(text, integer, text, text, text, text) from public, anon;
grant execute on function public.device_ping(text, integer, text, text, text, text) to authenticated;
revoke all on function public.report_detections(text, jsonb) from public, anon;
grant execute on function public.report_detections(text, jsonb) to authenticated;
