-- Migration 20261204175009 — cfc_admin_api
-- Extraite de supabase_migrations.schema_migrations (projet CFC Sécurité), lecture seule.

-- =====================================================================================
-- API d'administration CFC : toutes les fonctions vérifient que l'appelant est modérateur.
-- =====================================================================================

create or replace function public.is_moderator() returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.members m
                 where m.user_id = auth.uid() and m.is_moderator and not m.banned)
$$;

create or replace function public.cfc_require_moderator() returns void
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.is_moderator() then raise exception 'Accès réservé à l''administration CFC'; end if;
end $$;

-- Tableau de bord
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
    'members', (select count(*) from auth.users),
    'members_7d', (select count(*) from auth.users where created_at > now() - interval '7 days'),
    'alerts_published', (select count(*) from public.alerts where published)
  );
end $$;

-- Signalements
create or replace function public.admin_reports(p_status text default 'en_attente', p_limit integer default 50)
returns table (id bigint, created_at timestamptz, kind text, value text, display text, category text, message text,
               audio_path text, author text, anonymous boolean, status text, threat_id bigint, threat_status text,
               reporters integer, author_reports bigint, author_banned boolean)
language plpgsql stable security definer set search_path = '' as $$
begin
  perform public.cfc_require_moderator();
  return query
    select r.id, r.created_at, r.kind, r.value_raw, t.display, r.category, r.message, r.audio_path,
           coalesce(m.pseudo, 'Anonyme'), r.anonymous, r.status, t.id, t.status, t.reporters,
           (select count(*) from public.reports r2 where r2.user_id = r.user_id),
           coalesce(m.banned, false)
    from public.reports r
    join public.threats t on t.id = r.threat_id
    left join public.members m on m.user_id = r.user_id
    where p_status is null or r.status = p_status
    order by case when r.status = 'en_attente' then r.id else -r.id end
    limit least(greatest(coalesce(p_limit, 50), 1), 200);
end $$;

create or replace function public.admin_set_report(p_id bigint, p_status text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  perform public.cfc_require_moderator();
  if p_status not in ('en_attente', 'publie', 'rejete') then raise exception 'Statut invalide'; end if;
  update public.reports set status = p_status where id = p_id;
end $$;

-- Bloquer l'auteur d'un signalement abusif (et rejeter tous ses signalements)
create or replace function public.admin_ban_author(p_report_id bigint) returns void
language plpgsql security definer set search_path = '' as $$
declare uid uuid;
begin
  perform public.cfc_require_moderator();
  select user_id into uid from public.reports where id = p_report_id;
  if uid is null then raise exception 'Auteur introuvable'; end if;
  if uid = auth.uid() then raise exception 'Impossible de vous bloquer vous-même'; end if;
  insert into public.members (user_id, banned) values (uid, true)
    on conflict (user_id) do update set banned = true;
  update public.reports set status = 'rejete' where user_id = uid and status <> 'rejete';
end $$;

-- Menaces
create or replace function public.admin_threats(p_status text default null, p_search text default null, p_limit integer default 100)
returns table (id bigint, kind text, display text, value text, category text, status text, reporters integer,
               first_seen timestamptz, last_seen timestamptz, moderator_note text, reports bigint)
language plpgsql stable security definer set search_path = '' as $$
declare h text;
begin
  perform public.cfc_require_moderator();
  if p_search is not null and btrim(p_search) <> '' then
    h := coalesce(
      (select public.cfc_hash(public.cfc_normalize('phone', p_search)) where p_search ~ '^[0-9+ ().-]{6,}$'), '');
  end if;
  return query
    select t.id, t.kind, t.display, t.value, t.category, t.status, t.reporters, t.first_seen, t.last_seen,
           t.moderator_note, (select count(*) from public.reports r where r.threat_id = t.id)
    from public.threats t
    where (p_status is null or t.status = p_status)
      and (p_search is null or btrim(p_search) = '' or t.value_hash = h
           or t.value ilike '%' || btrim(p_search) || '%' or t.display ilike '%' || btrim(p_search) || '%')
    order by t.last_seen desc
    limit least(greatest(coalesce(p_limit, 100), 1), 500);
end $$;

create or replace function public.admin_set_threat(p_id bigint, p_status text, p_note text default null) returns void
language plpgsql security definer set search_path = '' as $$
begin
  perform public.cfc_require_moderator();
  if p_status not in ('en_attente', 'suspect', 'confirme', 'conteste', 'rejete') then raise exception 'Statut invalide'; end if;
  update public.threats set status = p_status, moderator_note = coalesce(p_note, moderator_note) where id = p_id;
end $$;

-- Ajouter directement une menace confirmée (ex. numéro d'escroc connu de CFC)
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

-- Contestations
create or replace function public.admin_disputes(p_status text default 'nouveau')
returns table (id bigint, created_at timestamptz, kind text, value text, message text, contact text, status text,
               threat_id bigint, threat_display text, threat_status text, reporters integer)
language plpgsql stable security definer set search_path = '' as $$
begin
  perform public.cfc_require_moderator();
  return query
    select d.id, d.created_at, d.kind, d.value_raw, d.message, d.contact, d.status, t.id, t.display, t.status, t.reporters
    from public.disputes d left join public.threats t on t.id = d.threat_id
    where p_status is null or d.status = p_status
    order by d.id desc limit 200;
end $$;

create or replace function public.admin_set_dispute(p_id bigint, p_status text) returns void
language plpgsql security definer set search_path = '' as $$
declare tid bigint;
begin
  perform public.cfc_require_moderator();
  if p_status not in ('nouveau', 'accepte', 'refuse') then raise exception 'Statut invalide'; end if;
  update public.disputes set status = p_status where id = p_id returning threat_id into tid;
  if p_status = 'accepte' and tid is not null then
    update public.threats set status = 'conteste' where id = tid;
  end if;
end $$;

-- Alertes officielles
create or replace function public.admin_alerts()
returns setof public.alerts
language plpgsql stable security definer set search_path = '' as $$
begin
  perform public.cfc_require_moderator();
  return query select * from public.alerts order by id desc limit 100;
end $$;

create or replace function public.admin_save_alert(p_id bigint, p_title text, p_body text, p_level text, p_published boolean,
                                                   p_audio_url text default null)
returns bigint
language plpgsql security definer set search_path = '' as $$
declare aid bigint;
begin
  perform public.cfc_require_moderator();
  if coalesce(btrim(p_title), '') = '' then raise exception 'Titre obligatoire'; end if;
  if p_level not in ('info', 'attention', 'urgent') then raise exception 'Niveau invalide'; end if;
  if p_id is null then
    insert into public.alerts (title, body, level, published, audio_url)
      values (btrim(p_title), coalesce(p_body, ''), p_level, coalesce(p_published, false), nullif(btrim(p_audio_url), ''))
      returning id into aid;
  else
    update public.alerts set title = btrim(p_title), body = coalesce(p_body, ''), level = p_level,
      published = coalesce(p_published, false), audio_url = nullif(btrim(p_audio_url), '')
      where id = p_id returning id into aid;
  end if;
  return aid;
end $$;

create or replace function public.admin_delete_alert(p_id bigint) returns void
language plpgsql security definer set search_path = '' as $$
begin
  perform public.cfc_require_moderator();
  delete from public.alerts where id = p_id;
end $$;

-- Télécommande
create or replace function public.admin_config()
returns setof public.app_config
language plpgsql stable security definer set search_path = '' as $$
begin
  perform public.cfc_require_moderator();
  return query select * from public.app_config order by key;
end $$;

create or replace function public.admin_set_config(p_key text, p_value text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  perform public.cfc_require_moderator();
  if p_key in ('stable_build', 'min_build', 'suspect_threshold') and coalesce(p_value, '') !~ '^[0-9]+$' then
    raise exception 'Valeur numérique attendue pour %', p_key;
  end if;
  update public.app_config set value = coalesce(p_value, '') where key = p_key;
  if not found then raise exception 'Réglage inconnu : %', p_key; end if;
end $$;

-- Droits : uniquement les comptes connectés ; la vérification modérateur est dans chaque fonction.
do $$
declare f text;
begin
  foreach f in array array[
    'public.is_moderator()', 'public.cfc_require_moderator()', 'public.admin_dashboard()',
    'public.admin_reports(text, integer)', 'public.admin_set_report(bigint, text)', 'public.admin_ban_author(bigint)',
    'public.admin_threats(text, text, integer)', 'public.admin_set_threat(bigint, text, text)',
    'public.admin_add_threat(text, text, text, text)', 'public.admin_disputes(text)',
    'public.admin_set_dispute(bigint, text)', 'public.admin_alerts()',
    'public.admin_save_alert(bigint, text, text, text, boolean, text)', 'public.admin_delete_alert(bigint)',
    'public.admin_config()', 'public.admin_set_config(text, text)'
  ] loop
    execute format('revoke all on function %s from public, anon', f);
    execute format('grant execute on function %s to authenticated', f);
  end loop;
end $$;;
