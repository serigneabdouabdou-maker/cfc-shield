-- Migration 20261204230220 — cfc_devices_licences
-- Extraite de supabase_migrations.schema_migrations (projet CFC Sécurité), lecture seule.

-- =====================================================================================
-- Téléphones installés (anonymes), licences payantes, essai gratuit de 7 jours.
-- Aucune position GPS : région choisie par l'utilisateur, pays lu sur la carte SIM.
-- =====================================================================================

insert into public.app_config (key, value, description) values
  ('trial_days', '7', 'Durée de l''essai gratuit de la protection complète (jours).')
on conflict (key) do nothing;

create table public.licences (
  id bigint generated always as identity primary key,
  code text not null unique,
  client_name text not null,
  client_contact text,
  plan text not null default 'particulier' check (plan in ('particulier', 'commercant', 'entreprise', 'partenaire')),
  max_devices integer not null default 1 check (max_devices between 1 and 1000),
  price_fcfa integer not null default 0 check (price_fcfa >= 0),
  starts_at timestamptz not null default now(),
  expires_at timestamptz not null,
  active boolean not null default true,
  note text,
  created_at timestamptz not null default now()
);
comment on table public.licences is 'Licences vendues par CFC. Le code est donné au client, qui le tape dans l''appli.';

create table public.devices (
  device_hash text primary key,
  user_id uuid references auth.users(id) on delete set null,
  first_seen timestamptz not null default now(),
  last_seen timestamptz not null default now(),
  trial_started timestamptz not null default now(),
  build integer,
  android text,
  brand text,
  country text,
  region text,
  licence_id bigint references public.licences(id) on delete set null
);
comment on table public.devices is 'Un téléphone = une empreinte anonyme (ANDROID_ID haché). Pas de nom, pas de numéro, pas de GPS.';
create index devices_last_seen_idx on public.devices (last_seen);
create index devices_licence_idx on public.devices (licence_id);

alter table public.licences enable row level security;
alter table public.devices enable row level security;
revoke all on public.licences, public.devices from anon, authenticated;

-- État renvoyé à l'appli
create or replace function public.cfc_device_status(p_hash text) returns jsonb
language sql stable security definer set search_path = '' as $$
  select jsonb_build_object(
    'full', (l.id is not null and l.active and l.expires_at > now())
            or d.trial_started + make_interval(days => coalesce((select value::int from public.app_config where key = 'trial_days'), 7)) > now(),
    'trial_ends', d.trial_started + make_interval(days => coalesce((select value::int from public.app_config where key = 'trial_days'), 7)),
    'licence', case when l.id is null then null else jsonb_build_object(
        'code', l.code, 'client', l.client_name, 'plan', l.plan, 'expires_at', l.expires_at,
        'active', l.active and l.expires_at > now()) end,
    'region', d.region,
    'server_time', now())
  from public.devices d left join public.licences l on l.id = d.licence_id
  where d.device_hash = p_hash
$$;

-- Appelé par l'appli au démarrage puis une fois par jour.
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

-- Activer un code de licence sur ce téléphone.
create or replace function public.activate_licence(p_hash text, p_code text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  l public.licences;
  used int;
  code text := upper(regexp_replace(coalesce(p_code, ''), '[^A-Za-z0-9]', '', 'g'));
begin
  if auth.uid() is null then raise exception 'Connexion requise'; end if;
  if not exists (select 1 from public.devices where device_hash = p_hash) then raise exception 'Téléphone inconnu, réessayez'; end if;
  -- anti-essais : 10 tentatives par heure et par téléphone
  if (select count(*) from public.licence_attempts a where a.device_hash = p_hash and a.at > now() - interval '1 hour') >= 10 then
    raise exception 'Trop d''essais, réessayez dans une heure';
  end if;
  insert into public.licence_attempts (device_hash) values (p_hash);
  select * into l from public.licences where upper(replace(licences.code, '-', '')) = code;
  if l.id is null then raise exception 'Code de licence inconnu'; end if;
  if not l.active then raise exception 'Cette licence a été désactivée par CFC'; end if;
  if l.expires_at <= now() then raise exception 'Cette licence a expiré'; end if;
  select count(*) into used from public.devices where licence_id = l.id and device_hash <> p_hash;
  if used >= l.max_devices then raise exception 'Cette licence est déjà utilisée sur % téléphone(s)', l.max_devices; end if;
  update public.devices set licence_id = l.id where device_hash = p_hash;
  return public.cfc_device_status(p_hash);
end $$;

create table public.licence_attempts (
  id bigint generated always as identity primary key,
  device_hash text not null,
  at timestamptz not null default now()
);
alter table public.licence_attempts enable row level security;
revoke all on public.licence_attempts from anon, authenticated;
create index licence_attempts_idx on public.licence_attempts (device_hash, at);

-- ---------- administration
create or replace function public.admin_device_stats() returns jsonb
language plpgsql stable security definer set search_path = '' as $$
declare trial int := coalesce((select value::int from public.app_config where key = 'trial_days'), 7);
begin
  perform public.cfc_require_moderator();
  return jsonb_build_object(
    'total', (select count(*) from public.devices),
    'active_1d', (select count(*) from public.devices where last_seen > now() - interval '1 day'),
    'active_7d', (select count(*) from public.devices where last_seen > now() - interval '7 days'),
    'active_30d', (select count(*) from public.devices where last_seen > now() - interval '30 days'),
    'new_7d', (select count(*) from public.devices where first_seen > now() - interval '7 days'),
    'licensed', (select count(*) from public.devices d join public.licences l on l.id = d.licence_id
                 where l.active and l.expires_at > now()),
    'in_trial', (select count(*) from public.devices d left join public.licences l on l.id = d.licence_id
                 where (l.id is null or not l.active or l.expires_at <= now())
                   and d.trial_started + make_interval(days => trial) > now()),
    'free', (select count(*) from public.devices d left join public.licences l on l.id = d.licence_id
             where (l.id is null or not l.active or l.expires_at <= now())
               and d.trial_started + make_interval(days => trial) <= now()),
    'by_region', coalesce((select jsonb_object_agg(r, n) from (select coalesce(region, 'Non indiquée') r, count(*) n
                  from public.devices where coalesce(country, 'SN') = 'SN' group by 1) x), '{}'::jsonb),
    'by_country', coalesce((select jsonb_object_agg(c, n) from (select coalesce(country, '??') c, count(*) n
                  from public.devices group by 1) x), '{}'::jsonb),
    'by_build', coalesce((select jsonb_object_agg(b, n) from (select coalesce(build::text, '?') b, count(*) n
                  from public.devices where last_seen > now() - interval '30 days' group by 1) x), '{}'::jsonb),
    'by_brand', coalesce((select jsonb_object_agg(b, n) from (select coalesce(brand, '?') b, count(*) n
                  from public.devices group by 1 order by 2 desc limit 12) x), '{}'::jsonb),
    'revenue_fcfa', (select coalesce(sum(price_fcfa), 0) from public.licences),
    'revenue_30d_fcfa', (select coalesce(sum(price_fcfa), 0) from public.licences where created_at > now() - interval '30 days'),
    'licences_active', (select count(*) from public.licences where active and expires_at > now()),
    'licences_expiring', (select count(*) from public.licences where active and expires_at between now() and now() + interval '15 days')
  );
end $$;

create or replace function public.admin_licences()
returns table (id bigint, code text, client_name text, client_contact text, plan text, max_devices integer,
               price_fcfa integer, starts_at timestamptz, expires_at timestamptz, active boolean, note text,
               created_at timestamptz, devices bigint, last_seen timestamptz)
language plpgsql stable security definer set search_path = '' as $$
begin
  perform public.cfc_require_moderator();
  return query
    select l.id, l.code, l.client_name, l.client_contact, l.plan, l.max_devices, l.price_fcfa, l.starts_at, l.expires_at,
           l.active, l.note, l.created_at,
           (select count(*) from public.devices d where d.licence_id = l.id),
           (select max(d.last_seen) from public.devices d where d.licence_id = l.id)
    from public.licences l order by l.id desc limit 500;
end $$;

create or replace function public.admin_create_licence(p_client text, p_contact text, p_plan text, p_max_devices integer,
                                                       p_months integer, p_price integer, p_note text default null)
returns text
language plpgsql security definer set search_path = '' as $$
declare c text; alphabet text := 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; i int;
begin
  perform public.cfc_require_moderator();
  if coalesce(btrim(p_client), '') = '' then raise exception 'Nom du client obligatoire'; end if;
  if coalesce(p_months, 0) < 1 or p_months > 60 then raise exception 'Durée entre 1 et 60 mois'; end if;
  loop
    c := 'CFC-';
    for i in 1..8 loop
      c := c || substr(alphabet, 1 + floor(random() * length(alphabet))::int, 1);
      if i = 4 then c := c || '-'; end if;
    end loop;
    exit when not exists (select 1 from public.licences where code = c);
  end loop;
  insert into public.licences (code, client_name, client_contact, plan, max_devices, price_fcfa, expires_at, note)
    values (c, btrim(p_client), nullif(btrim(p_contact), ''), coalesce(p_plan, 'particulier'), coalesce(p_max_devices, 1),
            coalesce(p_price, 0), now() + make_interval(months => p_months), nullif(btrim(p_note), ''));
  return c;
end $$;

create or replace function public.admin_update_licence(p_id bigint, p_active boolean, p_add_months integer default 0,
                                                       p_add_price integer default 0) returns void
language plpgsql security definer set search_path = '' as $$
begin
  perform public.cfc_require_moderator();
  update public.licences set
    active = coalesce(p_active, active),
    expires_at = case when coalesce(p_add_months, 0) > 0
                      then greatest(expires_at, now()) + make_interval(months => p_add_months) else expires_at end,
    price_fcfa = price_fcfa + greatest(coalesce(p_add_price, 0), 0)
  where id = p_id;
end $$;

create or replace function public.admin_release_device(p_licence_id bigint) returns integer
language plpgsql security definer set search_path = '' as $$
declare n int;
begin
  perform public.cfc_require_moderator();
  update public.devices set licence_id = null where licence_id = p_licence_id;
  get diagnostics n = row_count;
  return n;
end $$;

-- droits
revoke all on function public.cfc_device_status(text) from public, anon, authenticated;
do $$
declare f text;
begin
  foreach f in array array['public.device_ping(text, integer, text, text, text, text)', 'public.activate_licence(text, text)'] loop
    execute format('revoke all on function %s from public, anon', f);
    execute format('grant execute on function %s to authenticated', f);
  end loop;
  foreach f in array array['public.admin_device_stats()', 'public.admin_licences()',
    'public.admin_create_licence(text, text, text, integer, integer, integer, text)',
    'public.admin_update_licence(bigint, boolean, integer, integer)', 'public.admin_release_device(bigint)'] loop
    execute format('revoke all on function %s from public, anon', f);
    execute format('grant execute on function %s to authenticated', f);
  end loop;
end $$;;
