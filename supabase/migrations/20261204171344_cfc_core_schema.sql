-- Migration 20261204171344 — cfc_core_schema
-- Extraite de supabase_migrations.schema_migrations (projet CFC Sécurité), lecture seule.

-- =====================================================================================
-- CFC Sécurité — serveur de CFC-Shield
-- Télécommande, membres anonymes, signalements, liste de menaces, alertes CFC, contestations.
-- =====================================================================================

-- ---------- utilitaires
create or replace function public.touch_updated_at() returns trigger
language plpgsql set search_path = '' as $$
begin new.updated_at := now(); return new; end $$;

-- Normalise une valeur signalée pour que tout le monde obtienne la même empreinte.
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
  else
    raise exception 'Type inconnu';
  end if;
  return v;
end $$;

create or replace function public.cfc_hash(p_norm text) returns text
language sql immutable set search_path = '' as $$
  select encode(sha256(convert_to(p_norm, 'UTF8')), 'hex')
$$;

-- Affichage public : les numéros sont masqués (+221 77 ••• •• 12).
create or replace function public.cfc_display(p_kind text, p_norm text) returns text
language sql immutable set search_path = '' as $$
  select case when p_kind = 'phone' then
    case when p_norm like '+221%' and length(p_norm) = 13
      then '+221 ' || substr(p_norm, 5, 2) || ' ••• •• ' || right(p_norm, 2)
      else left(p_norm, 4) || ' •••• ' || right(p_norm, 2) end
  else p_norm end
$$;

-- ---------- télécommande
create table public.app_config (
  key text primary key,
  value text not null default '',
  description text not null default '',
  updated_at timestamptz not null default now()
);
comment on table public.app_config is 'Télécommande CFC-Shield : modifier value pour piloter toutes les applis à distance.';
create trigger app_config_touch before update on public.app_config for each row execute function public.touch_updated_at();

insert into public.app_config (key, value, description) values
  ('stable_build', '0', 'Numéro de la version distribuée à tous les clients (ex. 112). 0 = aucune mise à jour proposée.'),
  ('min_build', '0', 'Version minimale acceptée. Les versions plus anciennes affichent « Mise à jour obligatoire ».'),
  ('update_notes', '', 'Texte des nouveautés montré aux clients avec la mise à jour.'),
  ('announcement', '', 'Message CFC affiché sur l''accueil de toutes les applis (vide = rien).'),
  ('suspect_threshold', '3', 'Nombre de personnes différentes qui doivent signaler la même chose pour qu''elle devienne « suspecte ».');

-- ---------- membres (comptes anonymes de l'appli)
create table public.members (
  user_id uuid primary key references auth.users(id) on delete cascade,
  pseudo text check (pseudo is null or char_length(pseudo) between 2 and 30),
  is_moderator boolean not null default false,
  banned boolean not null default false,
  created_at timestamptz not null default now()
);
comment on table public.members is 'Membres anonymes de CFC-Shield. Aucun numéro ni e-mail. banned = bloqué.';

-- ---------- menaces (liste synchronisée sur tous les téléphones)
create table public.threats (
  id bigint generated always as identity primary key,
  kind text not null check (kind in ('phone', 'domain', 'app', 'sms_sender')),
  value_hash text not null,
  display text not null,
  value text,
  category text not null default 'autre',
  status text not null default 'en_attente'
    check (status in ('en_attente', 'suspect', 'confirme', 'conteste', 'rejete')),
  reporters integer not null default 0,
  first_seen timestamptz not null default now(),
  last_seen timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  moderator_note text,
  unique (kind, value_hash)
);
comment on table public.threats is 'Liste des menaces. en_attente = pas encore publique ; suspect = signalé par plusieurs ; confirme = validé par CFC ; conteste / rejete = retiré des téléphones.';
comment on column public.threats.value is 'Valeur en clair pour les sites, applis et expéditeurs. Toujours vide pour les numéros (seule l''empreinte circule).';
create index threats_updated_idx on public.threats (updated_at);
create trigger threats_touch before update on public.threats for each row execute function public.touch_updated_at();

-- ---------- signalements
create table public.reports (
  id bigint generated always as identity primary key,
  user_id uuid default auth.uid() references auth.users(id) on delete set null,
  kind text not null check (kind in ('phone', 'domain', 'app', 'sms_sender')),
  value_raw text not null,
  value_hash text,
  threat_id bigint references public.threats(id) on delete cascade,
  category text not null default 'autre'
    check (category in ('arnaque_wave', 'faux_agent', 'faux_lien', 'appli_espionne', 'harcelement', 'faux_gain', 'autre')),
  message text check (message is null or char_length(message) <= 500),
  audio_path text,
  anonymous boolean not null default true,
  status text not null default 'en_attente' check (status in ('en_attente', 'publie', 'rejete')),
  created_at timestamptz not null default now()
);
comment on table public.reports is 'Signalements des utilisateurs. Rien n''est public tant que status ≠ publie. value_raw n''est visible que par son auteur et CFC.';
create index reports_threat_idx on public.reports (threat_id);
create index reports_user_idx on public.reports (user_id, created_at);
create index reports_status_idx on public.reports (status, id desc);

-- ---------- alertes officielles CFC
create table public.alerts (
  id bigint generated always as identity primary key,
  title text not null,
  body text not null default '',
  audio_url text,
  level text not null default 'info' check (level in ('info', 'attention', 'urgent')),
  published boolean not null default false,
  created_at timestamptz not null default now()
);
comment on table public.alerts is 'Alertes CFC affichées dans toutes les applis quand published = true.';

-- ---------- contestations (droit de réponse)
create table public.disputes (
  id bigint generated always as identity primary key,
  user_id uuid default auth.uid() references auth.users(id) on delete set null,
  kind text not null check (kind in ('phone', 'domain', 'app', 'sms_sender')),
  value_raw text not null,
  value_hash text,
  threat_id bigint references public.threats(id) on delete set null,
  message text not null check (char_length(message) between 5 and 1000),
  contact text check (contact is null or char_length(contact) <= 100),
  status text not null default 'nouveau' check (status in ('nouveau', 'accepte', 'refuse')),
  created_at timestamptz not null default now()
);
comment on table public.disputes is 'Contestations : une personne dont le numéro est signalé à tort peut demander le retrait.';

-- ---------- logique des signalements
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

create or replace function public.reports_after_change() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  perform public.cfc_recount(coalesce(new.threat_id, old.threat_id));
  return null;
end $$;

create trigger reports_bi before insert on public.reports for each row execute function public.reports_before_insert();
create trigger reports_ai after insert or update of status or delete on public.reports
  for each row execute function public.reports_after_change();

create or replace function public.disputes_before_insert() returns trigger
language plpgsql security definer set search_path = '' as $$
declare norm text;
begin
  if auth.uid() is null then raise exception 'Connexion requise'; end if;
  new.user_id := auth.uid();
  new.status := 'nouveau';
  if (select count(*) from public.disputes d where d.user_id = auth.uid() and d.created_at > now() - interval '24 hours') >= 5 then
    raise exception 'Trop de demandes aujourd''hui';
  end if;
  norm := public.cfc_normalize(new.kind, new.value_raw);
  new.value_raw := norm;
  new.value_hash := public.cfc_hash(norm);
  select t.id into new.threat_id from public.threats t where t.kind = new.kind and t.value_hash = new.value_hash;
  return new;
end $$;
create trigger disputes_bi before insert on public.disputes for each row execute function public.disputes_before_insert();

-- ---------- API publique (fonctions)

-- Vérifier un numéro, un site, une appli.
create or replace function public.lookup(p_kind text, p_value text)
returns table (kind text, display text, category text, status text, reporters integer, published_messages bigint, last_seen timestamptz)
language sql stable security definer set search_path = '' as $$
  select t.kind, t.display, t.category, t.status, t.reporters,
         (select count(*) from public.reports r where r.threat_id = t.id and r.status = 'publie'),
         t.last_seen
  from public.threats t
  where t.kind = p_kind and t.value_hash = public.cfc_hash(public.cfc_normalize(p_kind, p_value))
$$;

-- Espace d'échange : signalements validés par CFC.
create or replace function public.community_feed(p_before bigint default null, p_limit integer default 30)
returns table (id bigint, created_at timestamptz, kind text, display text, category text,
               threat_status text, reporters integer, message text, audio_path text, author text)
language sql stable security definer set search_path = '' as $$
  select r.id, r.created_at, t.kind, t.display, r.category, t.status, t.reporters, r.message, r.audio_path,
         case when r.anonymous or m.pseudo is null then 'Anonyme' else m.pseudo end
  from public.reports r
  join public.threats t on t.id = r.threat_id
  left join public.members m on m.user_id = r.user_id
  where r.status = 'publie' and t.status not in ('rejete', 'conteste')
    and (p_before is null or r.id < p_before)
  order by r.id desc
  limit least(greatest(coalesce(p_limit, 30), 1), 100)
$$;

-- ---------- vue de modération (tableau de bord Supabase uniquement)
create view public.moderation_queue with (security_invoker = on) as
  select r.id, r.created_at, r.kind, r.value_raw, r.category, r.message, r.audio_path, r.anonymous,
         t.status as threat_status, t.reporters, r.status
  from public.reports r join public.threats t on t.id = r.threat_id
  where r.status = 'en_attente'
  order by r.created_at;
comment on view public.moderation_queue is 'Signalements à valider : passer reports.status à publie ou rejete.';

-- ---------- sécurité (RLS + droits)
alter table public.app_config enable row level security;
alter table public.members enable row level security;
alter table public.threats enable row level security;
alter table public.reports enable row level security;
alter table public.alerts enable row level security;
alter table public.disputes enable row level security;

revoke all on public.app_config, public.members, public.threats, public.reports, public.alerts, public.disputes,
  public.moderation_queue from anon, authenticated;

-- télécommande : lecture publique
grant select on public.app_config to anon, authenticated;
create policy "config lisible par tous" on public.app_config for select to anon, authenticated using (true);

-- menaces : lecture publique des menaces publiées (sans la note de modération)
grant select (id, kind, value_hash, display, value, category, status, reporters, first_seen, last_seen, updated_at)
  on public.threats to anon, authenticated;
create policy "menaces publiées lisibles" on public.threats for select to anon, authenticated
  using (status <> 'en_attente');

-- alertes : lecture publique des alertes publiées
grant select on public.alerts to anon, authenticated;
create policy "alertes publiées lisibles" on public.alerts for select to anon, authenticated using (published);

-- membres : chacun voit et nomme son propre profil
grant select, insert on public.members to authenticated;
grant update (pseudo) on public.members to authenticated;
create policy "mon profil" on public.members for select to authenticated using (user_id = (select auth.uid()));
create policy "créer mon profil" on public.members for insert to authenticated
  with check (user_id = (select auth.uid()) and not is_moderator and not banned);
create policy "modifier mon pseudo" on public.members for update to authenticated
  using (user_id = (select auth.uid())) with check (user_id = (select auth.uid()));

-- signalements : chacun crée et voit les siens
grant insert (kind, value_raw, category, message, audio_path, anonymous) on public.reports to authenticated;
grant select on public.reports to authenticated;
create policy "signaler" on public.reports for insert to authenticated with check (user_id = (select auth.uid()));
create policy "mes signalements" on public.reports for select to authenticated using (user_id = (select auth.uid()));

-- contestations : chacun crée et voit les siennes
grant insert (kind, value_raw, message, contact) on public.disputes to authenticated;
grant select on public.disputes to authenticated;
create policy "contester" on public.disputes for insert to authenticated with check (user_id = (select auth.uid()));
create policy "mes contestations" on public.disputes for select to authenticated using (user_id = (select auth.uid()));

-- fonctions publiques
revoke all on function public.lookup(text, text), public.community_feed(bigint, integer),
  public.cfc_recount(bigint) from public;
grant execute on function public.lookup(text, text), public.community_feed(bigint, integer) to anon, authenticated;
revoke execute on function public.reports_before_insert(), public.reports_after_change(),
  public.disputes_before_insert() from public, anon, authenticated;;
