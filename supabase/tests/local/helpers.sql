-- Outils de test (jamais déployés).
create table public.t_results (kind text, id text, title text, succeeded boolean, detail text);
grant all on public.t_results to authenticated;

create function public.t_hash(p text) returns text language sql immutable as $$ select encode(sha256(convert_to(p, 'UTF8')), 'hex') $$;
create function public.t_user(p_age_days int default 0) returns uuid language plpgsql as $$
declare u uuid := gen_random_uuid();
begin insert into auth.users (id, created_at) values (u, now() - make_interval(days => p_age_days)); return u; end $$;
create function public.t_login(p uuid) returns void language plpgsql as $$
begin perform set_config('request.jwt.claim.sub', p::text, false); execute 'set role authenticated'; end $$;
create function public.t_logout() returns void language plpgsql as $$
begin execute 'reset role'; perform set_config('request.jwt.claim.sub', '', false); end $$;
create function public.t_ping(p_uid uuid, p_hash text) returns jsonb language plpgsql as $$
declare r jsonb;
begin
  perform public.t_login(p_uid);
  begin
    r := public.device_ping(p_hash, 118, '14', 'Tecno', 'SN', null);
  exception when others then perform public.t_logout(); raise;
  end;
  perform public.t_logout();
  return r;
end $$;
-- Vieillit une identité et son téléphone (si les colonnes de confiance existent).
create function public.t_age(p_uid uuid, p_hash text, p_days int default 10) returns void language plpgsql as $$
begin
  update auth.users set created_at = now() - make_interval(days => p_days) where id = p_uid;
  update public.devices set first_seen = now() - make_interval(days => p_days) where device_hash = p_hash;
  if exists (select 1 from information_schema.columns where table_schema = 'public' and table_name = 'devices' and column_name = 'active_days') then
    update public.devices set bound_at = now() - make_interval(days => p_days), active_days = 5 where device_hash = p_hash;
  end if;
end $$;
-- Identité mûre : compte ancien + téléphone ancien et actif.
create function public.t_mature(out uid uuid, out hash text) language plpgsql as $$
begin
  uid := public.t_user(0); hash := public.t_hash('mature' || gen_random_uuid());
  perform public.t_ping(uid, hash);
  perform public.t_age(uid, hash);
end $$;
create function public.t_fresh(out uid uuid, out hash text) language plpgsql as $$
begin
  uid := public.t_user(0); hash := public.t_hash('fresh' || gen_random_uuid());
  perform public.t_ping(uid, hash);
end $$;
create function public.t_detect(p_uid uuid, p_hash text, p_items jsonb) returns integer language plpgsql as $$
declare n int;
begin
  perform public.t_login(p_uid);
  begin n := public.report_detections(p_hash, p_items);
  exception when others then perform public.t_logout(); raise;
  end;
  perform public.t_logout();
  return n;
end $$;
create function public.t_report(p_uid uuid, p_kind text, p_value text) returns void language plpgsql as $$
begin
  perform public.t_login(p_uid);
  begin insert into public.reports (kind, value_raw, category) values (p_kind, p_value, 'faux_lien');
  exception when others then perform public.t_logout(); raise;
  end;
  perform public.t_logout();
end $$;
create function public.t_status(p_kind text, p_value text) returns text language sql as
  $$ select coalesce((select status from public.threats where kind = p_kind and value = p_value), 'absent') $$;
create function public.t_moderator() returns uuid language plpgsql as $$
declare u uuid := public.t_user(30);
begin insert into public.members (user_id, is_moderator) values (u, true); return u; end $$;
create function public.t_rec(p_kind text, p_id text, p_title text, p_ok boolean, p_detail text) returns void language sql as
  $$ insert into public.t_results values (p_kind, p_id, p_title, p_ok, p_detail) $$;
