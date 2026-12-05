-- Migration 20261204230257 — cfc_activate_licence_rate_limit
-- Extraite de supabase_migrations.schema_migrations (projet CFC Sécurité), lecture seule.

-- Les erreurs sont renvoyées (et non levées) pour que chaque tentative reste comptée dans l'anti-essais.
create or replace function public.activate_licence(p_hash text, p_code text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  l public.licences;
  used int;
  v_code text := upper(regexp_replace(coalesce(p_code, ''), '[^A-Za-z0-9]', '', 'g'));
begin
  if auth.uid() is null then raise exception 'Connexion requise'; end if;
  if not exists (select 1 from public.devices d where d.device_hash = p_hash) then
    return jsonb_build_object('error', 'Téléphone inconnu, réessayez dans un instant');
  end if;
  if (select count(*) from public.licence_attempts a where a.device_hash = p_hash and a.at > now() - interval '1 hour') >= 10 then
    return jsonb_build_object('error', 'Trop d''essais, réessayez dans une heure');
  end if;
  insert into public.licence_attempts (device_hash) values (p_hash);
  select * into l from public.licences x where upper(replace(x.code, '-', '')) = v_code;
  if l.id is null then return jsonb_build_object('error', 'Code de licence inconnu'); end if;
  if not l.active then return jsonb_build_object('error', 'Cette licence a été désactivée par CFC'); end if;
  if l.expires_at <= now() then return jsonb_build_object('error', 'Cette licence a expiré'); end if;
  select count(*) into used from public.devices d where d.licence_id = l.id and d.device_hash <> p_hash;
  if used >= l.max_devices then
    return jsonb_build_object('error', format('Cette licence est déjà utilisée sur %s téléphone(s)', l.max_devices));
  end if;
  update public.devices d set licence_id = l.id where d.device_hash = p_hash;
  return public.cfc_device_status(p_hash);
end $$;
revoke all on function public.activate_licence(text, text) from public, anon;
grant execute on function public.activate_licence(text, text) to authenticated;;
