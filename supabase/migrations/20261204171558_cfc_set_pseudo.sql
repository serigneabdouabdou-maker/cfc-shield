-- Migration 20261204171558 — cfc_set_pseudo
-- Extraite de supabase_migrations.schema_migrations (projet CFC Sécurité), lecture seule.

-- Choisir son pseudo (ou le retirer avec une chaîne vide).
create or replace function public.set_pseudo(p_pseudo text) returns void
language plpgsql security definer set search_path = '' as $$
declare v text := nullif(btrim(coalesce(p_pseudo, '')), '');
begin
  if auth.uid() is null then raise exception 'Connexion requise'; end if;
  if v is not null and (char_length(v) < 2 or char_length(v) > 30) then
    raise exception 'Le pseudo doit faire entre 2 et 30 caractères';
  end if;
  if v is not null and lower(v) ~ '(cfc|wave|orange|admin|moderat|officiel|police)' then
    raise exception 'Ce pseudo est réservé';
  end if;
  insert into public.members (user_id, pseudo) values (auth.uid(), v)
    on conflict (user_id) do update set pseudo = excluded.pseudo;
end $$;
revoke all on function public.set_pseudo(text) from public, anon;
grant execute on function public.set_pseudo(text) to authenticated;;
