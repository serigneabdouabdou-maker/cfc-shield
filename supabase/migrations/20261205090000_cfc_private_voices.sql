-- Migration cfc_private_voices (appliquée le 2026-12-05)
-- Vocaux privés : plus d'accès public par simple lien ; quota de dépôt par compte.
update storage.buckets set public = false where id = 'voices';

-- Qui peut écouter un vocal : le modérateur, son auteur, ou tout le monde s'il accompagne un signalement publié.
create or replace function public.cfc_voice_readable(p_name text) returns boolean
language sql stable security definer set search_path = '' as $$
  select public.is_moderator()
      or (auth.uid() is not null and split_part(p_name, '/', 1) = auth.uid()::text)
      or exists (select 1 from public.reports r where r.audio_path = p_name and r.status = 'publie')
$$;
revoke all on function public.cfc_voice_readable(text) from public;
grant execute on function public.cfc_voice_readable(text) to anon, authenticated;

-- 5 vocaux maximum par compte et par 24 heures.
create or replace function public.cfc_voice_quota_ok() returns boolean
language sql stable security definer set search_path = '' as $$
  select (select count(*) from storage.objects o
          where o.bucket_id = 'voices'
            and (storage.foldername(o.name))[1] = auth.uid()::text
            and o.created_at > now() - interval '24 hours') < 5
$$;
revoke all on function public.cfc_voice_quota_ok() from public;
grant execute on function public.cfc_voice_quota_ok() to authenticated;

alter policy "déposer mes vocaux" on storage.objects
  with check (bucket_id = 'voices'
              and (storage.foldername(name))[1] = (select auth.uid())::text
              and public.cfc_voice_quota_ok());

create policy "écouter les vocaux autorisés" on storage.objects for select to anon, authenticated
  using (bucket_id = 'voices' and public.cfc_voice_readable(name));
