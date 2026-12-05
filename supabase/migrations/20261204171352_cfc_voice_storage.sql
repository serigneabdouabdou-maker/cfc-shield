-- Migration 20261204171352 — cfc_voice_storage
-- Extraite de supabase_migrations.schema_migrations (projet CFC Sécurité), lecture seule.

-- Messages vocaux des signalements (30 s max côté appli, 1 Mo max ici).
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('voices', 'voices', true, 1048576, array['audio/mp4', 'audio/aac', 'audio/mpeg', 'audio/ogg', 'audio/webm', 'audio/3gpp', 'audio/amr'])
on conflict (id) do nothing;

-- Chacun dépose ses vocaux dans son propre dossier <user_id>/...
create policy "déposer mes vocaux" on storage.objects for insert to authenticated
  with check (bucket_id = 'voices' and (storage.foldername(name))[1] = (select auth.uid())::text);

create policy "supprimer mes vocaux" on storage.objects for delete to authenticated
  using (bucket_id = 'voices' and (storage.foldername(name))[1] = (select auth.uid())::text);;
