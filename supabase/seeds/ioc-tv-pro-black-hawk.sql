-- =====================================================================================
-- CFC-Shield — Pack IOCs « TV Pro » / Black Hawk RAT   (enquête forensique CFC, nov. 2026)
--
-- NON DÉPLOYÉ. À coller dans l'éditeur SQL Supabase (projet CFC Sécurité) APRÈS validation.
-- Ne modifie AUCUN schéma : insère seulement deux menaces CONFIRMÉES par CFC (source = 'cfc'),
-- pour que l'appli attrape immédiatement le cheval de Troie qui a motivé le projet.
--
-- Fonctionne sur le schéma de production actuel (dépend de la migration de détection collective
-- 20261205072331 — déjà déployée). Indépendant de la mission 01 (hardening).
--
-- Traçabilité : CFC-2026-11-WAVE-01
-- À CONFIRMER avant exécution : que ces indicateurs correspondent bien au rapport forensique CFC.
-- =====================================================================================

do $$
declare
  v_app  text := 'com.s3e4.htzg.lpwa';   -- paquet du cheval de Troie "TV Pro"
  v_dom  text := 'huohaishnfv.beer';      -- domaine de commande & contrôle (C2)
  v_note text := 'CFC-2026-11-WAVE-01 — Cheval de Troie bancaire "TV Pro" (Black Hawk RAT) '
              || 'ciblant Wave Mobile Money. Confirmé par l''enquête forensique CFC.';
  n_app text;
  n_dom text;
begin
  n_app := public.cfc_normalize('app', v_app);
  n_dom := public.cfc_normalize('domain', v_dom);

  -- 1) Application piégée
  insert into public.threats as t
    (kind, value_hash, display, value, category, status, source, moderator_note, confirmed_at)
  values
    ('app', public.cfc_hash(n_app), public.cfc_display('app', n_app), n_app,
     'appli_espionne', 'confirme', 'cfc', v_note, now())
  on conflict (kind, value_hash) do update set
    status = 'confirme', source = 'cfc', category = 'appli_espionne',
    moderator_note = coalesce(t.moderator_note, excluded.moderator_note),
    confirmed_at = coalesce(t.confirmed_at, now()), last_seen = now();

  -- 2) Serveur C2
  insert into public.threats as t
    (kind, value_hash, display, value, category, status, source, moderator_note, confirmed_at)
  values
    ('domain', public.cfc_hash(n_dom), public.cfc_display('domain', n_dom), n_dom,
     'faux_lien', 'confirme', 'cfc', v_note, now())
  on conflict (kind, value_hash) do update set
    status = 'confirme', source = 'cfc', category = 'faux_lien',
    moderator_note = coalesce(t.moderator_note, excluded.moderator_note),
    confirmed_at = coalesce(t.confirmed_at, now()), last_seen = now();
end $$;

-- Vérification (lecture seule) :
--   select kind, display, status, source, moderator_note
--   from public.threats where source = 'cfc' order by kind;

-- À FAIRE PLUS TARD (non inclus — besoin de l'hôte exact) :
--   Projet Firebase d'exfiltration « xiongy-2ee6e » → ajouter le domaine réel
--   (p. ex. xiongy-2ee6e.firebaseio.com) une fois vérifié dans le rapport forensique.
--   Note : *.firebaseapp.com est en liste « générique », mais un sous-domaine précis reste ajoutable.
