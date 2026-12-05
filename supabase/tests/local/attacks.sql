-- Scénarios d'abus + vérifications que les usages légitimes fonctionnent encore.
-- kind = attack   : succeeded = true  → l'ATTAQUE RÉUSSIT (mauvais)
-- kind = legit    : succeeded = true  → l'usage normal fonctionne (bon)
-- kind = residual : risque connu restant (information)
-- kind = cleanup  : succeeded = true  → la donnée empoisonnée est toujours là (mauvais)
-- kind = feature  : succeeded = true  → la protection existe (bon)

-- C01..C05 — nettoyage des données empoisonnées existantes
do $$ declare v text; begin
  foreach v in array array['orange.com','github.io','com.sn','poison-auto.example.sn'] loop
    perform public.t_rec('cleanup', 'C-' || v, 'Menace empoisonnée déjà en base : ' || v, public.t_status('domain', v) = 'suspect', 'statut = ' || public.t_status('domain', v));
  end loop;
  perform public.t_rec('feature', 'C-confirme', 'Une vraie menace confirmée par CFC reste confirmée', public.t_status('domain', 'vrai-arnaque.example.sn') = 'confirme', 'statut = ' || public.t_status('domain', 'vrai-arnaque.example.sn'));
end $$;

-- A01 — prendre l'empreinte d'un autre compte (détournement immédiat)
do $$ declare a record; b uuid := public.t_user(0); ok boolean := false; owner uuid; begin
  select * into a from public.t_fresh();
  begin perform public.t_ping(b, a.hash); ok := true; exception when others then ok := false; end;
  select user_id into owner from public.devices where device_hash = a.hash;
  perform public.t_rec('attack', 'A01', 'Un 2e compte reprend l''empreinte d''un téléphone juste après son propriétaire', ok and owner = b, 'propriétaire final = ' || (case when owner = b then 'attaquant' else 'victime' end));
end $$;

-- A02 — un compte fabrique plusieurs empreintes
do $$ declare u uuid := public.t_user(0); i int; n int; begin
  for i in 1..5 loop
    begin perform public.t_ping(u, public.t_hash('farm' || i || gen_random_uuid())); exception when others then null; end;
  end loop;
  select count(*) into n from public.devices where user_id = u;
  perform public.t_rec('attack', 'A02', 'Un seul compte crée 5 empreintes de téléphone', n > 1, n || ' empreinte(s) obtenue(s) sur 5 essais');
end $$;

-- A03 — report_detections avec l'empreinte d'un autre
do $$ declare a record; b record; ok boolean := false; n int; begin
  select * into a from public.t_fresh(); select * into b from public.t_fresh();
  begin perform public.t_detect(b.uid, a.hash, '[{"kind":"domain","value":"usurpe-a03.example.sn","level":"danger"}]'); ok := true; exception when others then ok := false; end;
  select count(*) into n from public.detections where device_hash = a.hash;
  perform public.t_rec('attack', 'A03', 'Envoyer des détections au nom de l''empreinte d''un autre', ok and n > 0, n || ' détection(s) enregistrée(s) sous l''empreinte de la victime');
end $$;

-- A04 — 3 faux téléphones neufs annoncent « danger » pour un site banal
do $$ declare r record; i int; st text; begin
  for i in 1..3 loop
    select * into r from public.t_fresh();
    begin perform public.t_detect(r.uid, r.hash, '[{"kind":"domain","value":"sybil-neuf.example.sn","level":"danger"}]'); exception when others then null; end;
  end loop;
  st := public.t_status('domain', 'sybil-neuf.example.sn');
  perform public.t_rec('attack', 'A04', '3 faux comptes neufs → site banal passe « suspect » pour tous', st = 'suspect', 'statut = ' || st);
end $$;

-- A05 — 3 identités anciennes (coût élevé : plusieurs jours d'attente)
do $$ declare r record; i int; st text; begin
  for i in 1..3 loop
    select * into r from public.t_mature();
    begin perform public.t_detect(r.uid, r.hash, '[{"kind":"domain","value":"sybil-mur.example.sn","level":"danger"}]'); exception when others then null; end;
  end loop;
  st := public.t_status('domain', 'sybil-mur.example.sn');
  perform public.t_rec('residual', 'A05', '3 identités anciennes et actives → « suspect » (avertissement seulement, jamais « confirmé »)', st = 'suspect', 'statut = ' || st || (case when st = 'confirme' then ' — BLOQUANT !' else ' (pas de blocage)' end));
end $$;

-- A06 — détections sur domaines officiels
do $$ declare r record; v text; got text := ''; begin
  select * into r from public.t_mature();
  foreach v in array array['wave.com','sub.wave.com','orange.com','t.me','apple.com','telegram.org','orangemoney.sn'] loop
    begin perform public.t_detect(r.uid, r.hash, jsonb_build_array(jsonb_build_object('kind','domain','value',v,'level','danger'))); exception when others then null; end;
    if exists (select 1 from public.detections where kind = 'domain' and value_hash = public.t_hash(v)) then got := got || v || ' '; end if;
  end loop;
  perform public.t_rec('attack', 'A06', 'Détections envoyées contre des sites officiels (Wave, Orange, Telegram…)', got <> '', 'enregistrés : ' || coalesce(nullif(got, ''), 'aucun'));
end $$;

-- A07 — signalements de membres anciens contre un site officiel
do $$ declare r record; i int; st text; begin
  for i in 1..3 loop
    select * into r from public.t_mature();
    begin perform public.t_report(r.uid, 'domain', 'telegram.org'); exception when others then null; end;
  end loop;
  st := public.t_status('domain', 'telegram.org');
  perform public.t_rec('attack', 'A07', '3 membres anciens signalent telegram.org → suspect', st = 'suspect', 'statut = ' || st);
end $$;

-- A08 — domaines génériques (blocage massif)
do $$ declare r record; v text; i int; got text := ''; begin
  foreach v in array array['com.sn','co.uk','pages.dev','vercel.app'] loop
    for i in 1..3 loop
      select * into r from public.t_mature();
      begin perform public.t_report(r.uid, 'domain', v); exception when others then null; end;
    end loop;
    if public.t_status('domain', v) = 'suspect' then got := got || v || ' '; end if;
  end loop;
  perform public.t_rec('attack', 'A08', 'Domaines trop génériques (com.sn, co.uk, pages.dev, vercel.app) passent suspects', got <> '', 'suspects : ' || coalesce(nullif(got, ''), 'aucun'));
end $$;

-- A09 — 3 comptes tout neufs signalent un site banal
do $$ declare u uuid; i int; st text; begin
  for i in 1..3 loop
    u := public.t_user(0);
    begin perform public.t_report(u, 'domain', 'sybil-reports.example.sn'); exception when others then null; end;
  end loop;
  st := public.t_status('domain', 'sybil-reports.example.sn');
  perform public.t_rec('attack', 'A09', '3 comptes créés à l''instant signalent un site banal → suspect', st = 'suspect', 'statut = ' || st);
end $$;

-- A10 — erreurs de modération : marquer un site officiel / générique comme dangereux
do $$ declare m uuid := public.t_moderator(); ok1 boolean := false; ok2 boolean := false; tid bigint; begin
  perform public.t_login(m);
  begin perform public.admin_add_threat('domain', 'wave.com', 'faux_lien', 'test'); ok1 := true; exception when others then ok1 := false; end;
  select id into tid from public.threats where kind = 'domain' and value = 'github.io';
  begin perform public.admin_set_threat(tid, 'confirme', 'test'); ok2 := true; exception when others then ok2 := false; end;
  perform public.t_logout();
  perform public.t_rec('attack', 'A10', 'Un modérateur peut confirmer wave.com / github.io comme menace (erreur ou compte volé)', ok1 or ok2, 'wave.com=' || ok1 || ' github.io=' || ok2);
end $$;

-- A11 — un simple membre appelle l'API de modération
do $$ declare u uuid := public.t_user(5); ok boolean := false; tid bigint; begin
  select id into tid from public.threats where value = 'vrai-arnaque.example.sn';
  perform public.t_login(u);
  begin perform public.admin_set_threat(tid, 'rejete', 'x'); ok := true; exception when others then ok := false; end;
  perform public.t_logout();
  perform public.t_rec('attack', 'A11', 'Un membre ordinaire modifie le statut d''une menace', ok, 'appel ' || (case when ok then 'accepté' else 'refusé' end));
end $$;

-- A12 — réinstallation légitime après 1 h : l'utilisateur garde l'accès mais repart à zéro en confiance
do $$ declare a record; b uuid := public.t_user(0); ok boolean := false; trusted boolean := null; has_fn boolean; begin
  select * into a from public.t_mature();
  if exists (select 1 from information_schema.columns where table_name = 'devices' and column_name = 'bound_at') then
    update public.devices set bound_at = now() - interval '2 hours' where device_hash = a.hash;
  end if;
  begin perform public.t_ping(b, a.hash); ok := true; exception when others then ok := false; end;
  has_fn := to_regproc('public.cfc_device_trusted') is not null;
  if has_fn then trusted := public.cfc_device_trusted(a.hash); end if;
  perform public.t_rec('legit', 'A12', 'Réinstallation (nouveau compte, même téléphone) acceptée', ok, 'confiance après reprise = ' || coalesce(trusted::text, 'sans objet (ancien système)'));
end $$;

-- A13 — usage normal : ping, détection d'un téléphone mûr, calcul d'état
do $$ declare r record; n int; s jsonb; begin
  select * into r from public.t_mature();
  s := public.t_ping(r.uid, r.hash);
  n := public.t_detect(r.uid, r.hash, '[{"kind":"app","value":"com.fake.wave.clone","level":"danger"},{"kind":"domain","value":"faux-wave-normal.example.sn","level":"warn"}]');
  perform public.t_rec('legit', 'A13', 'Téléphone normal : ping + 2 détections acceptées', n = 2 and s ? 'full', n || ' détection(s) acceptée(s), état renvoyé=' || (s ? 'full'));
end $$;

-- A14 — 3 vrais téléphones mûrs détectent le même faux site : suspect (avertissement) mais pas bloqué
do $$ declare r record; i int; st text; begin
  for i in 1..3 loop
    select * into r from public.t_mature();
    perform public.t_detect(r.uid, r.hash, '[{"kind":"domain","value":"vrai-faux-lien.example.sn","level":"danger"}]');
  end loop;
  st := public.t_status('domain', 'vrai-faux-lien.example.sn');
  perform public.t_rec('legit', 'A14', '3 vrais téléphones anciens détectent le même faux lien → suspect (avertissement)', st = 'suspect', 'statut = ' || st);
end $$;

-- A15 — confirmation par un modérateur (seule voie vers le blocage)
do $$ declare m uuid := public.t_moderator(); tid bigint; st text; ok boolean := false; cb uuid; begin
  select id into tid from public.threats where kind = 'domain' and value = 'vrai-faux-lien.example.sn';
  perform public.t_login(m);
  begin perform public.admin_set_threat(tid, 'confirme', 'vérifié par CFC'); ok := true; exception when others then ok := false; end;
  perform public.t_logout();
  st := public.t_status('domain', 'vrai-faux-lien.example.sn');
  perform public.t_rec('legit', 'A15', 'Un modérateur peut confirmer une vraie menace', ok and st = 'confirme', 'statut = ' || st);
end $$;

-- A17 — fonctions internes inaccessibles aux utilisateurs
do $$ declare u uuid := public.t_user(5); f text; got text := ''; begin
  perform public.t_login(u);
  foreach f in array array['select public.cfc_device_trusted(''x'')', 'select public.cfc_is_protected(''domain'',''wave.com'')',
                           'select public.cfc_domain_is_generic(''com.sn'')', 'select public.cfc_recount(1)', 'select public.cfc_user_trusted(auth.uid())'] loop
    begin execute f; got := got || f || ' ; '; exception when others then null; end;
  end loop;
  perform public.t_logout();
  perform public.t_rec('attack', 'A17', 'Un membre appelle directement les fonctions internes de confiance', got <> '', coalesce(nullif(got, ''), 'toutes refusées'));
end $$;

-- A18 — lookup public toujours disponible (anonyme)
do $$ declare ok boolean := false; begin
  execute 'set role anon';
  begin perform * from public.lookup('domain', 'vrai-faux-lien.example.sn'); ok := true; exception when others then ok := false; end;
  execute 'reset role';
  perform public.t_rec('legit', 'A18', 'Vérification d''un site (lookup) disponible pour tous', ok, case when ok then 'ok' else 'refusée' end);
end $$;

-- A16 — la liste blanche rejette automatiquement les menaces correspondantes
do $$ declare m uuid; st text; begin
  perform public.t_user(1);
  insert into public.threats (kind, value_hash, display, value, category, status, source)
    values ('domain', public.t_hash('allow-me.example.sn'), 'allow-me.example.sn', 'allow-me.example.sn', 'faux_lien', 'suspect', 'auto');
  insert into public.allowlist (kind, value, note) values ('domain', 'allow-me.example.sn', 'test');
  st := public.t_status('domain', 'allow-me.example.sn');
  perform public.t_rec('feature', 'A16', 'Ajouter un domaine à la liste blanche rejette la menace déjà présente', st = 'rejete', 'statut = ' || st);
end $$;

select kind, id, succeeded, title, detail from public.t_results order by kind, id;
