-- Données « empoisonnées » comme celles qu'un abus aurait pu laisser en production (créées avant la migration).
insert into public.threats (kind, value_hash, display, value, category, status, source, reporters) values
  ('domain', public.t_hash('orange.com'),   'orange.com',   'orange.com',   'faux_lien', 'suspect', 'communaute', 3),
  ('domain', public.t_hash('github.io'),    'github.io',    'github.io',    'faux_lien', 'suspect', 'auto', 3),
  ('domain', public.t_hash('com.sn'),       'com.sn',       'com.sn',       'faux_lien', 'suspect', 'communaute', 3),
  ('domain', public.t_hash('poison-auto.example.sn'), 'poison-auto.example.sn', 'poison-auto.example.sn', 'faux_lien', 'suspect', 'auto', 3),
  ('domain', public.t_hash('vrai-arnaque.example.sn'), 'vrai-arnaque.example.sn', 'vrai-arnaque.example.sn', 'faux_lien', 'confirme', 'cfc', 9);
