#!/usr/bin/env bash
# Banc d'essai ISOLÉ (PostgreSQL local jetable). Ne se connecte à aucun serveur distant, ne touche pas la production.
# Usage : bash supabase/tests/local/run.sh   (en root : lance PostgreSQL sous l'utilisateur « postgres »)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; MIG="$HERE/../../migrations"
BIN=$(ls -d /usr/lib/postgresql/*/bin | tail -1); PORT=54329; DATA=/tmp/cfc_pgtest; OUT="${OUT:-/tmp/cfc_pgtest_out}"
RUN() { if [ "$(id -u)" = 0 ]; then runuser -u postgres -- "$@"; else "$@"; fi; }
rm -rf "$DATA" "$OUT"; mkdir -p "$OUT"; chmod 755 "$OUT"; [ "$(id -u)" = 0 ] && { mkdir -p "$DATA"; chown postgres "$DATA"; }
RUN "$BIN/initdb" -D "$DATA" -A trust >/dev/null
RUN "$BIN/pg_ctl" -D "$DATA" -o "-p $PORT -k /tmp -c listen_addresses=''" -l "$DATA/log" -w start >/dev/null
trap 'RUN "$BIN/pg_ctl" -D "$DATA" -m immediate stop >/dev/null 2>&1 || true' EXIT
P() { RUN "$BIN/psql" -h /tmp -p $PORT -X -q -v ON_ERROR_STOP=1 "$@"; }
P -d postgres -c "create database base" 
P -d base -f "$HERE/bootstrap.sql" >/dev/null
for f in 20261204171344_cfc_core_schema 20261204171558_cfc_set_pseudo 20261204175009_cfc_admin_api \
         20261204230220_cfc_devices_licences 20261204230240_cfc_fix_activate_licence 20261204230257_cfc_activate_licence_rate_limit \
         20261205072331_cfc_collective_detection; do
  P -d base -f "$MIG/$f.sql" >/dev/null
done
P -d base -f "$HERE/helpers.sql" >/dev/null
P -d base -f "$HERE/seed_poison.sql" >/dev/null
P -d postgres -c "create database avant template base" -c "create database apres template base"
# APRÈS = base + migration corrective
P -d apres -f "$MIG/20261205120000_cfc_collective_hardening.sql" > "$OUT/migration.log" 2>&1
for db in avant apres; do
  P -d $db -A -F ' | ' -f "$HERE/attacks.sql" > "$OUT/$db.txt" 2>&1 || true
done
# RETOUR ARRIÈRE : la migration + le rollback doivent s'appliquer sans erreur et laisser un système qui fonctionne
P -d postgres -c "create database retour template apres"
P -d retour -f "$HERE/../../rollback/20261205120000_rollback.sql" > "$OUT/rollback.log" 2>&1
P -d retour -A -t -c "select 'ping après rollback: ' || (public.t_ping(public.t_user(0), public.t_hash('rb')) ? 'full')" > "$OUT/rollback_check.txt" 2>&1 || true
echo "Résultats : $OUT/avant.txt  $OUT/apres.txt"
