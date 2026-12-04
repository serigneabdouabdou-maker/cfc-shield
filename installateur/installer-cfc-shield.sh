#!/usr/bin/env bash
# =====================================================================================
#  Installateur CFC-Shield (Linux / Mac) — CFC, Cissé Family Company
#  Installe CFC-Shield par câble USB et active toutes les protections en une fois.
# =====================================================================================
set -u
PKG=sn.cfc.sunuguard
HERE="$(cd "$(dirname "$0")" && pwd)"
SUPABASE_URL=https://wdegjktpyhygoaadomdu.supabase.co
SUPABASE_KEY=sb_publishable_AB1wxc-dKga_AvS939fMpA_kgvckTbi
REPO=serigneabdouabdou-maker/cfc-shield

titre() { printf '\n\033[36m== %s\033[0m\n' "$1"; }
ok() { printf '  \033[32m[OK]\033[0m %s\n' "$1"; }
avert() { printf '  \033[33m[!]\033[0m %s\n' "$1"; }
stop() { printf '  \033[31m[X]\033[0m %s\n' "$1"; exit 1; }

echo "  CFC-Shield — Installation express CFC"
echo "  Cissé Family Company · +221 77 567 47 25"

titre "Préparation de l'outil Android (ADB)"
ADB="$HERE/platform-tools/adb"
if [ ! -x "$ADB" ]; then
  if command -v adb >/dev/null; then ADB=$(command -v adb)
  else
    case "$(uname)" in Darwin) OS=darwin ;; *) OS=linux ;; esac
    echo "  Téléchargement des outils officiels Google (une seule fois)..."
    curl -fsSL -o /tmp/pt.zip "https://dl.google.com/android/repository/platform-tools-latest-$OS.zip" || stop "Téléchargement impossible."
    unzip -oq /tmp/pt.zip -d "$HERE" && rm -f /tmp/pt.zip
    ADB="$HERE/platform-tools/adb"
  fi
fi
ok "Outil ADB prêt"

titre "Version de CFC-Shield à installer"
APK=$(ls -t "$HERE"/CFC-Shield*.apk 2>/dev/null | head -1)
if [ -n "$APK" ]; then ok "Fichier trouvé : $(basename "$APK")"
else
  BUILD=$(curl -fsS "$SUPABASE_URL/rest/v1/app_config?select=value&key=eq.stable_build" -H "apikey: $SUPABASE_KEY" | sed -E 's/.*"value":"([0-9]+)".*/\1/')
  [ -z "$BUILD" ] || [ "$BUILD" = "0" ] && stop "Aucune version distribuée (tableau CFC > Télécommande > Distribuer)."
  URL=$(curl -fsS -H 'User-Agent: CFC-Installer' "https://api.github.com/repos/$REPO/releases/tags/v$BUILD" | grep -o '"browser_download_url": *"[^"]*\.apk"' | head -1 | sed -E 's/.*"(https[^"]+)"/\1/')
  APK="$HERE/CFC-Shield-$BUILD.apk"
  curl -fsSL -o "$APK" "$URL" || stop "Téléchargement de la version n° $BUILD impossible."
  ok "Version n° $BUILD téléchargée"
fi

titre "Connexion du téléphone"
echo "  Branchez le téléphone par câble USB et acceptez « Autoriser le débogage USB »."
"$ADB" start-server >/dev/null 2>&1
"$ADB" wait-for-device
sh() { "$ADB" shell "$@" >/dev/null 2>&1; }
SDK=$("$ADB" shell getprop ro.build.version.sdk | tr -d '\r')
ok "Téléphone : $("$ADB" shell getprop ro.product.brand | tr -d '\r') $("$ADB" shell getprop ro.product.model | tr -d '\r') (Android $("$ADB" shell getprop ro.build.version.release | tr -d '\r'))"

titre "Installation de CFC-Shield"
OUT=$("$ADB" install -r -g "$APK" 2>&1)
if echo "$OUT" | grep -qE 'UPDATE_INCOMPATIBLE|signatures do not match'; then
  avert "Une ancienne version de test (autre signature) est installée."
  read -r -p "  La désinstaller puis installer la version officielle ? (O/N) " R
  case "$R" in [oOyY]*) "$ADB" uninstall $PKG >/dev/null; OUT=$("$ADB" install -r -g "$APK" 2>&1) ;; *) stop "Installation annulée." ;; esac
fi
echo "$OUT" | grep -q Success || stop "Échec de l'installation : $OUT"
ok "CFC-Shield installé, autorisations de base accordées"

titre "Activation de toutes les protections"
[ "$SDK" -ge 33 ] && sh appops set $PKG ACCESS_RESTRICTED_SETTINGS allow && ok "Paramètres restreints débloqués"
SVC="$PKG/$PKG.service.SunuAccessibilityService"
CUR=$("$ADB" shell settings get secure enabled_accessibility_services | tr -d '\r')
case "$CUR" in ""|null) NEW="$SVC" ;; *"$SVC"*) NEW="$CUR" ;; *) NEW="$CUR:$SVC" ;; esac
sh settings put secure enabled_accessibility_services "'$NEW'"
sh settings put secure accessibility_enabled 1;                 ok "Anti-intrusion (accessibilité) activé"
sh cmd notification allow_listener $PKG/$PKG.service.LinkGuardService; ok "Détecteur de liens activé"
sh appops set $PKG GET_USAGE_STATS allow;                       ok "Boîte noire activée"
sh appops set $PKG ACTIVATE_VPN allow;                          ok "Pare-feu pré-autorisé"
sh appops set $PKG REQUEST_INSTALL_PACKAGES allow;              ok "Mises à jour CFC autorisées"
[ "$SDK" -ge 30 ] && sh appops set $PKG MANAGE_EXTERNAL_STORAGE allow && ok "Bouclier APK (fichiers) activé"
sh dumpsys deviceidle whitelist +$PKG
sh cmd appops set $PKG RUN_ANY_IN_BACKGROUND allow
sh cmd appops set $PKG RUN_IN_BACKGROUND allow;                 ok "Protection exclue de l'économie de batterie"
if [ "$SDK" -ge 29 ]; then
  sh cmd role add-role-holder android.app.role.CALL_SCREENING $PKG; ok "Filtre d'appels activé"
  read -r -p "  Faire de CFC-Shield l'appli Téléphone par défaut ? (O/N) " R
  case "$R" in [oOyY]*) sh cmd role add-role-holder android.app.role.DIALER $PKG; ok "Appli Téléphone CFC par défaut" ;; esac
fi
sh am start -n $PKG/.MainActivity; ok "CFC-Shield démarré"

titre "Sécurité du téléphone"
read -r -p "  Désactiver le débogage USB maintenant ? (O/N, recommandé : O) " R
case "$R" in [nN]*) avert "Pensez à désactiver le débogage USB." ;; *) sh settings put global adb_enabled 0; ok "Débogage USB désactivé" ;; esac
printf '\n  \033[32mInstallation terminée.\033[0m Ouvrez CFC-Shield sur le téléphone : région, puis licence si besoin.\n'
echo "  Tecno / Infinix / itel : Phone Master > Démarrage auto > autoriser CFC-Shield."
