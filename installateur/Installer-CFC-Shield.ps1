# =====================================================================================
#  Installateur CFC-Shield (Windows) — CFC, Cissé Family Company
#  Installe CFC-Shield par câble USB et active toutes les protections en une fois.
#  Le téléphone doit avoir le « débogage USB » activé (voir LISEZMOI.txt).
# =====================================================================================
$ErrorActionPreference = 'Continue'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}
$PKG = 'sn.cfc.sunuguard'
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$SupabaseUrl = 'https://wdegjktpyhygoaadomdu.supabase.co'
$SupabaseKey = 'sb_publishable_AB1wxc-dKga_AvS939fMpA_kgvckTbi'
$Repo = 'serigneabdouabdou-maker/cfc-shield'

function Titre($t) { Write-Host ''; Write-Host "== $t" -ForegroundColor Cyan }
function Ok($t) { Write-Host "  [OK] $t" -ForegroundColor Green }
function Avert($t) { Write-Host "  [!] $t" -ForegroundColor Yellow }
function Arret($t) { Write-Host "  [X] $t" -ForegroundColor Red; Read-Host 'Appuyez sur Entrée pour fermer'; exit 1 }

Clear-Host
Write-Host '  CFC-Shield — Installation express CFC' -ForegroundColor Blue
Write-Host '  Cissé Family Company · +221 77 567 47 25'

# ---------------------------------------------------------------- 1. outil ADB
Titre 'Préparation de l''outil Android (ADB)'
$Adb = Join-Path $Here 'platform-tools\adb.exe'
if (-not (Test-Path $Adb)) {
  $cmd = Get-Command adb -ErrorAction SilentlyContinue
  if ($cmd) { $Adb = $cmd.Source }
  else {
    Write-Host '  Téléchargement des outils officiels Google (une seule fois)...'
    $zip = Join-Path $env:TEMP 'platform-tools.zip'
    try {
      Invoke-WebRequest 'https://dl.google.com/android/repository/platform-tools-latest-windows.zip' -OutFile $zip -UseBasicParsing
      Expand-Archive $zip -DestinationPath $Here -Force
      Remove-Item $zip -Force
    } catch { Arret 'Téléchargement impossible. Vérifiez la connexion Internet de l''ordinateur.' }
    $Adb = Join-Path $Here 'platform-tools\adb.exe'
  }
}
Ok 'Outil ADB prêt'

# ---------------------------------------------------------------- 2. APK
Titre 'Version de CFC-Shield à installer'
$Apk = Get-ChildItem $Here -Filter 'CFC-Shield*.apk' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if ($Apk) { $ApkPath = $Apk.FullName; Ok "Fichier trouvé : $($Apk.Name)" }
else {
  try {
    $cfg = Invoke-RestMethod "$SupabaseUrl/rest/v1/app_config?select=key,value&key=eq.stable_build" -Headers @{ apikey = $SupabaseKey }
    $build = [int]$cfg[0].value
    if ($build -le 0) { Arret 'Aucune version distribuée. Dans le tableau CFC, onglet Télécommande, appuyez sur « Distribuer ».' }
    $rel = Invoke-RestMethod "https://api.github.com/repos/$Repo/releases/tags/v$build" -Headers @{ 'User-Agent' = 'CFC-Installer' }
    $asset = $rel.assets | Where-Object { $_.name -like '*.apk' } | Select-Object -First 1
    $ApkPath = Join-Path $Here $asset.name
    Write-Host "  Téléchargement de la version n° $build..."
    Invoke-WebRequest $asset.browser_download_url -OutFile $ApkPath -UseBasicParsing
    Ok "Version n° $build téléchargée"
  } catch { Arret 'Impossible de récupérer la version officielle. Copiez le fichier CFC-Shield-xxx.apk dans ce dossier.' }
}

# ---------------------------------------------------------------- 3. téléphone
Titre 'Connexion du téléphone'
Write-Host '  Branchez le téléphone par câble USB. Sur le téléphone, acceptez « Autoriser le débogage USB ».'
& $Adb start-server | Out-Null
$t = 0
while ($true) {
  $state = (& $Adb get-state 2>$null)
  if ($state -eq 'device') { break }
  if ($t -eq 0) { Write-Host '  En attente du téléphone...' }
  Start-Sleep -Seconds 2; $t++
  if ($t -gt 90) { Arret 'Téléphone non détecté. Vérifiez le câble et le débogage USB (voir LISEZMOI.txt).' }
}
$model = (& $Adb shell getprop ro.product.model).Trim()
$brand = (& $Adb shell getprop ro.product.brand).Trim()
$sdk = [int](& $Adb shell getprop ro.build.version.sdk).Trim()
$rel = (& $Adb shell getprop ro.build.version.release).Trim()
Ok "Téléphone : $brand $model (Android $rel)"

# ---------------------------------------------------------------- 4. installation
Titre 'Installation de CFC-Shield'
$out = (& $Adb install -r -g "$ApkPath" 2>&1) -join ' '
if ($out -match 'INSTALL_FAILED_UPDATE_INCOMPATIBLE|signatures do not match') {
  Avert 'Une ancienne version de test (autre signature) est installée.'
  $r = Read-Host '  La désinstaller puis installer la version officielle ? (O/N)'
  if ($r -notmatch '^[oOyY]') { Arret 'Installation annulée.' }
  & $Adb uninstall $PKG | Out-Null
  $out = (& $Adb install -r -g "$ApkPath" 2>&1) -join ' '
}
if ($out -notmatch 'Success') { Arret "Échec de l'installation : $out" }
Ok 'CFC-Shield installé, autorisations de base accordées'

# ---------------------------------------------------------------- 5. activation
Titre 'Activation de toutes les protections'
function Sh($c) { & $Adb shell $c 2>&1 | Out-Null }

if ($sdk -ge 33) { Sh "appops set $PKG ACCESS_RESTRICTED_SETTINGS allow"; Ok 'Paramètres restreints débloqués' }

# Anti-intrusion (accessibilité)
$svc = "$PKG/$PKG.service.SunuAccessibilityService"
$cur = (& $Adb shell settings get secure enabled_accessibility_services).Trim()
if ($cur -eq 'null' -or $cur -eq '') { $new = $svc }
elseif ($cur -like "*$svc*") { $new = $cur }
else { $new = "$cur`:$svc" }
Sh "settings put secure enabled_accessibility_services '$new'"
Sh 'settings put secure accessibility_enabled 1'
Ok 'Anti-intrusion (accessibilité) activé'

# Détecteur de liens et alerte « code reçu sous contrôle » (lecteur de notifications)
Sh "cmd notification allow_listener $PKG/$PKG.service.LinkGuardService"
Ok 'Détecteur de liens activé'

# Boîte noire, pare-feu, mises à jour, fichiers
Sh "appops set $PKG GET_USAGE_STATS allow";          Ok 'Boîte noire activée'
Sh "appops set $PKG ACTIVATE_VPN allow";             Ok 'Pare-feu pré-autorisé'
Sh "appops set $PKG REQUEST_INSTALL_PACKAGES allow"; Ok 'Mises à jour CFC autorisées'
if ($sdk -ge 30) { Sh "appops set $PKG MANAGE_EXTERNAL_STORAGE allow"; Ok 'Bouclier APK (fichiers) activé' }

# Batterie : ne jamais endormir la protection
Sh "dumpsys deviceidle whitelist +$PKG"
Sh "cmd appops set $PKG RUN_ANY_IN_BACKGROUND allow"
Sh "cmd appops set $PKG RUN_IN_BACKGROUND allow"
Ok 'Protection exclue de l''économie de batterie'

# Filtre d'appels
if ($sdk -ge 29) {
  Sh "cmd role add-role-holder android.app.role.CALL_SCREENING $PKG"
  Ok 'Filtre d''appels activé'
  $r = Read-Host '  Faire de CFC-Shield l''appli Téléphone par défaut (anti-écoute, identification) ? (O/N)'
  if ($r -match '^[oOyY]') { Sh "cmd role add-role-holder android.app.role.DIALER $PKG"; Ok 'Appli Téléphone CFC par défaut' }
}

# Démarrage
Sh "am start -n $PKG/.MainActivity"
Ok 'CFC-Shield démarré'

# ---------------------------------------------------------------- 6. fin
Titre 'Sécurité du téléphone'
Write-Host '  Le débogage USB ne doit pas rester activé chez le client.'
$r = Read-Host '  Désactiver le débogage USB maintenant ? (O/N, recommandé : O)'
if ($r -notmatch '^[nN]') { Sh 'settings put global adb_enabled 0'; Ok 'Débogage USB désactivé' }
else { Avert 'Pensez à désactiver le débogage USB dans les options pour les développeurs.' }

Write-Host ''
Write-Host '  Installation terminée.' -ForegroundColor Green
Write-Host '  Sur le téléphone : ouvrez CFC-Shield, choisissez la région et, si besoin, activez la licence.'
Write-Host '  Sur Tecno / Infinix / itel : Phone Master > Démarrage auto > autoriser CFC-Shield.'
Read-Host 'Appuyez sur Entrée pour fermer'
