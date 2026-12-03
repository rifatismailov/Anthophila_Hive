<#
  Anthophila Hive -> DocScan PC: install (or update) DocScan, trust the Hive CA, take rules and lists from Hive.

  Run as administrator (by hand, GPO startup script, SCCM, Wazuh):
    powershell -ExecutionPolicy Bypass -File hive-pc-setup.ps1 [-Token <read token>] [-Edition full] [-ConfigOnly]

  1. imports the Hive CA into LocalMachine\Root (DocScanUpdater runs as SYSTEM - the user store is not enough);
  2. checks that this PC reads the Hive mirror with the token;
  3. downloads DocScan-Install.ps1 from the GitHub release and runs it with -UpdateConfig (updater.json for Hive:
     rules <- <Hive>/mirror/<target>/<edition>, lists <- <Hive>/mirror/<target>/lists, the organisation's keys;
     the program itself keeps coming from GitHub). A new PC also gets -Rules (the yara-docscan-rules bundle from
     GitHub); DocScanUpdater then installs the newer Hive release. On a PC with DocScan the program is updated,
     the installed rules stay. -ConfigOnly: no installer, only updater.json;
  4. restarts DocScanUpdater.
  Safe to run again. The CA, address and public keys are public; the read token is a secret: not in git - pass
  -Token, set $env:HIVE_TOKEN or type it when asked. deploy/pc/make-pc-setup.sh writes a copy with the token inside
  (/root/hive-install/<company>-pc-setup.ps1) for GPO / SCCM - keep that copy where only computers / admins read it.
#>
[CmdletBinding()]
param(
  [string]$HiveUrl  = '__HIVE_URL__',
  [string]$Token    = '__TOKEN__',
  [string]$RulesKey = '__RULES_KEY__',
  [string]$ListsKey = '__LISTS_KEY__',
  [string]$Target   = 'pcs',
  [string]$Edition  = 'nocrit-black',
  [string]$CaFile   = '',
  [string]$DataDir  = "$env:ProgramData\DocScan",
  [string]$DocScanRepo = 'rifatismailov/yara-docscan',
  [string]$RulesRepo   = 'rifatismailov/yara-docscan-rules',
  [switch]$ConfigOnly,
  [switch]$DetectOnly
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# the Hive CA (public certificate)
$CaPem = @'
__CA_PEM__
'@

function Fail($m) { Write-Host "ERROR: $m" -ForegroundColor Red; exit 1 }
function Ok($m)   { Write-Host "OK  $m" -ForegroundColor Green }
function Step($m) { Write-Host "==> $m" -ForegroundColor Cyan }

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Fail 'run PowerShell as administrator'
}
if (-not $Token -or $Token -like '__*__') { $Token = $env:HIVE_TOKEN }
if (-not $Token) { $Token = (Read-Host 'Hive mirror read token').Trim() }
foreach ($p in 'HiveUrl', 'Token', 'RulesKey', 'ListsKey') {
  $v = (Get-Variable $p).Value
  if (-not $v -or $v -like '__*__') { Fail "-$p is not set" }
}
$HiveUrl = $HiveUrl.TrimEnd('/')
if ($HiveUrl -notmatch '^https://[^/@]+$') { Fail "-HiveUrl: https://<server>[:port], got $HiveUrl" }
if ($Token -notmatch '^[A-Za-z0-9._~-]+$') { Fail '-Token: letters, digits and . _ ~ - only' }
foreach ($k in $RulesKey, $ListsKey) { if ($k -notmatch '^ed25519:[A-Za-z0-9+/]{43}=$') { Fail "not an ed25519 key: $k" } }
if ($Edition -notmatch '^[a-z0-9-]+$' -or $Target -notmatch '^[A-Za-z0-9._-]+$') { Fail '-Edition / -Target' }
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

# 1. CA -> LocalMachine\Root
Step 'Hive CA'
if ($CaFile) { $CaPem = Get-Content -Raw $CaFile }
if ($CaPem -notmatch '-----BEGIN CERTIFICATE-----') { Fail 'no CA certificate: pass -CaFile hive-ca.crt' }
$b64 = ($CaPem -replace '-----(BEGIN|END) CERTIFICATE-----', '' -replace '\s', '')
$ca = New-Object Security.Cryptography.X509Certificates.X509Certificate2 (, [Convert]::FromBase64String($b64))
if (Test-Path "Cert:\LocalMachine\Root\$($ca.Thumbprint)") {
  Ok "already trusted: $($ca.Subject) ($($ca.Thumbprint))"
} else {
  $tmp = Join-Path $env:TEMP "hive-ca-$($ca.Thumbprint).cer"
  [IO.File]::WriteAllBytes($tmp, $ca.RawData)
  Import-Certificate -FilePath $tmp -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
  Remove-Item $tmp -Force
  Ok "imported into LocalMachine\Root: $($ca.Subject) ($($ca.Thumbprint)), valid to $($ca.NotAfter.ToString('yyyy-MM-dd'))"
}

# 2. the mirror answers with this token
Step "Hive mirror $HiveUrl"
$rulesBase = "$HiveUrl/mirror/$Target/$Edition"
$listsBase = "$HiveUrl/mirror/$Target/lists"
foreach ($u in "$rulesBase/rules-manifest.json", "$listsBase/whitelist.json.sig") {
  try {
    $r = Invoke-WebRequest -Uri $u -Headers @{ Authorization = "token $Token" } -UseBasicParsing -Method Head -TimeoutSec 30
    Ok "$u ($($r.StatusCode))"
  } catch {
    $code = $null; if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
    switch ($code) {
      401     { Fail "wrong token ($u)" }
      404     { Write-Host "WARN $u is not published yet (Hive: Releases -> Publish to $Target; Exceptions -> Publish)" -ForegroundColor Yellow }
      429     { Fail 'too many wrong tokens from this PC - wait 10 minutes' }
      default { Fail "$u - $($_.Exception.Message) (firewall: TCP 443 to the Hive server?)" }
    }
  }
}

# 3. updater.json for Hive
$cfg = [ordered]@{
  mode = 'mirror'; check_every_hours = 6
  github = @{ repo = $DocScanRepo }
  mirror = @{ url = "https://github.com/$DocScanRepo/releases/latest/download" }   # the program: GitHub releases
  marker = @{ file = "$DataDir\update\update.json" }; window = ''
  extra_public_keys = @($RulesKey)
  rules = [ordered]@{ off = $false; github = @{ repo = $RulesRepo }; mirror = @{ url = ($rulesBase -replace '^https://', "https://pc:$Token@") } }
  lists = [ordered]@{ url = $listsBase; check_every_hours = 24; public_keys = @($ListsKey); token = $Token }
}
$json = $cfg | ConvertTo-Json -Depth 6
$installed = [bool](Get-Service DocScanUpdater -ErrorAction SilentlyContinue)
$tmpCfg = Join-Path $env:TEMP ("hive-updater-" + [guid]::NewGuid().ToString('N') + '.json')
try {
  if ($ConfigOnly) {
    if (-not $installed) { Fail 'DocScan is not installed - run without -ConfigOnly' }
    Step 'updater.json'
    $cfgPath = Join-Path $DataDir 'update\updater.json'
    if (Test-Path $cfgPath) { Copy-Item $cfgPath "$cfgPath.bak" -Force }
    [IO.File]::WriteAllText($cfgPath, $json, (New-Object Text.UTF8Encoding $false))
    Ok "$cfgPath (previous: updater.json.bak)"
  } else {
    [IO.File]::WriteAllText($tmpCfg, $json, (New-Object Text.UTF8Encoding $false))
    $inst = Join-Path $env:TEMP 'DocScan-Install.ps1'
    Step "DocScan from https://github.com/$DocScanRepo/releases/latest"
    Invoke-WebRequest -UseBasicParsing "https://github.com/$DocScanRepo/releases/latest/download/DocScan-Install.ps1" -OutFile $inst
    $a = @('-ExecutionPolicy', 'Bypass', '-File', $inst, '-UpdateConfig', $tmpCfg)
    if (-not $installed) { $a += @('-Rules', "https://github.com/$RulesRepo/releases/latest/download/DocScan-rules-bundle.zip") }
    if ($DetectOnly) { $a += '-DetectOnly' }
    & powershell.exe @a
    if ($LASTEXITCODE -ne 0) { Fail "DocScan-Install.ps1 failed (exit $LASTEXITCODE)" }
    Ok ('DocScan ' + $(if ($installed) { 'updated' } else { 'installed' }) + ', updater.json for Hive')
  }
} finally {
  Remove-Item $tmpCfg -Force -ErrorAction SilentlyContinue   # the token is in it
}

# 4. restart the updater: rules and lists from Hive now
Step 'DocScanUpdater'
Restart-Service DocScanUpdater
Ok 'restarted - in a minute: DocScan web -> Updates, or'
Write-Host "    Get-Content $DataDir\results\docscan-updates.json -Tail 3"
