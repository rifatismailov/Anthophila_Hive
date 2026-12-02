<#
  Anthophila Hive -> DocScan PC: trust the Hive CA and take rules and lists from the Hive mirror.

  Run as administrator on a PC where DocScan is already installed (GPO startup script, SCCM, Wazuh, by hand):
    powershell -ExecutionPolicy Bypass -File hive-pc-setup.ps1
  deploy/install.sh writes a ready copy with every value filled in: /root/hive-install/<company>-pc-setup.ps1.
  This template in git has no values; pass them as parameters:
    powershell -ExecutionPolicy Bypass -File hive-pc-setup.ps1 -HiveUrl https://10.10.67.10 -Token <read token> `
      -RulesKey ed25519:... -ListsKey ed25519:... -CaFile hive-ca.crt [-Edition nocrit-black] [-Target pcs]

  What it does (idempotent, safe to run again):
    1. imports the Hive CA into LocalMachine\Root (DocScanUpdater runs as SYSTEM - the user store is not enough);
    2. updater.json: rules.mirror.url = <Hive>/mirror/<target>/<edition> with the read token as the password,
       lists.url = <Hive>/mirror/<target>/lists + lists.token, the organisation's keys (old keys are replaced),
       mode mirror (the program itself keeps coming from GitHub unless mirror.url is already set);
    3. checks that the PC can read the mirror, restarts DocScanUpdater.
  The CA certificate is public (no secret in it); the read token is - keep the filled-in copy where only
  computers / admins read it (GPO: the domain computers' share, not a public folder).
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
  [switch]$NoRestart
)
$ErrorActionPreference = 'Stop'

# the Hive CA (install.sh puts it here; empty in the git template - then -CaFile)
$CaPem = @'
__CA_PEM__
'@

function Fail($m) { Write-Host "ERROR: $m" -ForegroundColor Red; exit 1 }
function Ok($m)   { Write-Host "OK  $m" -ForegroundColor Green }

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Fail 'run as administrator'
}
foreach ($p in 'HiveUrl', 'Token', 'RulesKey', 'ListsKey') {
  $v = (Get-Variable $p).Value
  if (-not $v -or $v -like '__*__') { Fail "-$p is not set" }
}
$HiveUrl = $HiveUrl.TrimEnd('/')
if ($HiveUrl -notmatch '^https://[^/@]+$') { Fail "-HiveUrl: https://<server>[:port], got $HiveUrl" }
if ($Token -notmatch '^[A-Za-z0-9._~-]+$') { Fail '-Token: letters, digits and . _ ~ - only' }
foreach ($k in $RulesKey, $ListsKey) { if ($k -notmatch '^ed25519:[A-Za-z0-9+/]{43}=$') { Fail "not an ed25519 key: $k" } }
if ($Edition -notmatch '^[a-z0-9-]+$' -or $Target -notmatch '^[A-Za-z0-9._-]+$') { Fail '-Edition / -Target' }

# 1. CA -> LocalMachine\Root
if ($CaFile) { $CaPem = Get-Content -Raw $CaFile }
if ($CaPem -notmatch '-----BEGIN CERTIFICATE-----') { Fail 'no CA certificate: pass -CaFile hive-ca.crt' }
$b64 = ($CaPem -replace '-----(BEGIN|END) CERTIFICATE-----', '' -replace '\s', '')
$ca = New-Object Security.Cryptography.X509Certificates.X509Certificate2 (, [Convert]::FromBase64String($b64))
if ($ca.Subject -notlike '*Anthophila Hive CA*') { Write-Host "note: CA subject is $($ca.Subject)" }
if (Test-Path "Cert:\LocalMachine\Root\$($ca.Thumbprint)") {
  Ok "CA already trusted: $($ca.Subject) ($($ca.Thumbprint))"
} else {
  $tmp = Join-Path $env:TEMP "hive-ca-$($ca.Thumbprint).cer"
  [IO.File]::WriteAllBytes($tmp, $ca.RawData)
  Import-Certificate -FilePath $tmp -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
  Remove-Item $tmp -Force
  Ok "CA imported into LocalMachine\Root: $($ca.Subject) ($($ca.Thumbprint)), valid to $($ca.NotAfter.ToString('yyyy-MM-dd'))"
}

# 2. the PC can read the mirror (TLS with the CA above + the token)
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$rulesBase = "$HiveUrl/mirror/$Target/$Edition"
$listsBase = "$HiveUrl/mirror/$Target/lists"
$hdr = @{ Authorization = "token $Token" }
foreach ($u in "$rulesBase/rules-manifest.json", "$listsBase/blacklist.json.sig") {
  try {
    $r = Invoke-WebRequest -Uri $u -Headers $hdr -UseBasicParsing -Method Head -TimeoutSec 30
    Ok "mirror: $u ($($r.StatusCode))"
  } catch {
    $code = $null; if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
    switch ($code) {
      401     { Fail "mirror: wrong token ($u)" }
      404     { Write-Host "WARN mirror: $u not published yet (Hive: Releases -> Publish to $Target; Lists -> Publish)" -ForegroundColor Yellow }
      429     { Fail 'mirror: too many wrong tokens from this PC - wait 10 minutes' }
      default { Fail "mirror: $u - $($_.Exception.Message) (firewall: TCP 443 to the Hive server?)" }
    }
  }
}

# 3. updater.json
$cfgPath = Join-Path $DataDir 'update\updater.json'
if (-not (Test-Path (Join-Path $DataDir 'update'))) { Fail "$DataDir\update not found - install DocScan first" }
$cfg = [ordered]@{}
if (Test-Path $cfgPath) {
  Copy-Item $cfgPath "$cfgPath.bak" -Force
  $txt = [IO.File]::ReadAllText($cfgPath).TrimStart([char]0xFEFF)
  if ($txt.Trim()) {
    $o = $txt | ConvertFrom-Json
    foreach ($p in $o.PSObject.Properties) { $cfg[$p.Name] = $p.Value }
  }
}
function Section($name) {
  $h = [ordered]@{}
  if ($cfg.Contains($name) -and $cfg[$name]) { foreach ($p in $cfg[$name].PSObject.Properties) { $h[$p.Name] = $p.Value } }
  return $h
}
$mirror = Section 'mirror'
if ($cfg['mode'] -ne 'mirror' -or -not $mirror['url']) {
  # mode mirror is needed for rules from a mirror; the program itself keeps coming from its GitHub releases
  $mirror['url'] = 'https://github.com/rifatismailov/yara-docscan/releases/latest/download'
}
$cfg['mode'] = 'mirror'
if (-not $cfg['check_every_hours']) { $cfg['check_every_hours'] = 6 }
$cfg['mirror'] = $mirror

$rules = Section 'rules'
$rules['off'] = $false
$rules['mirror'] = [ordered]@{ url = ($rulesBase -replace '^https://', "https://pc:$Token@") }
$cfg['rules'] = $rules

$lists = Section 'lists'
$lists['url'] = $listsBase
$lists['token'] = $Token
$lists['public_keys'] = @($ListsKey)
if (-not $lists['check_every_hours']) { $lists['check_every_hours'] = 24 }
$cfg['lists'] = $lists
$cfg['extra_public_keys'] = @($RulesKey)

$json = $cfg | ConvertTo-Json -Depth 6
[IO.File]::WriteAllText($cfgPath, $json, (New-Object Text.UTF8Encoding $false))
Ok "updater.json: rules <- $rulesBase, lists <- $listsBase (previous copy: updater.json.bak)"

# 4. restart
if (-not $NoRestart) {
  Restart-Service DocScanUpdater
  Ok 'DocScanUpdater restarted - result in a minute: DocScan -> Updates, or'
  Write-Host "    Get-Content $DataDir\results\docscan-updates.json -Tail 3"
}
