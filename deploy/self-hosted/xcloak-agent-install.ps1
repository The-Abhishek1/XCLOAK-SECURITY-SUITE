#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Installs, enrolls, and starts the Xcloak Windows desktop agent as a persistent SYSTEM scheduled task.
.EXAMPLE
  .\xcloak-agent-install.ps1 -ServerUrl https://soc.example.com -InstallToken <64-hex-token> -Mode active
.EXAMPLE
  .\xcloak-agent-install.ps1 -ServerUrl https://soc.example.com -InstallToken <64-hex-token> -CaCertPath C:\ca.crt
.EXAMPLE
  .\xcloak-agent-install.ps1 -Uninstall
#>
param(
  [string]$ServerUrl = '',

  [string]$InstallToken = '',

  [ValidateSet('active', 'monitor-only')]
  [string]$Mode = 'active',

  [string]$CaCertPath = '',

  [string]$DownloadBase = 'https://github.com/The-Abhishek1/XCLOAK-SECURITY-SUITE/releases/latest/download',

  [string]$InstallDir = 'C:\Program Files\XcloakAgent',

  [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
$TaskName = 'XcloakSecurityAgent'
# Pinned Ed25519 release signing public key (matches release-signing.pub)
$ReleaseSigningPublicKey = 'w1NeO95MlptoW6eCHteySWZ755_nMb6EEk2c_jAEO5s'
# The agent loads only this privileged path (or XCLOAK_ENV_FILE). It no longer
# reads a working-directory .env, so the scheduled task must write here.
$ConfigDir = Join-Path $env:ProgramData 'XCloak'
$PrivilegedEnvPath = Join-Path $ConfigDir 'agent.env'

if ($Uninstall) {
  foreach ($name in @($TaskName, 'XCloakSecurityAgent')) {
    if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {
      Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
      Unregister-ScheduledTask -TaskName $name -Confirm:$false
    }
  }
  Get-Process -Name 'xcloak-agent-windows-*' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
  Start-Sleep -Seconds 1
  if (Test-Path $InstallDir) {
    Remove-Item -Recurse -Force $InstallDir
  }
  if (Test-Path $PrivilegedEnvPath) {
    Remove-Item -Force $PrivilegedEnvPath
  }
  Write-Host 'Xcloak Windows agent removed.'
  exit 0
}

if ([string]::IsNullOrWhiteSpace($ServerUrl)) {
  $ServerUrl = Read-Host 'Xcloak server URL (e.g. https://soc.example.com)'
}
$ServerUrl = $ServerUrl.TrimEnd('/')
if ($ServerUrl -notmatch '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$') {
  throw 'ServerUrl must be an HTTPS URL (e.g. https://soc.example.com).'
}

$TokenFile = Join-Path $InstallDir 'xcloak-agent-desktop\token'
if (-not (Test-Path $TokenFile)) {
  if ([string]::IsNullOrWhiteSpace($InstallToken) -and -not [string]::IsNullOrWhiteSpace($env:XCLOAK_INSTALL_TOKEN)) {
    $InstallToken = $env:XCLOAK_INSTALL_TOKEN
  }
  if ([string]::IsNullOrWhiteSpace($InstallToken)) {
    $sec = Read-Host 'One-time enrollment token (64-char hex)' -AsSecureString
    $InstallToken = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
      [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    )
  }
  $InstallToken = $InstallToken.Trim()
  if ($InstallToken -notmatch '^[0-9a-fA-F]{64}$') {
    throw 'InstallToken must be a 64-character hex desktop install token from Agents -> Enroll Agent.'
  }
}

Write-Host "Checking connectivity to $ServerUrl/api/health ..."
if ([string]::IsNullOrWhiteSpace($CaCertPath)) {
  Invoke-RestMethod -Uri "$ServerUrl/api/health" -TimeoutSec 15 | Out-Null
} elseif (-not (Test-Path $CaCertPath)) {
  throw "CA certificate file not found: $CaCertPath"
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
# Lock down install directory ACLs BEFORE writing any binaries or .env secrets (LOW-10)
icacls $InstallDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)(F)" "Administrators:(OI)(CI)(F)" | Out-Null
if ($LASTEXITCODE -ne 0) {
  throw "Failed to restrict directory ACLs on $InstallDir."
}

# Detect native OS CPU architecture (handles PowerShell 5.1, PowerShell 7, and WOW64 on ARM64)
$osArch = ''
try {
  $osArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToUpperInvariant()
} catch {
  $osArch = ($env:PROCESSOR_ARCHITEW6432, $env:PROCESSOR_ARCHITECTURE | Where-Object { $_ } | Select-Object -First 1).ToUpperInvariant()
}
switch ($osArch) {
  'ARM64' { $AssetName = 'xcloak-agent-windows-arm64.exe' }
  'X64'   { $AssetName = 'xcloak-agent-windows-amd64.exe' }
  'AMD64' { $AssetName = 'xcloak-agent-windows-amd64.exe' }
  default { throw "Unsupported Windows architecture: $osArch (supported: amd64, arm64)." }
}

$ExePath = Join-Path $InstallDir $AssetName
$TmpExe  = Join-Path $InstallDir "$AssetName.new"
$EnvPath = $PrivilegedEnvPath
$LegacyEnvPath = Join-Path $InstallDir '.env'

Write-Host "Downloading $AssetName ..."
Invoke-WebRequest -Uri "$DownloadBase/$AssetName" -OutFile $TmpExe -UseBasicParsing

# Verify SHA-256 checksum against published SHA256SUMS.txt (fail closed)
try {
  $sumsText = (Invoke-WebRequest -Uri "$DownloadBase/SHA256SUMS.txt" -UseBasicParsing -TimeoutSec 15).Content
  if ($sumsText -is [byte[]]) {
    $sumsText = [System.Text.Encoding]::UTF8.GetString($sumsText)
  }
  $escapedAsset = [regex]::Escape($AssetName)
  $expectedLine = ($sumsText -split "`r?`n") | Where-Object { $_ -match "^[0-9a-fA-F]{64}\s+\*?$escapedAsset\s*$" } | Select-Object -First 1
  if (-not $expectedLine) {
    throw "SHA256SUMS.txt does not contain a valid SHA-256 entry for $AssetName."
  }
  $expectedHash = ($expectedLine.Trim() -split '\s+')[0].ToLowerInvariant()
  $sha256Alg = [System.Security.Cryptography.SHA256]::Create()
  try {
    $fileStream = [System.IO.File]::OpenRead($TmpExe)
    try {
      $actualHash = ([System.BitConverter]::ToString($sha256Alg.ComputeHash($fileStream))).Replace('-', '').ToLowerInvariant()
    } finally {
      $fileStream.Dispose()
    }
  } finally {
    $sha256Alg.Dispose()
  }
  if ($actualHash -ne $expectedHash) {
    throw "SHA-256 checksum mismatch for $AssetName (expected $expectedHash, got $actualHash)."
  }
  Write-Host 'SHA-256 checksum verified.'
} catch {
  Remove-Item -Force -ErrorAction SilentlyContinue $TmpExe
  throw "Failed to verify SHA-256 checksum for ${AssetName}: $($_.Exception.Message)"
}

# Verify Authenticode signature if present (fail closed on tampered/untrusted signatures).
# Load the inbox Microsoft.PowerShell.Security module from $PSHOME. GitHub's
# pwsh parent process can prepend PowerShell 7 module paths, which makes
# Windows PowerShell find Get-AuthenticodeSignature and then fail to load it.
$securityModule = Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1'
if (Test-Path -LiteralPath $securityModule) {
  Import-Module -Name $securityModule -ErrorAction Stop
} else {
  Import-Module -Name Microsoft.PowerShell.Security -ErrorAction Stop
}
$authSig = Get-AuthenticodeSignature -FilePath $TmpExe
if ($authSig.Status -eq 'Valid') {
  Write-Host "Authenticode signature verified ($($authSig.SignerCertificate.Subject))."
} elseif ($authSig.Status -ne 'NotSigned') {
  Remove-Item -Force -ErrorAction SilentlyContinue $TmpExe
  throw "Authenticode signature verification failed for ${AssetName}: $($authSig.Status) ($($authSig.StatusMessage))."
}

# Verify detached Ed25519 signature over SHA-256 digest when OpenSSL 3 is available (fail closed on mismatch)
$opensslCmd = Get-Command openssl -ErrorAction SilentlyContinue
if ($opensslCmd) {
  $osslVersion = (& $opensslCmd.Source version 2>$null) -join ' '
  if ($osslVersion -match '^OpenSSL 3') {
    $TmpSig    = Join-Path $InstallDir "$AssetName.sig"
    $TmpSigBin = Join-Path $InstallDir "$AssetName.sig.bin"
    $TmpPubDer = Join-Path $InstallDir "$AssetName.pub.der"
    $TmpDigest = Join-Path $InstallDir "$AssetName.sha256.bin"
    try {
      Invoke-WebRequest -Uri "$DownloadBase/$AssetName.sig" -OutFile $TmpSig -UseBasicParsing -TimeoutSec 15
      $sigB64Url = (Get-Content -Raw -Path $TmpSig).Trim()
      if ($sigB64Url -notmatch '^[A-Za-z0-9_-]{86}$') {
        throw "Invalid Ed25519 signature format in $AssetName.sig."
      }
      $sigB64 = $sigB64Url.Replace('-', '+').Replace('_', '/') + '=='
      [System.IO.File]::WriteAllBytes($TmpSigBin, [System.Convert]::FromBase64String($sigB64))

      $pubB64 = $ReleaseSigningPublicKey.Replace('-', '+').Replace('_', '/') + '='
      $derPrefix = [byte[]](0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00)
      $pubRaw = [System.Convert]::FromBase64String($pubB64)
      $pubDer = New-Object byte[] ($derPrefix.Length + $pubRaw.Length)
      [System.Array]::Copy($derPrefix, 0, $pubDer, 0, $derPrefix.Length)
      [System.Array]::Copy($pubRaw, 0, $pubDer, $derPrefix.Length, $pubRaw.Length)
      [System.IO.File]::WriteAllBytes($TmpPubDer, $pubDer)

      $sha256 = [System.Security.Cryptography.SHA256]::Create()
      try {
        $fs = [System.IO.File]::OpenRead($TmpExe)
        try {
          [System.IO.File]::WriteAllBytes($TmpDigest, $sha256.ComputeHash($fs))
        } finally {
          $fs.Dispose()
        }
      } finally {
        $sha256.Dispose()
      }

      & $opensslCmd.Source pkeyutl -verify -pubin -keyform DER -inkey $TmpPubDer -rawin -in $TmpDigest -sigfile $TmpSigBin | Out-Null
      if ($LASTEXITCODE -ne 0) {
        throw "Ed25519 signature mismatch for $AssetName."
      }
      Write-Host 'Ed25519 release signature verified.'
    } catch {
      Remove-Item -Force -ErrorAction SilentlyContinue $TmpExe
      throw "Ed25519 signature verification failed for ${AssetName}: $($_.Exception.Message)"
    } finally {
      Remove-Item -Force -ErrorAction SilentlyContinue $TmpSig, $TmpSigBin, $TmpPubDer, $TmpDigest
    }
  }
}

$SavedCaPath = ''
if (-not [string]::IsNullOrWhiteSpace($CaCertPath)) {
  $SavedCaPath = Join-Path $InstallDir 'ca.crt'
  Copy-Item -Path $CaCertPath -Destination $SavedCaPath -Force
}

$MonitorOnly = if ($Mode -eq 'monitor-only') { 'true' } else { 'false' }

function Write-AgentEnv {
  param([string]$OneTimeToken)
  New-Item -ItemType Directory -Force -Path $ConfigDir | Out-Null
  icacls $ConfigDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)(F)" "Administrators:(OI)(CI)(F)" | Out-Null
  if ($LASTEXITCODE -ne 0) {
    throw "Failed to restrict directory ACLs on $ConfigDir."
  }
  $lines = @(
    "SERVER_URL=$ServerUrl"
    "XCLOAK_MONITOR_ONLY=$MonitorOnly"
    "XDG_CONFIG_HOME=$InstallDir"
  )
  if (-not [string]::IsNullOrWhiteSpace($SavedCaPath)) {
    $lines += "XCLOAK_CA_CERT_PATH=$SavedCaPath"
  }
  if (-not [string]::IsNullOrWhiteSpace($OneTimeToken)) {
    $lines += "XCLOAK_INSTALL_TOKEN=$OneTimeToken"
  }
  $lines | Set-Content -Path $EnvPath -Encoding ASCII
  icacls $EnvPath /inheritance:r /grant:r "SYSTEM:(R,W)" "Administrators:(F)" | Out-Null
  if (Test-Path $LegacyEnvPath) {
    Remove-Item -Force $LegacyEnvPath
  }
}

foreach ($name in @($TaskName, 'XCloakSecurityAgent')) {
  if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $name -Confirm:$false
  }
}
Get-Process -Name 'xcloak-agent-windows-*' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500

Move-Item -Path $TmpExe -Destination $ExePath -Force
Write-AgentEnv -OneTimeToken $InstallToken

$Action    = New-ScheduledTaskAction -Execute $ExePath -WorkingDirectory $InstallDir
$Trigger   = New-ScheduledTaskTrigger -AtStartup
$Principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$Settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Days 0)

Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings | Out-Null
Start-ScheduledTask -TaskName $TaskName

$enrolled = $false
for ($i = 0; $i -lt 20; $i++) {
  if ((Test-Path $TokenFile) -and ((Get-Item $TokenFile).Length -gt 0)) {
    $enrolled = $true
    break
  }
  Start-Sleep -Seconds 2
}

if (-not $enrolled) {
  throw "Enrollment could not be confirmed within 40 seconds. Check Task Scheduler ($TaskName) and server reachability."
}

# Scrub one-time install token from .env once agent has persisted its long-lived credential
Write-AgentEnv -OneTimeToken ''

Write-Host ''
Write-Host "Xcloak Windows agent enrolled and running ($Mode mode)."
Write-Host "  Task:      $TaskName (Task Scheduler)"
Write-Host "  Directory: $InstallDir"
Write-Host "  Remove:    .\xcloak-agent-install.ps1 -Uninstall"
