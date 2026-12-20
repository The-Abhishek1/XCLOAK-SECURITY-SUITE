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
$EnvPath = Join-Path $InstallDir '.env'

Write-Host "Downloading $AssetName ..."
Invoke-WebRequest -Uri "$DownloadBase/$AssetName" -OutFile $TmpExe -UseBasicParsing

# Verify SHA-256 checksum against published SHA256SUMS.txt when available
try {
  $sumsText = (Invoke-WebRequest -Uri "$DownloadBase/SHA256SUMS.txt" -UseBasicParsing -TimeoutSec 15).Content
  $escapedAsset = [regex]::Escape($AssetName)
  $expectedLine = ($sumsText -split "`n") | Where-Object { $_ -match "$escapedAsset\s*$" } | Select-Object -First 1
  if ($expectedLine) {
    $expectedHash = ($expectedLine.Trim() -split '\s+')[0].ToLowerInvariant()
    $actualHash = (Get-FileHash -Path $TmpExe -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $expectedHash) {
      Remove-Item -Force $TmpExe
      throw "SHA-256 checksum mismatch for $AssetName (expected $expectedHash, got $actualHash)."
    }
    Write-Host 'SHA-256 checksum verified.'
  }
} catch {
  if ($_.Exception.Message -match 'checksum mismatch') { throw }
}

$SavedCaPath = ''
if (-not [string]::IsNullOrWhiteSpace($CaCertPath)) {
  $SavedCaPath = Join-Path $InstallDir 'ca.crt'
  Copy-Item -Path $CaCertPath -Destination $SavedCaPath -Force
}

$MonitorOnly = if ($Mode -eq 'monitor-only') { 'true' } else { 'false' }

function Write-AgentEnv {
  param([string]$OneTimeToken)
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
