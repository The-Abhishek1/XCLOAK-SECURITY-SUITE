#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Installs and registers the XCloak Windows desktop agent as a persistent SYSTEM scheduled task.
.EXAMPLE
  .\xcloak-agent-install.ps1 -ServerUrl https://soc.example.com -InstallToken <64-hex-token> -Mode active
#>
param(
  [Parameter(Mandatory = $true)]
  [string]$ServerUrl,

  [Parameter(Mandatory = $true)]
  [string]$InstallToken,

  [ValidateSet('active', 'monitor-only')]
  [string]$Mode = 'active',

  [string]$DownloadBase = 'https://github.com/The-Abhishek1/XCLOAK-SECURITY-SUITE/releases/latest/download',

  [string]$InstallDir = 'C:\Program Files\XCloakAgent'
)

$ErrorActionPreference = 'Stop'
$ServerUrl = $ServerUrl.TrimEnd('/')
if ($InstallToken -notmatch '^[0-9a-fA-F]{64}$') {
  throw 'InstallToken must be a 64-character hex desktop install token from Deploy Agent.'
}

Write-Host "Checking connectivity to $ServerUrl/api/health ..."
Invoke-RestMethod -Uri "$ServerUrl/api/health" -TimeoutSec 15 | Out-Null

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$ExePath = Join-Path $InstallDir 'xcloak-agent-windows-amd64.exe'
$EnvPath = Join-Path $InstallDir '.env'

Write-Host "Downloading xcloak-agent-windows-amd64.exe ..."
Invoke-WebRequest -Uri "$DownloadBase/xcloak-agent-windows-amd64.exe" -OutFile $ExePath -UseBasicParsing

$MonitorOnly = if ($Mode -eq 'monitor-only') { 'true' } else { 'false' }
@(
  "SERVER_URL=$ServerUrl"
  "XCLOAK_INSTALL_TOKEN=$InstallToken"
  "XCLOAK_MONITOR_ONLY=$MonitorOnly"
) | Set-Content -Path $EnvPath -Encoding ASCII

# Restrict .env permissions to Administrators and SYSTEM only
icacls $EnvPath /inheritance:r /grant:r "SYSTEM:(R,W)" "Administrators:(F)" | Out-Null

$TaskName = 'XCloakSecurityAgent'
if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
  Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
  Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
}

$Action   = New-ScheduledTaskAction -Execute $ExePath -WorkingDirectory $InstallDir
$Trigger  = New-ScheduledTaskTrigger -AtStartup
$Principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Days 0)

Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings | Out-Null
Start-ScheduledTask -TaskName $TaskName

Start-Sleep -Seconds 5
# Remove one-time install token from .env once agent starts and persists its credential
@(
  "SERVER_URL=$ServerUrl"
  "XCLOAK_MONITOR_ONLY=$MonitorOnly"
) | Set-Content -Path $EnvPath -Encoding ASCII

Write-Host "XCloak Security Agent installed and started ($Mode mode). Verify enrollment in Agents."
