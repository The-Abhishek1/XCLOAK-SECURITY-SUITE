package agent

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

const windowsPostureScript = `
$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$r = @{}
$policy = @{}
try {
  $secure = Confirm-SecureBootUEFI
  if ($secure -is [bool]) { $r.secure_boot = $secure }
} catch {}
try {
  $tpm = Get-Tpm
  if ($tpm.TpmPresent -is [bool]) { $r.tpm_present = $tpm.TpmPresent }
} catch {}
try {
  $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
  $map = @{}
  foreach ($p in $profiles) { $map[[string]$p.Name] = [string]$p.Enabled }
  foreach ($name in @('Domain','Private','Public')) {
    if ($map[$name] -in @('True','False')) { $policy['firewall_' + $name.ToLowerInvariant()] = $map[$name] -eq 'True' }
  }
  $values = @($map.Domain, $map.Private, $map.Public)
  if ($values -contains 'False') { $r.firewall_profiles = $false }
  elseif (@($values | Where-Object { $_ -eq 'True' }).Count -eq 3) { $r.firewall_profiles = $true }
} catch {}
try {
  $vol = Get-BitLockerVolume -MountPoint $env:SystemDrive
  if ($vol.VolumeType -eq 'OperatingSystem') {
    $protection = [string]$vol.ProtectionStatus
    $volume = [string]$vol.VolumeStatus
    if ($volume -eq 'FullyEncrypted' -and $protection -eq 'On') { $r.system_disk_protected = $true }
    elseif ($protection -eq 'Off' -or $volume -in @('FullyDecrypted','EncryptionInProgress','DecryptionInProgress','EncryptionPaused','DecryptionPaused')) {
      $r.system_disk_protected = $false
    }
  }
} catch {}
try {
  $defender = Get-MpComputerStatus
  if ($defender.AntivirusEnabled -is [bool]) { $r.defender_antivirus = $defender.AntivirusEnabled }
  if ($defender.RealTimeProtectionEnabled -is [bool]) { $r.defender_realtime = $defender.RealTimeProtectionEnabled }
  if ($defender.IsTamperProtected -is [bool]) { $r.defender_tamper = $defender.IsTamperProtected }
} catch {}
try {
  $local = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
  if ($null -ne $local.EnableLUA -and $local.EnableLUA -in @(0,1)) { $policy.admin_approval_mode = $local.EnableLUA -eq 1 }
  if ($null -ne $local.DontDisplayLastUserName -and $local.DontDisplayLastUserName -in @(0,1)) { $policy.hide_last_user = $local.DontDisplayLastUserName -eq 1 }
} catch {}
try {
  $guest = @(Get-CimInstance -ClassName Win32_UserAccount -Filter "LocalAccount=TRUE AND SID LIKE 'S-1-5-21-%-501'" -OperationTimeoutSec 3)
  if ($guest.Count -eq 1 -and $guest[0].Disabled -is [bool]) { $policy.guest_disabled = $guest[0].Disabled }
} catch {}
try {
  $rdp = @(Get-CimInstance -Namespace 'root\cimv2\TerminalServices' -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-Tcp'" -OperationTimeoutSec 3)
  if ($rdp.Count -eq 1) {
    if ($null -ne $rdp[0].SecurityLayer -and $rdp[0].SecurityLayer -in @(0,1,2)) { $policy.rdp_security_layer = [int]$rdp[0].SecurityLayer }
    if ($null -ne $rdp[0].UserAuthenticationRequired -and $rdp[0].UserAuthenticationRequired -in @(0,1)) { $policy.rdp_nla_required = $rdp[0].UserAuthenticationRequired -eq 1 }
  }
} catch {}
$r.windows_policy = $policy
$r | ConvertTo-Json -Compress -Depth 3
`

func readDesktopPosture() desktopPosture {
	root := os.Getenv("SystemRoot")
	if !filepath.IsAbs(root) {
		return desktopPosture{}
	}
	powershell := filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	data, err := exec.CommandContext(ctx, powershell, "-NoProfile", "-NonInteractive", "-Command", windowsPostureScript).Output()
	var posture desktopPosture
	if err == nil && len(data) <= 4096 {
		if json.Unmarshal(data, &posture) != nil {
			posture = desktopPosture{}
		}
	}
	if posture.WindowsPolicy == nil {
		posture.WindowsPolicy = &windowsPolicyEvidence{}
	}
	readWindowsAccountPolicy(root, posture.WindowsPolicy)
	return posture
}

func readWindowsAccountPolicy(root string, policy *windowsPolicyEvidence) {
	dir, err := os.MkdirTemp("", "xcloak-policy-")
	if err != nil {
		return
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	export := filepath.Join(dir, "policy.inf")
	if err := exec.CommandContext(ctx, filepath.Join(root, "System32", "secedit.exe"), "/export",
		"/mergedpolicy", "/cfg", export, "/areas", "SECURITYPOLICY", "/log", filepath.Join(dir, "export.log"), "/quiet").Run(); err != nil {
		return
	}
	if raw, err := readPolicyFile(export); err == nil {
		parseWindowsAccountPolicy(raw, policy)
	}
}
