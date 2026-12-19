//go:build darwin

package agent

import (
	"os/exec"
)

func readDesktopPosture() desktopPosture {
	policy := &macosPolicyEvidence{}

	if out, err := exec.Command("fdesetup", "status").CombinedOutput(); err == nil {
		policy.FileVaultEnabled = parseMacOSFileVault(string(out))
	}
	if out, err := exec.Command("spctl", "--status").CombinedOutput(); err == nil || len(out) > 0 {
		policy.GatekeeperEnabled = parseMacOSGatekeeper(string(out))
	}
	if out, err := exec.Command("csrutil", "status").CombinedOutput(); err == nil || len(out) > 0 {
		policy.SIPEnabled = parseMacOSSIP(string(out))
	}
	const alfBin = "/usr/libexec/ApplicationFirewall/socketfilterfw"
	if out, err := exec.Command(alfBin, "--getglobalstate").CombinedOutput(); err == nil {
		policy.AppFirewallEnabled = parseMacOSFirewallState(string(out))
	}
	if out, err := exec.Command(alfBin, "--getstealthmode").CombinedOutput(); err == nil {
		policy.StealthModeEnabled = parseMacOSFirewallState(string(out))
	}

	return desktopPosture{
		MacOSPolicy:         policy,
		SecureBoot:          policy.SIPEnabled,
		SystemDiskProtected: policy.FileVaultEnabled,
		FirewallProfiles:    policy.AppFirewallEnabled,
	}
}
