package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const secureBootVariable = "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"

func readDesktopPosture() desktopPosture {
	posture := desktopPosture{
		SecureBoot: readEFISecureBoot(filepath.Join("/sys/firmware/efi/efivars", secureBootVariable)),
		TPMPresent: readVisibleTPM("/sys/class/tpm"),
	}
	var root unix.Stat_t
	if err := unix.Stat("/", &root); err == nil && unix.Major(root.Dev) != 0 {
		path := filepath.Join("/sys/dev/block", fmt.Sprintf("%d:%d", unix.Major(root.Dev), unix.Minor(root.Dev)))
		budget := 64
		if rootUsesDMCrypt(path, &budget, 0) {
			verified := true
			posture.SystemDiskProtected = &verified
		}
	}
	policy := linuxPolicyEvidence{}
	if raw, err := readPolicyFile("/etc/login.defs"); err == nil {
		policy.RegularUIDMin = readLinuxRegularUIDMin(raw)
	}
	if passwd, err := readPolicyFile("/etc/passwd"); err == nil {
		shadow, _ := readPolicyFile("/etc/shadow")
		policy.EmptyPasswords = linuxEmptyPasswords(passwd, shadow)
	}
	posture.LinuxPolicy = &policy
	return posture
}

func readEFISecureBoot(path string) *bool {
	raw, err := os.ReadFile(path)
	// efivarfs exposes four attribute bytes, followed by the one-byte UEFI value.
	if err != nil || len(raw) != 5 || raw[4] > 1 {
		return nil
	}
	enabled := raw[4] == 1
	return &enabled
}

func readVisibleTPM(path string) *bool {
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil
	}
	for _, entry := range entries {
		n, ok := strings.CutPrefix(entry.Name(), "tpm")
		if !ok {
			continue
		}
		if _, err := strconv.ParseUint(n, 10, 16); err != nil {
			continue
		}
		if _, err := os.Stat(filepath.Join(path, entry.Name())); err != nil {
			return nil
		}
		present := true
		return &present
	}
	present := false
	return &present
}

// rootUsesDMCrypt only confirms encryption when all discovered backing paths
// pass through cryptsetup mappings. Incomplete or unsupported topologies
// are unknown, including filesystems without a visible block device.
func rootUsesDMCrypt(device string, budget *int, depth int) bool {
	if *budget <= 0 || depth > 8 {
		return false
	}
	(*budget)--
	raw, err := os.ReadFile(filepath.Join(device, "dm/uuid"))
	if err == nil {
		uuid := strings.TrimSpace(string(raw))
		for _, prefix := range []string{"CRYPT-LUKS1-", "CRYPT-LUKS2-", "CRYPT-PLAIN-"} {
			if strings.HasPrefix(uuid, prefix) {
				return true
			}
		}
	}
	slaves, err := os.ReadDir(filepath.Join(device, "slaves"))
	if err != nil || len(slaves) == 0 {
		return false
	}
	for _, slave := range slaves {
		if !rootUsesDMCrypt(filepath.Join(device, "slaves", slave.Name()), budget, depth+1) {
			return false
		}
	}
	return true
}
