package agent

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode/utf16"
)

type linuxPolicyEvidence struct {
	RegularUIDMin  *int  `json:"regular_uid_min,omitempty"`
	EmptyPasswords *bool `json:"empty_passwords,omitempty"`
}

type windowsPolicyEvidence struct {
	PasswordComplexity *bool `json:"password_complexity,omitempty"`
	MinimumPassword    *int  `json:"minimum_password,omitempty"`
	LockoutThreshold   *int  `json:"lockout_threshold,omitempty"`
	AdminApprovalMode  *bool `json:"admin_approval_mode,omitempty"`
	HideLastUser       *bool `json:"hide_last_user,omitempty"`
	FirewallDomain     *bool `json:"firewall_domain,omitempty"`
	FirewallPrivate    *bool `json:"firewall_private,omitempty"`
	FirewallPublic     *bool `json:"firewall_public,omitempty"`
	GuestDisabled      *bool `json:"guest_disabled,omitempty"`
	RDPSecurityLayer   *int  `json:"rdp_security_layer,omitempty"`
	RDPNLARequired     *bool `json:"rdp_nla_required,omitempty"`
}

func readPolicyFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	const limit = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > limit {
		return nil, errInventoryUnavailable
	}
	return raw, nil
}

// parseWindowsAccountPolicy extracts three numeric settings from a secedit
// export. Host identifiers, account names and the raw export stay local.
func parseWindowsAccountPolicy(raw []byte, policy *windowsPolicyEvidence) {
	if bytes.HasPrefix(raw, []byte{0xff, 0xfe}) {
		raw = raw[2:]
		if len(raw)%2 != 0 {
			return
		}
		words := make([]uint16, len(raw)/2)
		for i := range words {
			words[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
		}
		raw = []byte(string(utf16.Decode(words)))
	}
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	values := make(map[string]int)
	seen := make(map[string]bool)
	inSection := false
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "[") {
			inSection = strings.EqualFold(line, "[System Access]")
			continue
		}
		if !inSection {
			continue
		}
		name, rawValue, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(name))
		switch key {
		case "passwordcomplexity", "minimumpasswordlength", "lockoutbadcount":
		default:
			continue
		}
		value, err := strconv.Atoi(strings.TrimSpace(rawValue))
		if seen[key] || err != nil || value < 0 || value > 65535 {
			delete(values, key)
		} else {
			values[key] = value
		}
		seen[key] = true
	}
	if scanner.Err() != nil {
		return
	}
	if value, ok := values["passwordcomplexity"]; ok && value <= 1 {
		enabled := value == 1
		policy.PasswordComplexity = &enabled
	}
	if value, ok := values["minimumpasswordlength"]; ok {
		policy.MinimumPassword = &value
	}
	if value, ok := values["lockoutbadcount"]; ok {
		policy.LockoutThreshold = &value
	}
}

func readLinuxRegularUIDMin(raw []byte) *int {
	var uid *int
	for _, line := range strings.Split(string(raw), "\n") {
		setting, _, _ := strings.Cut(line, "#")
		fields := strings.Fields(setting)
		if len(fields) == 0 || fields[0] != "UID_MIN" {
			continue
		}
		if len(fields) != 2 || uid != nil {
			return nil
		}
		value, err := strconv.ParseInt(fields[1], 10, 32)
		if err != nil || value <= 0 {
			return nil
		}
		minimum := int(value)
		uid = &minimum
	}
	return uid
}

// linuxEmptyPasswords checks only whether a local account's password field
// is empty. Neither names nor hashes are part of the observation.
func linuxEmptyPasswords(passwd, shadow []byte) *bool {
	delegated := make(map[string]bool)
	scanner := bufio.NewScanner(bytes.NewReader(passwd))
	accountCount := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) != 7 || fields[0] == "" {
			return nil
		}
		accountCount++
		if fields[1] == "" {
			empty := true
			return &empty
		}
		if fields[1] == "x" {
			delegated[fields[0]] = true
		}
	}
	if scanner.Err() != nil || accountCount == 0 {
		return nil
	}
	scanner = bufio.NewScanner(bytes.NewReader(shadow))
	for scanner.Scan() {
		name, rest, ok := strings.Cut(scanner.Text(), ":")
		if !ok || !delegated[name] {
			continue
		}
		field, _, ok := strings.Cut(rest, ":")
		if !ok {
			return nil
		}
		if field == "" {
			empty := true
			return &empty
		}
		delete(delegated, name)
	}
	if scanner.Err() != nil || len(delegated) > 0 {
		return nil
	}
	empty := false
	return &empty
}
