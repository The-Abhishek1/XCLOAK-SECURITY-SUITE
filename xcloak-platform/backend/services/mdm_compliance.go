package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"

	"xcloak-platform/database"
)

var ErrMDMPolicyNotFound = errors.New("mobile policy not found")

const mdmPostureMaxAge = 15 * time.Minute

func ValidateMDMPolicy(p *MDMPolicy) error {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" || len(p.Name) > 120 || len(p.Description) > 2000 {
		return errors.New("provide a policy name of up to 120 bytes and a description of up to 2,000 bytes")
	}
	if len(p.Platforms) > 4 {
		return errors.New("select up to four platforms")
	}
	platforms := map[string]bool{}
	for i, platform := range p.Platforms {
		platform = strings.ToLower(strings.TrimSpace(platform))
		switch platform {
		case "android", "ios", "macos", "windows":
		default:
			return fmt.Errorf("unsupported platform %q", platform)
		}
		if platforms[platform] {
			return fmt.Errorf("platform %q is already selected", platform)
		}
		p.Platforms[i], platforms[platform] = platform, true
	}
	if len(p.Rules) == 0 || len(p.Rules) > 8 {
		return errors.New("provide between one and eight rules")
	}
	ruleTypes := map[string]bool{}
	for i := range p.Rules {
		rule := &p.Rules[i]
		rule.Value = strings.TrimSpace(rule.Value)
		switch rule.RuleType {
		case "encryption_required", "passcode_required", "jailbreak_not_allowed",
			"developer_mode_off", "firewall_required", "supervised_required":
			if rule.Value != "" {
				return fmt.Errorf("%s does not take a value", rule.RuleType)
			}
		case "min_os_version":
			if _, ok := versionParts(rule.Value); !ok {
				return errors.New("minimum OS version must be a numeric version such as 14 or 14.0.1")
			}
		case "enrollment_type_req":
			switch rule.Value {
			case "user", "supervised", "corporate", "byod":
			default:
				return errors.New("select a valid enrollment type")
			}
		default:
			return fmt.Errorf("unsupported rule type %q", rule.RuleType)
		}
		if ruleTypes[rule.RuleType] {
			return fmt.Errorf("rule %q is already included", rule.RuleType)
		}
		ruleTypes[rule.RuleType] = true
		switch rule.Severity {
		case "":
			rule.Severity = "high"
		case "critical", "high", "medium", "low":
		default:
			return fmt.Errorf("unsupported rule severity %q", rule.Severity)
		}
	}
	return nil
}

func SaveMDMPolicy(ctx context.Context, p MDMPolicy, actor string) (int, error) {
	id := p.ID
	action := "MDM_POLICY_UPDATED"
	err := database.WithTenantTx(ctx, p.TenantID, func(tx *sql.Tx) error {
		platforms := p.Platforms
		if platforms == nil {
			platforms = []string{}
		}
		var err error
		if id == 0 {
			action = "MDM_POLICY_CREATED"
			err = tx.QueryRowContext(ctx, `
				INSERT INTO mdm_policies (tenant_id, name, description, platforms, is_active)
				VALUES ($1,$2,$3,$4,$5) RETURNING id
			`, p.TenantID, p.Name, p.Description, pq.Array(platforms), p.IsActive).Scan(&id)
		} else {
			err = tx.QueryRowContext(ctx, `
				UPDATE mdm_policies SET name=$3, description=$4, platforms=$5, is_active=$6, updated_at=NOW()
				WHERE id=$1 AND tenant_id=$2 RETURNING id
			`, id, p.TenantID, p.Name, p.Description, pq.Array(platforms), p.IsActive).Scan(&id)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrMDMPolicyNotFound
			}
		}
		if err != nil {
			return err
		}
		if p.ID != 0 {
			if _, err := tx.ExecContext(ctx, `DELETE FROM mdm_policy_rules WHERE policy_id=$1`, id); err != nil {
				return err
			}
		}
		for _, rule := range p.Rules {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO mdm_policy_rules (policy_id, rule_type, value, severity) VALUES ($1,$2,$3,$4)
			`, id, rule.RuleType, rule.Value, rule.Severity); err != nil {
				return err
			}
		}
		return auditMDMPolicy(ctx, tx, p.TenantID, id, action, actor)
	})
	return id, err
}

func DeleteMDMPolicy(ctx context.Context, tenantID, id int, actor string) error {
	return database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var deleted int
		err := tx.QueryRowContext(ctx, `DELETE FROM mdm_policies WHERE id=$1 AND tenant_id=$2 RETURNING id`, id, tenantID).Scan(&deleted)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrMDMPolicyNotFound
		}
		if err != nil {
			return err
		}
		return auditMDMPolicy(ctx, tx, tenantID, id, "MDM_POLICY_DELETED", actor)
	})
}

func auditMDMPolicy(ctx context.Context, tx *sql.Tx, tenantID, id int, action, actor string) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO audit_logs (tenant_id, action, details, username) VALUES ($1,$2,$3,left($4,100))
	`, tenantID, action, fmt.Sprintf("policy_id=%d", id), actor)
	return err
}

func ListMDMPolicies(ctx context.Context, tenantID int) ([]MDMPolicy, error) {
	var policies []MDMPolicy
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var err error
		policies, err = listMDMPolicies(ctx, tx, tenantID)
		return err
	})
	return policies, err
}

func listMDMPolicies(ctx context.Context, tx *sql.Tx, tenantID int) ([]MDMPolicy, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT p.id, p.tenant_id, p.name, p.description, p.platforms, p.is_active, p.created_at, p.updated_at,
		    COALESCE((SELECT jsonb_agg(to_jsonb(r) ORDER BY r.id) FROM mdm_policy_rules r WHERE r.policy_id=p.id), '[]'::jsonb)
		FROM mdm_policies p WHERE p.tenant_id=$1 ORDER BY p.name, p.id
	`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	policies := []MDMPolicy{}
	for rows.Next() {
		var p MDMPolicy
		var rules []byte
		if err := rows.Scan(&p.ID, &p.TenantID, &p.Name, &p.Description, pq.Array(&p.Platforms),
			&p.IsActive, &p.CreatedAt, &p.UpdatedAt, &rules); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(rules, &p.Rules); err != nil {
			return nil, err
		}
		policies = append(policies, p)
	}
	return policies, rows.Err()
}

type MDMDeviceCompliance struct {
	DeviceID    int                   `json:"device_id"`
	DeviceName  string                `json:"device_name"`
	Platform    string                `json:"platform"`
	LastCheckIn *time.Time            `json:"last_check_in,omitempty"`
	Status      string                `json:"status"`
	Reason      string                `json:"reason"`
	CheckedAt   *time.Time            `json:"checked_at,omitempty"`
	Results     []MDMComplianceResult `json:"results"`
	Count       int                   `json:"count"`
}

func evaluateMDMDevice(d MDMDevice, policies []MDMPolicy, now time.Time) MDMDeviceCompliance {
	out := MDMDeviceCompliance{
		DeviceID: d.ID, DeviceName: d.DeviceName, Platform: d.Platform, LastCheckIn: d.LastCheckIn,
		Status: "unknown", Results: []MDMComplianceResult{},
	}
	switch {
	case d.Status != "enrolled":
		out.Reason = "device_not_enrolled"
	case d.AgentID == nil:
		out.Reason = "agent_not_linked"
	case d.LastCheckIn == nil || now.Sub(*d.LastCheckIn) >= mdmPostureMaxAge:
		out.Reason = "posture_stale"
	}
	failed, unknown := false, false
	for _, policy := range policies {
		if !policy.IsActive || !policyAppliesToDevice(policy, d) {
			continue
		}
		for _, rule := range policy.Rules {
			state, actual := "unknown", out.Reason
			if out.Reason == "" {
				state, actual = evaluateRule(d, rule)
			}
			failed = failed || state == "fail"
			unknown = unknown || state == "unknown"
			out.Results = append(out.Results, MDMComplianceResult{
				PolicyID: policy.ID, PolicyName: policy.Name, RuleID: rule.ID, RuleType: rule.RuleType,
				Status: state, ActualValue: actual, Severity: rule.Severity, CheckedAt: now,
			})
		}
	}
	out.Count = len(out.Results)
	if out.Reason != "" {
		return out
	}
	switch {
	case out.Count == 0:
		out.Reason = "no_applicable_rules"
	case failed:
		out.Status = "non_compliant"
		out.CheckedAt = &now
	case unknown:
		out.Reason = "evidence_unavailable"
		out.CheckedAt = &now
	default:
		out.Status = "compliant"
		out.CheckedAt = &now
	}
	return out
}

// withMDMSnapshot reads policy and telemetry from the same database snapshot.
func withMDMSnapshot(ctx context.Context, tenantID int, fn func(*sql.Tx, []MDMPolicy, time.Time) error) error {
	return database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"); err != nil {
			return err
		}
		policies, err := listMDMPolicies(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		return fn(tx, policies, time.Now().UTC())
	})
}

func ListDevices(ctx context.Context, tenantID int, platform, status, ownerEmail string) ([]MDMDevice, error) {
	var devices []MDMDevice
	err := withMDMSnapshot(ctx, tenantID, func(tx *sql.Tx, policies []MDMPolicy, now time.Time) error {
		var err error
		devices, err = listMDMDevices(ctx, tx, tenantID, platform, status, ownerEmail)
		if err != nil {
			return err
		}
		for i := range devices {
			result := evaluateMDMDevice(devices[i], policies, now)
			devices[i].ComplianceStatus, devices[i].ComplianceCheckedAt = result.Status, result.CheckedAt
		}
		return nil
	})
	return devices, err
}

func GetDevice(ctx context.Context, tenantID, deviceID int) (*MDMDevice, MDMDeviceCompliance, error) {
	var device *MDMDevice
	var compliance MDMDeviceCompliance
	err := withMDMSnapshot(ctx, tenantID, func(tx *sql.Tx, policies []MDMPolicy, now time.Time) error {
		var err error
		device, err = getMDMDevice(ctx, tx, deviceID, tenantID)
		if err != nil {
			return err
		}
		compliance = evaluateMDMDevice(*device, policies, now)
		device.ComplianceStatus, device.ComplianceCheckedAt = compliance.Status, compliance.CheckedAt
		return nil
	})
	return device, compliance, err
}

type MDMComplianceFailure struct {
	RuleType string `json:"rule_type"`
	Count    int    `json:"count"`
}

type MDMPlatformCompliance struct {
	Platform string `json:"platform"`
	Pass     int    `json:"pass"`
	Fail     int    `json:"fail"`
	Unknown  int    `json:"unknown"`
	Total    int    `json:"total"`
}

type MDMComplianceSummary struct {
	Total          int                      `json:"total"`
	Compliant      int                      `json:"compliant"`
	NonCompliant   int                      `json:"non_compliant"`
	Unknown        int                      `json:"unknown"`
	ComplianceRate float64                  `json:"compliance_rate"`
	AsOf           time.Time                `json:"as_of"`
	TopFailures    []MDMComplianceFailure   `json:"top_failures"`
	ByPlatform     []MDMPlatformCompliance  `json:"by_platform"`
	Devices        []MDMComplianceDeviceRow `json:"devices"`
}

type MDMComplianceDeviceRow struct {
	ID          int        `json:"id"`
	Name        string     `json:"name"`
	Platform    string     `json:"platform"`
	Status      string     `json:"status"`
	Reason      string     `json:"reason"`
	LastCheckIn *time.Time `json:"last_check_in,omitempty"`
}

func GetComplianceSummary(ctx context.Context, tenantID int) (MDMComplianceSummary, error) {
	out := MDMComplianceSummary{TopFailures: []MDMComplianceFailure{}, ByPlatform: []MDMPlatformCompliance{}, Devices: []MDMComplianceDeviceRow{}}
	failures := map[string]int{}
	platforms := map[string]MDMPlatformCompliance{}
	err := withMDMSnapshot(ctx, tenantID, func(tx *sql.Tx, policies []MDMPolicy, now time.Time) error {
		devices, err := listMDMDevices(ctx, tx, tenantID, "", "enrolled", "")
		if err != nil {
			return err
		}
		out.AsOf, out.Total = now, len(devices)
		for _, device := range devices {
			result := evaluateMDMDevice(device, policies, now)
			out.Devices = append(out.Devices, MDMComplianceDeviceRow{
				ID: device.ID, Name: device.DeviceName, Platform: device.Platform,
				Status: result.Status, Reason: result.Reason, LastCheckIn: device.LastCheckIn,
			})
			platform := platforms[device.Platform]
			platform.Platform = device.Platform
			platform.Total++
			switch result.Status {
			case "compliant":
				out.Compliant++
				platform.Pass++
			case "non_compliant":
				out.NonCompliant++
				platform.Fail++
				seen := map[string]bool{}
				for _, rule := range result.Results {
					if rule.Status == "fail" && !seen[rule.RuleType] {
						failures[rule.RuleType]++
						seen[rule.RuleType] = true
					}
				}
			default:
				out.Unknown++
				platform.Unknown++
			}
			platforms[device.Platform] = platform
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	for _, platform := range platforms {
		out.ByPlatform = append(out.ByPlatform, platform)
	}
	sort.Slice(out.ByPlatform, func(i, j int) bool { return out.ByPlatform[i].Platform < out.ByPlatform[j].Platform })
	for rule, count := range failures {
		out.TopFailures = append(out.TopFailures, MDMComplianceFailure{RuleType: rule, Count: count})
	}
	sort.Slice(out.TopFailures, func(i, j int) bool {
		a, b := out.TopFailures[i], out.TopFailures[j]
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		return a.RuleType < b.RuleType
	})
	if out.Total > 0 {
		out.ComplianceRate = 100 * float64(out.Compliant) / float64(out.Total)
	}
	return out, nil
}

func policyAppliesToDevice(p MDMPolicy, d MDMDevice) bool {
	if len(p.Platforms) == 0 {
		return true
	}
	for _, pl := range p.Platforms {
		if strings.EqualFold(pl, d.Platform) {
			return true
		}
	}
	return false
}

// evaluateRule tests one MDMPolicyRule against a device's current attributes.
// Returns ("pass"|"fail"|"unknown", humanReadableActualValue).
func evaluateRule(d MDMDevice, r MDMPolicyRule) (status, actual string) {
	switch r.RuleType {
	case "encryption_required":
		if d.IsEncrypted == nil {
			return "unknown", "not reported"
		}
		if *d.IsEncrypted {
			return "pass", "encrypted"
		}
		return "fail", "not encrypted"

	case "passcode_required":
		if d.HasPasscode == nil {
			return "unknown", "not reported"
		}
		if *d.HasPasscode {
			return "pass", "passcode set"
		}
		return "fail", "no passcode"

	case "jailbreak_not_allowed":
		if d.IsJailbroken == nil {
			return "unknown", "not reported"
		}
		if *d.IsJailbroken {
			return "fail", "jailbroken/rooted"
		}
		return "pass", "no root indicators reported"

	case "developer_mode_off":
		if d.DeveloperModeOn == nil {
			return "unknown", "not reported"
		}
		if *d.DeveloperModeOn {
			return "fail", "developer mode enabled"
		}
		return "pass", "developer mode off"

	case "firewall_required":
		if d.FirewallEnabled == nil {
			return "unknown", "not reported"
		}
		if *d.FirewallEnabled {
			return "pass", "firewall enabled"
		}
		return "fail", "firewall disabled"

	case "supervised_required":
		if d.IsSupervised {
			return "pass", "supervised"
		}
		return "fail", "not supervised"

	case "enrollment_type_req":
		if strings.EqualFold(d.EnrollmentType, r.Value) {
			return "pass", d.EnrollmentType
		}
		return "fail", d.EnrollmentType

	case "min_os_version":
		observed := d.OSVersion
		if d.Platform == "android" {
			observed = strings.TrimPrefix(observed, "Android ")
		}
		cmp, valid := CompareMDMOSVersions(observed, r.Value)
		if !valid {
			return "unknown", "OS version unavailable or not numeric"
		}
		if cmp < 0 {
			return "fail", fmt.Sprintf("os %s < required %s", d.OSVersion, r.Value)
		}
		return "pass", fmt.Sprintf("os %s", d.OSVersion)

	default:
		return "unknown", "unsupported rule type"
	}
}

func versionParts(version string) ([]int, bool) {
	parts := strings.Split(strings.TrimSpace(version), ".")
	if len(parts) > 8 {
		return nil, false
	}
	numbers := make([]int, len(parts))
	for i, part := range parts {
		if part == "" || len(part) > 9 || strings.Trim(part, "0123456789") != "" {
			return nil, false
		}
		numbers[i], _ = strconv.Atoi(part) // #nosec G104 -- error is intentionally ignored at this call site
	}
	return numbers, true
}

// CompareMDMOSVersions compares numeric dotted versions and reports whether both were valid.
func CompareMDMOSVersions(a, b string) (int, bool) {
	av, aOK := versionParts(a)
	bv, bOK := versionParts(b)
	if !aOK || !bOK {
		return 0, false
	}
	n := max(len(av), len(bv))
	av = append(av, make([]int, n-len(av))...)
	bv = append(bv, make([]int, n-len(bv))...)
	for i := range av {
		if av[i] < bv[i] {
			return -1, true
		}
		if av[i] > bv[i] {
			return 1, true
		}
	}
	return 0, true
}
