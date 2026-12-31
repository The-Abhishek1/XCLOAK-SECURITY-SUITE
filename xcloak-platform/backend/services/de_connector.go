package services

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"xcloak-platform/database"
)

// DESyncAgentsSummary summarizes syncing real desktop posture and defense-evasion
// detections from enrolled Xcloak desktop agents.
type DESyncAgentsSummary struct {
	AgentsSynced       int    `json:"agents_synced"`
	ControlsSynced     int    `json:"controls_synced"`
	EventsDetected     int    `json:"events_detected"`
	CorrelationsActive int    `json:"correlations_active"`
	SyncedAt           string `json:"synced_at"`
}

// DEControlSnapshot represents a single normalized security control derived from
// an enrolled desktop agent's desktop_posture JSONB document.
type DEControlSnapshot struct {
	Name     string
	Type     string
	Status   string
	Tampered bool
}

// DEMitreSubTech defines a MITRE sub-technique in the canonical Defense Evasion reference.
type DEMitreSubTech struct {
	ID   string
	Name string
}

// DEMitreTech defines a MITRE technique tracked on the Defense Evasion dashboard,
// MITRE Coverage tab, and Analytics tab.
type DEMitreTech struct {
	ID       string
	Name     string
	Severity string
	Subs     []DEMitreSubTech
}

// DEMitreReference is the single canonical TA0005 / Defense Evasion technique matrix
// shared by GetDEDashboard, GetDEMITRE, and GetDEAnalytics so coverage always matches.
var DEMitreReference = []DEMitreTech{
	{ID: "T1027", Name: "Obfuscated Files or Information", Severity: "high", Subs: []DEMitreSubTech{
		{ID: "T1027.001", Name: "Binary Padding"},
		{ID: "T1027.002", Name: "Software Packing"},
		{ID: "T1027.004", Name: "Compile After Delivery"},
		{ID: "T1027.010", Name: "Command Obfuscation"},
	}},
	{ID: "T1036", Name: "Masquerading", Severity: "high", Subs: []DEMitreSubTech{
		{ID: "T1036.003", Name: "Rename System Utilities"},
		{ID: "T1036.004", Name: "Masquerade Task or Service"},
		{ID: "T1036.005", Name: "Match Legitimate Name or Location"},
	}},
	{ID: "T1055", Name: "Process Injection", Severity: "critical", Subs: []DEMitreSubTech{
		{ID: "T1055.001", Name: "DLL Injection"},
		{ID: "T1055.012", Name: "Process Hollowing"},
	}},
	{ID: "T1070", Name: "Indicator Removal", Severity: "critical", Subs: []DEMitreSubTech{
		{ID: "T1070.001", Name: "Clear Windows Event Logs"},
		{ID: "T1070.003", Name: "Clear Command History"},
		{ID: "T1070.004", Name: "File Deletion"},
		{ID: "T1070.006", Name: "Timestomp"},
	}},
	{ID: "T1112", Name: "Modify Registry", Severity: "high"},
	{ID: "T1134", Name: "Access Token Manipulation", Severity: "high", Subs: []DEMitreSubTech{
		{ID: "T1134.001", Name: "Token Impersonation/Theft"},
		{ID: "T1134.002", Name: "Create Process with Token"},
	}},
	{ID: "T1202", Name: "Indirect Command Execution", Severity: "medium"},
	{ID: "T1218", Name: "System Binary Proxy Execution", Severity: "high", Subs: []DEMitreSubTech{
		{ID: "T1218.005", Name: "Mshta"},
		{ID: "T1218.007", Name: "Msiexec"},
		{ID: "T1218.011", Name: "Rundll32"},
	}},
	{ID: "T1497", Name: "Virtualization/Sandbox Evasion", Severity: "medium", Subs: []DEMitreSubTech{
		{ID: "T1497.001", Name: "System Checks"},
		{ID: "T1497.003", Name: "Time Based Evasion"},
	}},
	{ID: "T1548", Name: "Abuse Elevation Control Mechanism", Severity: "high", Subs: []DEMitreSubTech{
		{ID: "T1548.002", Name: "Bypass User Account Control"},
	}},
	{ID: "T1562", Name: "Impair Defenses", Severity: "critical", Subs: []DEMitreSubTech{
		{ID: "T1562.001", Name: "Disable or Modify Tools"},
		{ID: "T1562.002", Name: "Disable Windows Event Logging"},
		{ID: "T1562.004", Name: "Disable or Modify System Firewall"},
		{ID: "T1562.006", Name: "Indicator Blocking"},
		{ID: "T1562.009", Name: "Safe Mode Boot"},
	}},
}

// ComputeDEMitreCoverage computes the percentage of canonical DEMitreReference parent
// techniques observed in counts (exact match with the MITRE Coverage tab).
func ComputeDEMitreCoverage(counts map[string]int) (detected, total, pct int) {
	total = len(DEMitreReference)
	if total == 0 {
		return 0, 0, 0
	}
	for _, t := range DEMitreReference {
		sum := counts[t.ID]
		for _, s := range t.Subs {
			sum += counts[s.ID]
		}
		if sum > 0 {
			detected++
		}
	}
	return detected, total, (detected * 100) / total
}

// GenerateDEIngestToken generates a cryptographically random per-collector X-DE-Token.
func GenerateDEIngestToken() (token, hash, prefix string, err error) {
	b := make([]byte, 24)
	if _, err = rand.Read(b); err != nil {
		return "", "", "", err
	}
	token = "xclk_de_" + hex.EncodeToString(b)
	hash = HashDEIngestToken(token)
	prefix = token[:14]
	return token, hash, prefix, nil
}

// HashDEIngestToken hashes an X-DE-Token using SHA-256.
func HashDEIngestToken(token string) string {
	h := sha256.Sum256([]byte(strings.TrimSpace(token)))
	return hex.EncodeToString(h[:])
}

// MapDesktopPostureControls maps the actual JSON keys emitted by the Xcloak desktop
// agent (Windows, Linux, and macOS) into normalized security control rows.
func MapDesktopPostureControls(p map[string]any) []DEControlSnapshot {
	out := []DEControlSnapshot{}
	boolStatus := func(v bool) string {
		if v {
			return "active"
		}
		return "disabled"
	}
	addBool := func(key, name, ctype string, tamperWhenFalse bool) {
		if v, ok := p[key].(bool); ok {
			out = append(out, DEControlSnapshot{
				Name:     name,
				Type:     ctype,
				Status:   boolStatus(v),
				Tampered: tamperWhenFalse && !v,
			})
		}
	}

	// Real keys written by xcloak-agent-desktop/agent/security_posture_{windows,linux,darwin}.go
	addBool("firewall_profiles", "Host Firewall", "firewall", true)
	addBool("defender_antivirus", "Windows Defender Antivirus", "antivirus", true)
	addBool("defender_realtime", "Defender Real-Time Protection", "edr", true)
	addBool("defender_tamper", "Defender Tamper Protection", "edr", true)
	addBool("system_disk_protected", "Disk Encryption", "encryption", false)
	addBool("secure_boot", "Secure Boot / SIP", "mac", false)
	addBool("tpm_present", "TPM Hardware Root", "mac", false)

	// Nested OS policy objects from desktop_posture
	if wp, ok := p["windows_policy"].(map[string]any); ok {
		if v, ok := wp["admin_approval_mode"].(bool); ok {
			out = append(out, DEControlSnapshot{
				Name:     "Windows UAC (Admin Approval)",
				Type:     "mac",
				Status:   boolStatus(v),
				Tampered: !v,
			})
		}
	}
	if mp, ok := p["macos_policy"].(map[string]any); ok {
		if v, ok := mp["gatekeeper_enabled"].(bool); ok {
			out = append(out, DEControlSnapshot{
				Name:     "macOS Gatekeeper",
				Type:     "mac",
				Status:   boolStatus(v),
				Tampered: !v,
			})
		}
	}
	if lp, ok := p["linux_policy"].(map[string]any); ok {
		if emptyPw, ok := lp["empty_passwords"].(bool); ok {
			status := "active"
			if emptyPw {
				status = "degraded"
			}
			out = append(out, DEControlSnapshot{
				Name:     "Linux Account Password Policy",
				Type:     "audit_logging",
				Status:   status,
				Tampered: emptyPw,
			})
		}
	}
	return out
}

var deKnownProcs = []struct {
	needle string
	proc   string
}{
	{"wevtutil", "wevtutil.exe"},
	{"powershell", "powershell.exe"},
	{"pwsh", "pwsh"},
	{"set-mppreference", "powershell.exe"},
	{"clear-eventlog", "powershell.exe"},
	{"remove-eventlog", "powershell.exe"},
	{"amsiscanbuffer", "powershell.exe"},
	{"amsiutils", "powershell.exe"},
	{"invoke-timestomp", "powershell.exe"},
	{"eventvwr.exe", "eventvwr.exe"},
	{"fodhelper.exe", "fodhelper.exe"},
	{"sdclt.exe", "sdclt.exe"},
	{"cmstp.exe", "cmstp.exe"},
	{"auditpol", "auditpol.exe"},
	{"netsh", "netsh.exe"},
	{"bcdedit", "bcdedit.exe"},
	{"bootcfg", "bootcfg.exe"},
	{"cipher", "cipher.exe"},
	{"reg add", "reg.exe"},
	{"net stop", "net.exe"},
	{"shred", "shred"},
	{"rm -rf", "rm"},
}

var reDEImageField = regexp.MustCompile(`(?i)(?:image|process|exe)=['"]?([^\s'"]+)`)

// ExtractDEProcessName extracts the offending executable name from a command line or log message.
func ExtractDEProcessName(cmdline, logMsg string) string {
	combined := strings.TrimSpace(cmdline + " " + logMsg)
	if m := reDEImageField.FindStringSubmatch(combined); len(m) > 1 {
		base := m[1]
		if idx := strings.LastIndexAny(base, `/\`); idx != -1 && idx < len(base)-1 {
			base = base[idx+1:]
		}
		return base
	}
	lower := strings.ToLower(combined)
	for _, k := range deKnownProcs {
		if strings.Contains(lower, k.needle) {
			return k.proc
		}
	}
	return ""
}

// UpsertDEControl updates an existing (tenant_id, hostname, control_name) row in place
// or inserts a new row if none exists, preventing duplicate rows on re-sync/re-ingest.
func UpsertDEControl(tx *sql.Tx, tid int, hostname, ctrlName, ctrlType, status, version string, lastCheck time.Time, tampered bool) error {
	res, err := tx.Exec(`UPDATE de_controls
		SET control_type = CASE WHEN $4 <> '' THEN $4 ELSE control_type END,
		    status = $5,
		    version = CASE WHEN $6 <> '' THEN $6 ELSE version END,
		    last_check = $7,
		    tampered = $8
		WHERE id IN (
			SELECT id FROM de_controls WHERE tenant_id=$1 AND hostname=$2 AND control_name=$3
			ORDER BY id DESC LIMIT 1
		)`,
		tid, hostname, ctrlName, ctrlType, status, version, lastCheck, tampered)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		// Clean up any historical duplicates for this exact (tenant_id, hostname, control_name).
		_, _ = tx.Exec(`DELETE FROM de_controls
			WHERE tenant_id=$1 AND hostname=$2 AND control_name=$3
			  AND id < (SELECT MAX(id) FROM de_controls WHERE tenant_id=$1 AND hostname=$2 AND control_name=$3)`,
			tid, hostname, ctrlName)
		return nil
	}
	_, err = tx.Exec(`INSERT INTO de_controls (tenant_id, hostname, control_name, control_type, status, last_check, version, tampered)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		tid, hostname, ctrlName, ctrlType, status, lastCheck, version, tampered)
	return err
}

// RebuildDECorrelations groups de_events by hostname; whenever a host exhibits 2+ distinct
// techniques, it upserts a real correlated incident into de_correlations.
func RebuildDECorrelations(tx *sql.Tx, tid int) (int, error) {
	rows, err := tx.Query(`SELECT id, hostname, technique, mitre_id, severity, status
		FROM de_events WHERE tenant_id=$1 AND hostname <> '' ORDER BY created_at DESC LIMIT 1000`, tid)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	type hostAgg struct {
		techSet   map[string]bool
		eventIDs  []string
		maxSev    string
		hasOpen   bool
	}
	aggs := map[string]*hostAgg{}
	for rows.Next() {
		var id int
		var host, tech, mitre, sev, status string
		if rows.Scan(&id, &host, &tech, &mitre, &sev, &status) != nil {
			continue
		}
		a, ok := aggs[host]
		if !ok {
			a = &hostAgg{techSet: map[string]bool{}, maxSev: "medium"}
			aggs[host] = a
		}
		label := strings.TrimSpace(tech)
		if label == "" {
			label = strings.TrimSpace(mitre)
		}
		if label != "" {
			a.techSet[label] = true
		}
		a.eventIDs = append(a.eventIDs, strconv.Itoa(id))
		if severityRank(sev) > severityRank(a.maxSev) {
			a.maxSev = strings.ToLower(strings.TrimSpace(sev))
		}
		if status == "open" || status == "investigating" {
			a.hasOpen = true
		}
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}

	active := 0
	for host, a := range aggs {
		if len(a.techSet) < 2 {
			continue
		}
		techs := make([]string, 0, len(a.techSet))
		for t := range a.techSet {
			techs = append(techs, t)
		}
		sort.Strings(techs)
		incID := fmt.Sprintf("DE-CORR-%s", strings.ToUpper(strings.ReplaceAll(host, " ", "-")))
		title := fmt.Sprintf("Multi-Stage Defense Evasion on %s (%d techniques)", host, len(techs))
		status := "resolved"
		if a.hasOpen {
			status = "open"
			active++
		}
		res, err := tx.Exec(`UPDATE de_correlations
			SET title=$3, techniques=$4, event_ids=$5, severity=$6, status=$7, hostname=$8
			WHERE tenant_id=$1 AND incident_id=$2`,
			tid, incID, title, strings.Join(techs, ", "), strings.Join(a.eventIDs, ","), a.maxSev, status, host)
		if err != nil {
			return active, err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			if _, err := tx.Exec(`INSERT INTO de_correlations (tenant_id, incident_id, title, techniques, event_ids, severity, status, hostname)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
				tid, incID, title, strings.Join(techs, ", "), strings.Join(a.eventIDs, ","), a.maxSev, status, host); err != nil {
				return active, err
			}
		}
	}
	return active, nil
}

// SyncDEFromEnrolledAgents syncs live desktop posture controls from all enrolled agents
// and scans recent endpoint_logs (last 24h) for defense evasion techniques/EventIDs,
// then rebuilds host correlations.
func SyncDEFromEnrolledAgents(ctx context.Context, tid int) (*DESyncAgentsSummary, error) {
	summary := &DESyncAgentsSummary{
		SyncedAt: time.Now().UTC().Format(time.RFC3339),
	}

	// 1. Sync controls from agents.desktop_posture
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT id, COALESCE(hostname,''), COALESCE(desktop_posture,'{}'::jsonb), COALESCE(desktop_posture_at, last_seen, NOW())
			FROM agents WHERE tenant_id=$1 AND desktop_posture IS NOT NULL AND desktop_posture <> '{}'::jsonb`, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		type rec struct {
			hostname string
			raw      []byte
			ts       time.Time
		}
		recs := []rec{}
		for rows.Next() {
			var id int
			var r rec
			if rows.Scan(&id, &r.hostname, &r.raw, &r.ts) == nil && r.hostname != "" {
				recs = append(recs, r)
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, r := range recs {
			var p map[string]any
			if json.Unmarshal(r.raw, &p) != nil {
				continue
			}
			ctrls := MapDesktopPostureControls(p)
			if len(ctrls) > 0 {
				summary.AgentsSynced++
			}
			for _, ctrl := range ctrls {
				if err := UpsertDEControl(tx, tid, r.hostname, ctrl.Name, ctrl.Type, ctrl.Status, "", r.ts, ctrl.Tampered); err != nil {
					return err
				}
				summary.ControlsSynced++
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	// 2. Run real log-signature and EventID scan across recent endpoint_logs (24h window).
	summary.EventsDetected = detectEvasionSigsWindow(tid, "24 hours") + detectEvasionEventIDsWindow(tid, "24 hours")

	// 3. Rebuild host correlations from de_events.
	err = database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		active, cerr := RebuildDECorrelations(tx, tid)
		summary.CorrelationsActive = active
		return cerr
	})
	if err != nil {
		return nil, err
	}
	return summary, nil
}
