package services

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"xcloak-platform/database"
)

// PISyncAgentsSummary summarizes syncing live running processes from enrolled Xcloak desktop agents.
type PISyncAgentsSummary struct {
	AgentsSynced    int    `json:"agents_synced"`
	ProcessesSynced int    `json:"processes_synced"`
	SuspiciousFound int    `json:"suspicious_found"`
	SyncedAt        string `json:"synced_at"`
}

// GeneratePIIngestToken generates a cryptographically random per-collector X-PI-Token.
func GeneratePIIngestToken() (token, hash, prefix string, err error) {
	b := make([]byte, 24)
	if _, err = rand.Read(b); err != nil {
		return "", "", "", err
	}
	token = "xclk_pi_" + hex.EncodeToString(b)
	hash = HashPIIngestToken(token)
	prefix = token[:14]
	return token, hash, prefix, nil
}

// HashPIIngestToken hashes an X-PI-Token using SHA-256.
func HashPIIngestToken(token string) string {
	h := sha256.Sum256([]byte(strings.TrimSpace(token)))
	return hex.EncodeToString(h[:])
}

// IsRWXProtection returns true when a Windows or Linux memory protection string represents
// executable+writable memory (RWX, PAGE_EXECUTE_READWRITE, ERW, rwxp, etc.).
func IsRWXProtection(prot string) bool {
	p := strings.ToUpper(strings.TrimSpace(prot))
	switch p {
	case "RWX", "ERW", "RWXP", "PAGE_EXECUTE_READWRITE", "EXECUTE_READWRITE":
		return true
	}
	return strings.Contains(p, "RWX") || strings.Contains(p, "EXECUTE_READWRITE")
}

// ScoreProcessRisk computes a deterministic, honest risk score (0–100) for a live process
// collected from an enrolled desktop agent based on injection/LOLBin/credential-dump indicators.
func ScoreProcessRisk(name, cmdline, username string) int {
	n := strings.ToLower(strings.TrimSpace(name))
	c := strings.ToLower(strings.TrimSpace(cmdline))
	score := 5

	highRiskCmd := []string{
		"mimikatz", "procdump", "sekurlsa", "comsvcs.dll", "minidump",
		"-encodedcommand", " -enc ", "frombase64string", "virtualallocex",
		"writeprocessmemory", "createremotethread", "ptrace", "memfd_create",
		"ld_preload", "/proc/self/mem",
	}
	for _, pat := range highRiskCmd {
		if strings.Contains(c, pat) || strings.Contains(n, pat) {
			score += 55
			break
		}
	}

	lolbins := []string{"powershell", "pwsh", "mshta", "rundll32", "regsvr32", "certutil", "wscript", "cscript", "installutil", "msbuild"}
	for _, lb := range lolbins {
		if strings.Contains(n, lb) {
			score += 20
			if strings.Contains(c, "http://") || strings.Contains(c, "https://") || strings.Contains(c, "-w hidden") || strings.Contains(c, "-nop") || strings.Contains(c, "bypass") {
				score += 35
			}
			break
		}
	}

	suspPaths := []string{"\\temp\\", "\\appdata\\local\\temp", "\\users\\public\\", "/tmp/", "/dev/shm/"}
	for _, sp := range suspPaths {
		if strings.Contains(c, sp) {
			score += 25
			break
		}
	}

	if strings.Contains(strings.ToLower(username), "system") || strings.EqualFold(strings.TrimSpace(username), "root") {
		if score > 25 {
			score += 10
		}
	}
	if score > 100 {
		score = 100
	}
	return score
}

var (
	reInjector = regexp.MustCompile(`(?i)injector='([^']+)'`)
	reTarget   = regexp.MustCompile(`(?i)target='([^']+)'`)
	reSource   = regexp.MustCompile(`(?i)source='([^']+)'`)
)

// ExtractInjectorDetails parses source process, target process, and API call from a
// Sysmon/EDR process injection detector alert message.
func ExtractInjectorDetails(rule, detail string) (srcName, dstName, apiCall string) {
	if m := reInjector.FindStringSubmatch(detail); len(m) > 1 {
		srcName = m[1]
	} else if m := reSource.FindStringSubmatch(detail); len(m) > 1 {
		srcName = m[1]
	} else {
		srcName = "sysmon-detector"
	}
	if m := reTarget.FindStringSubmatch(detail); len(m) > 1 {
		dstName = m[1]
	}
	lowerRule := strings.ToLower(rule)
	switch {
	case strings.Contains(lowerRule, "createremotethread"):
		apiCall = "CreateRemoteThread"
	case strings.Contains(lowerRule, "lsass"):
		apiCall = "OpenProcess(PROCESS_VM_READ)"
	case strings.Contains(lowerRule, "hollowing"):
		apiCall = "NtUnmapViewOfSection"
	case strings.Contains(lowerRule, "reflective dll"):
		apiCall = "LoadLibrary / ImageLoad"
	default:
		apiCall = "Sysmon Event"
	}
	return srcName, dstName, apiCall
}

// SyncPIFromEnrolledAgents copies the latest live process snapshot from enrolled Xcloak
// desktop agents (endpoint_processes JOIN agents) into pi_processes inside a tenant RLS tx.
func SyncPIFromEnrolledAgents(ctx context.Context, tid int) (*PISyncAgentsSummary, error) {
	summary := &PISyncAgentsSummary{
		SyncedAt: time.Now().UTC().Format(time.RFC3339),
	}
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		type epRow struct {
			AgentID   int
			Hostname  string
			PID       int
			PPID      int
			Name      string
			Username  string
			Cmdline   string
			ExePath   string
			Collected time.Time
		}
		rows, err := tx.Query(`
			SELECT ep.agent_id, COALESCE(a.hostname, 'agent-' || ep.agent_id),
				COALESCE(ep.pid,0), COALESCE(ep.ppid,0), COALESCE(ep.process_name,''),
				COALESCE(ep.username,''), COALESCE(ep.cmdline,''), COALESCE(ep.exe_path,''), COALESCE(ep.collected_at, NOW())
			FROM endpoint_processes ep
			JOIN agents a ON a.id = ep.agent_id AND a.tenant_id = ep.tenant_id
			WHERE ep.tenant_id=$1 AND ep.process_name <> ''
			ORDER BY ep.collected_at DESC LIMIT 500`, tid)
		if err != nil {
			return err
		}
		defer rows.Close()

		collected := []epRow{}
		agentsSeen := map[int]bool{}
		dedup := map[string]bool{}
		for rows.Next() {
			var r epRow
			if rows.Scan(&r.AgentID, &r.Hostname, &r.PID, &r.PPID, &r.Name, &r.Username, &r.Cmdline, &r.ExePath, &r.Collected) != nil {
				continue
			}
			key := fmt.Sprintf("%d:%d", r.AgentID, r.PID)
			if dedup[key] {
				continue
			}
			dedup[key] = true
			agentsSeen[r.AgentID] = true
			collected = append(collected, r)
		}
		if err := rows.Err(); err != nil {
			return err
		}

		for aid := range agentsSeen {
			if _, err := tx.Exec(`DELETE FROM pi_processes WHERE tenant_id=$1 AND agent_id=$2`, tid, strconv.Itoa(aid)); err != nil {
				return err
			}
		}
		for _, r := range collected {
			risk := ScoreProcessRisk(r.Name, r.Cmdline, r.Username)
			if risk > 60 {
				summary.SuspiciousFound++
			}
			integrity := "Medium"
			u := strings.ToLower(r.Username)
			if strings.Contains(u, "system") || u == "root" {
				integrity = "System"
			} else if strings.Contains(u, "admin") {
				integrity = "High"
			}
			if _, err := tx.Exec(`INSERT INTO pi_processes
				(tenant_id, agent_id, hostname, name, pid, ppid, username, cmdline, path, signature, sha256, integrity_level, start_time, risk_score)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'','',$10,$11,$12)`,
				tid, strconv.Itoa(r.AgentID), r.Hostname, r.Name, r.PID, r.PPID, r.Username, r.Cmdline, r.ExePath, integrity, r.Collected, risk); err != nil {
				return err
			}
			summary.ProcessesSynced++
		}
		summary.AgentsSynced = len(agentsSeen)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return summary, nil
}
