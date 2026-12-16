package api

import (
	"database/sql"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"xcloak-platform/database"
	"xcloak-platform/models"
	"xcloak-platform/services"
)

// ReceiveRegistry — POST /api/agents/registry  (agent auth)
// Receives Windows registry persistence key snapshots from the agent.
func ReceiveRegistry(c *gin.Context) {

	entries := []models.RegistryEntry{}
	if err := c.ShouldBindJSON(&entries); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if len(entries) == 0 {
		c.JSON(http.StatusOK, gin.H{"message": "no entries"})
		return
	}

	authAgentID, tenantID := agentIDFromContext(c), tenantIDFromContext(c)
	ctx := c.Request.Context()
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		for i := range entries {
			entry := &entries[i]
			entry.AgentID = authAgentID
			entry.ThreatTag = classifyRegistryEntry(*entry)
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO registry_entries (agent_id, tenant_id, hive, key_path, name, type, data, threat_tag)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
				ON CONFLICT (agent_id, hive, key_path, name)
				DO UPDATE SET type=EXCLUDED.type, data=EXCLUDED.data,
				              threat_tag=EXCLUDED.threat_tag, created_at=NOW(), tenant_id=EXCLUDED.tenant_id`,
				entry.AgentID, tenantID, entry.Hive, entry.KeyPath, entry.Name, entry.Type, entry.Data, entry.ThreatTag); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		slog.Error("registry inventory upload failed", "agent_id", authAgentID, "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "unable to save registry inventory"})
		return
	}

	// Fire alerts for any newly suspicious entries.
	for _, e := range entries {
		if e.ThreatTag != "" {
			services.CreateAlertFromRegistryEntry(e)
		}
	}

	c.JSON(http.StatusOK, gin.H{"saved": len(entries)})
}

// GetRegistryEntries — GET /api/agents/:id/registry  (user auth)
func GetRegistryEntries(c *gin.Context) {
	agentID := c.Param("id")
	if !agentOwnedBy404(c, agentID) {
		return
	}

	ctx, tenantID := c.Request.Context(), tenantIDFromContext(c)
	entries := []models.RegistryEntry{}
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			SELECT id, agent_id, hive, key_path, name, COALESCE(type,''), COALESCE(data,''),
			       COALESCE(threat_tag,''), COALESCE(created_at, 'epoch')
			FROM registry_entries WHERE agent_id=$1 AND tenant_id=$2
			ORDER BY created_at DESC NULLS LAST, id DESC LIMIT 1000`, agentID, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e models.RegistryEntry
			if err := rows.Scan(&e.ID, &e.AgentID, &e.Hive, &e.KeyPath, &e.Name,
				&e.Type, &e.Data, &e.ThreatTag, &e.CreatedAt); err != nil {
				return err
			}
			entries = append(entries, e)
		}
		return rows.Err()
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "unable to read registry inventory"})
		return
	}

	c.JSON(http.StatusOK, entries)
}

// classifyRegistryEntry flags suspicious registry values.
// T1547.001 — run key points to temp/suspicious path
// T1546.012 — IFEO debugger hijacking
// T1546.010 — AppInit_DLLs injection
func classifyRegistryEntry(e models.RegistryEntry) string {
	data := strings.ToLower(e.Data)
	key := strings.ToLower(e.KeyPath)
	name := strings.ToLower(e.Name)

	// IFEO debugger hijacking (T1546.012)
	if strings.Contains(key, "image file execution options") && name == "debugger" {
		return "ifeo_hijack"
	}

	// AppInit_DLLs (T1546.010)
	if strings.Contains(key, "windows") && name == "appinit_dlls" && e.Data != "" {
		return "appinit_dll"
	}

	// Winlogon hijacking (T1547.004)
	if strings.Contains(key, "winlogon") &&
		(name == "userinit" || name == "shell") &&
		!strings.Contains(data, "userinit.exe") &&
		!strings.Contains(data, "explorer.exe") {
		return "winlogon_hijack"
	}

	// Run keys pointing to suspicious locations (T1547.001)
	if strings.Contains(key, "currentversion\\run") {
		if matchAnyStr(data, `\temp\`, `\tmp\`, `\appdata\roaming\`, `/tmp/`,
			`\users\public\`, `\programdata\microsoft\`, `powershell`, `cmd /c`,
			`wscript`, `cscript`, `mshta`, `regsvr32`, `rundll32`, `certutil`) {
			return "run_key_suspicious"
		}
	}

	// Boot execute (T1547.001)
	if strings.Contains(key, "session manager") && name == "bootexecute" &&
		e.Data != "autocheck autochk *" {
		return "boot_execute_tamper"
	}

	return fmt.Sprintf("%s", "") // benign — empty tag
}

func matchAnyStr(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
