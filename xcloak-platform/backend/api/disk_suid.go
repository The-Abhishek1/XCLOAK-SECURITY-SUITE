package api

import (
	"database/sql"
	"net/http"
	"strconv"
	"sync"

	"github.com/gin-gonic/gin"
	"xcloak-platform/database"
)

var ensureDiskSUIDTablesOnce sync.Once

func ensureDiskSUIDTables() {
	ensureDiskSUIDTablesOnce.Do(func() {
		if database.DB == nil {
			return
		}
		// #nosec G104 -- error is intentionally ignored at this call site
		_, _ = database.DB.Exec(`
			CREATE TABLE IF NOT EXISTS agent_disk_usage (
				id BIGSERIAL PRIMARY KEY,
				tenant_id INTEGER NOT NULL DEFAULT 1,
				agent_id INTEGER NOT NULL,
				mount_point TEXT NOT NULL,
				device TEXT NOT NULL DEFAULT '',
				fs_type TEXT NOT NULL DEFAULT '',
				total_gb DOUBLE PRECISION NOT NULL DEFAULT 0,
				used_gb DOUBLE PRECISION NOT NULL DEFAULT 0,
				free_gb DOUBLE PRECISION NOT NULL DEFAULT 0,
				used_pct DOUBLE PRECISION NOT NULL DEFAULT 0,
				updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
				UNIQUE (agent_id, mount_point)
			);
			CREATE INDEX IF NOT EXISTS idx_agent_disk_usage_agent ON agent_disk_usage(tenant_id, agent_id);

			CREATE TABLE IF NOT EXISTS agent_suid_binaries (
				id BIGSERIAL PRIMARY KEY,
				tenant_id INTEGER NOT NULL DEFAULT 1,
				agent_id INTEGER NOT NULL,
				file_path TEXT NOT NULL,
				mode TEXT NOT NULL DEFAULT '',
				uid INTEGER NOT NULL DEFAULT 0,
				gid INTEGER NOT NULL DEFAULT 0,
				updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
				UNIQUE (agent_id, file_path)
			);
			CREATE INDEX IF NOT EXISTS idx_agent_suid_binaries_agent ON agent_suid_binaries(tenant_id, agent_id);
		`)
	})
}

type diskUsagePayload struct {
	AgentID    int     `json:"agent_id"`
	MountPoint string  `json:"mount_point"`
	Device     string  `json:"device"`
	FSType     string  `json:"fs_type"`
	TotalGB    float64 `json:"total_gb"`
	UsedGB     float64 `json:"used_gb"`
	FreeGB     float64 `json:"free_gb"`
	UsedPct    float64 `json:"used_pct"`
}

type suidBinaryPayload struct {
	AgentID  int    `json:"agent_id"`
	FilePath string `json:"file_path"`
	Mode     string `json:"mode"`
	UID      int    `json:"uid"`
	GID      int    `json:"gid"`
}

// ReceiveDiskUsage handles POST /api/agents/disk_usage from desktop agents.
func ReceiveDiskUsage(c *gin.Context) {
	ensureDiskSUIDTables()
	agentID, _ := c.Get("agent_id")
	aid, _ := agentID.(int)
	tid := tenantIDFromContext(c)

	var items []diskUsagePayload
	if err := c.ShouldBindJSON(&items); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid disk usage payload"})
		return
	}
	if aid <= 0 && len(items) > 0 {
		aid = items[0].AgentID
	}
	if aid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "missing agent_id"})
		return
	}

	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM agent_disk_usage WHERE tenant_id = $1 AND agent_id = $2`, tid, aid); err != nil {
			return err
		}
		for _, m := range items {
			if m.MountPoint == "" {
				continue
			}
			_, err := tx.Exec(`
				INSERT INTO agent_disk_usage (tenant_id, agent_id, mount_point, device, fs_type, total_gb, used_gb, free_gb, used_pct, updated_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW())
				ON CONFLICT (agent_id, mount_point) DO UPDATE SET
					device = EXCLUDED.device,
					fs_type = EXCLUDED.fs_type,
					total_gb = EXCLUDED.total_gb,
					used_gb = EXCLUDED.used_gb,
					free_gb = EXCLUDED.free_gb,
					used_pct = EXCLUDED.used_pct,
					updated_at = NOW()
			`, tid, aid, m.MountPoint, m.Device, m.FSType, m.TotalGB, m.UsedGB, m.FreeGB, m.UsedPct)
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to store disk usage"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"received": len(items)})
}

// GetAgentDiskUsage handles GET /api/agents/:id/disk_usage.
func GetAgentDiskUsage(c *gin.Context) {
	ensureDiskSUIDTables()
	aid, err := strconv.Atoi(c.Param("id"))
	if err != nil || aid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid agent id"})
		return
	}
	tid := tenantIDFromContext(c)
	items := []diskUsagePayload{}
	_ = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`
			SELECT agent_id, mount_point, device, fs_type, total_gb, used_gb, free_gb, used_pct
			FROM agent_disk_usage WHERE tenant_id = $1 AND agent_id = $2 ORDER BY used_pct DESC
		`, tid, aid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m diskUsagePayload
			if rows.Scan(&m.AgentID, &m.MountPoint, &m.Device, &m.FSType, &m.TotalGB, &m.UsedGB, &m.FreeGB, &m.UsedPct) == nil {
				items = append(items, m)
			}
		}
		return nil
	})
	c.JSON(http.StatusOK, items)
}

// ReceiveSUIDBinaries handles POST /api/agents/suid_binaries from desktop agents.
func ReceiveSUIDBinaries(c *gin.Context) {
	ensureDiskSUIDTables()
	agentID, _ := c.Get("agent_id")
	aid, _ := agentID.(int)
	tid := tenantIDFromContext(c)

	var items []suidBinaryPayload
	if err := c.ShouldBindJSON(&items); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid suid_binaries payload"})
		return
	}
	if aid <= 0 && len(items) > 0 {
		aid = items[0].AgentID
	}
	if aid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "missing agent_id"})
		return
	}

	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM agent_suid_binaries WHERE tenant_id = $1 AND agent_id = $2`, tid, aid); err != nil {
			return err
		}
		for _, b := range items {
			if b.FilePath == "" {
				continue
			}
			_, err := tx.Exec(`
				INSERT INTO agent_suid_binaries (tenant_id, agent_id, file_path, mode, uid, gid, updated_at)
				VALUES ($1, $2, $3, $4, $5, $6, NOW())
				ON CONFLICT (agent_id, file_path) DO UPDATE SET
					mode = EXCLUDED.mode,
					uid = EXCLUDED.uid,
					gid = EXCLUDED.gid,
					updated_at = NOW()
			`, tid, aid, b.FilePath, b.Mode, b.UID, b.GID)
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to store suid binaries"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"received": len(items)})
}

// GetAgentSUIDBinaries handles GET /api/agents/:id/suid_binaries.
func GetAgentSUIDBinaries(c *gin.Context) {
	ensureDiskSUIDTables()
	aid, err := strconv.Atoi(c.Param("id"))
	if err != nil || aid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid agent id"})
		return
	}
	tid := tenantIDFromContext(c)
	items := []suidBinaryPayload{}
	_ = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`
			SELECT agent_id, file_path, mode, uid, gid
			FROM agent_suid_binaries WHERE tenant_id = $1 AND agent_id = $2 ORDER BY file_path ASC
		`, tid, aid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var b suidBinaryPayload
			if rows.Scan(&b.AgentID, &b.FilePath, &b.Mode, &b.UID, &b.GID) == nil {
				items = append(items, b)
			}
		}
		return nil
	})
	c.JSON(http.StatusOK, items)
}
