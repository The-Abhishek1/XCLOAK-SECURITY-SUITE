package api

import (
	"log/slog"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"xcloak-platform/models"
	"xcloak-platform/services"
)

func ReceiveProcesses(c *gin.Context) {
	processes, ok := readInventoryUpload[models.Process](c, "process")
	if !ok {
		return
	}
	agentID, tenantID := agentIDFromContext(c), tenantIDFromContext(c)
	seen := make(map[int]struct{}, len(processes))
	for i := range processes {
		p := &processes[i]
		if _, exists := seen[p.PID]; exists || !validProcessRecord(*p) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid or repeated process record"})
			return
		}
		seen[p.PID] = struct{}{}
		p.AgentID = agentID
		p.Cmdline = strings.ReplaceAll(p.Cmdline, "\x00", "␀")
		p.ExePath = strings.ReplaceAll(p.ExePath, "\x00", "␀")
	}
	if err := services.SaveProcesses(c.Request.Context(), agentID, tenantID, processes); err != nil {
		slog.Error("process snapshot failed", "agent_id", agentID, "tenant_id", tenantID, "count", len(processes), "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "unable to store process snapshot"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "Processes Received"})
}

func validProcessRecord(p models.Process) bool {
	if p.PID < 0 || int64(p.PID) > 2147483647 || p.PPID < 0 || int64(p.PPID) > 2147483647 ||
		strings.TrimSpace(p.ProcessName) == "" || utf8.RuneCountInString(p.ProcessName) > 255 ||
		utf8.RuneCountInString(p.Username) > 64 || utf8.RuneCountInString(p.CPUPercent) > 10 ||
		utf8.RuneCountInString(p.MemPercent) > 10 {
		return false
	}
	for _, field := range []string{p.ProcessName, p.Username, p.CPUPercent, p.MemPercent} {
		if strings.IndexByte(field, 0) >= 0 {
			return false
		}
	}
	return true
}
