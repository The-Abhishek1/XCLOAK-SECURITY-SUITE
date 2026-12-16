package api

import (
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"xcloak-platform/models"
	"xcloak-platform/repositories"
)

// agentOwnedBy404 verifies agentID belongs to the caller's tenant, writing
// a 404 and returning false if not (or if the agent doesn't exist at all —
// the two cases are indistinguishable to the caller by design).
func agentOwnedBy404(c *gin.Context, agentID string) bool {
	if _, err := repositories.GetAgentByID(agentID, tenantIDFromContext(c)); err != nil {
		c.JSON(404, gin.H{"error": "agent not found"})
		return false
	}
	return true
}

// GetAgentProcesses returns the latest process inventory for an authenticated tenant.
func GetAgentProcesses(c *gin.Context) {
	id, query, view, ok := readInventoryQuery(c, 500)
	if !ok {
		return
	}
	query.MetadataOnly = c.GetString("role") == "viewer"
	snapshot, err := repositories.GetAgentProcessSnapshot(c.Request.Context(), id, tenantIDFromContext(c), query)
	if err != nil {
		writeInventoryReadError(c, err, id, "process")
		return
	}
	if view {
		markInventoryFreshness(&snapshot.InventorySnapshotPage, 6*time.Minute)
		c.JSON(http.StatusOK, snapshot)
		return
	}
	c.JSON(http.StatusOK, snapshot.Processes)
}

// GetAgentConnections returns the endpoint's latest socket snapshot.
func GetAgentConnections(c *gin.Context) {
	id, query, view, ok := readInventoryQuery(c, 200)
	if !ok {
		return
	}
	snapshot, err := repositories.GetAgentConnectionSnapshot(c.Request.Context(), id, tenantIDFromContext(c), query)
	if err != nil {
		writeInventoryReadError(c, err, id, "connection")
		return
	}
	if view {
		markInventoryFreshness(&snapshot.InventorySnapshotPage, 6*time.Minute)
		c.JSON(http.StatusOK, snapshot)
		return
	}
	c.JSON(http.StatusOK, snapshot.Connections)
}

func readInventoryQuery(c *gin.Context, legacyLimit int) (int, repositories.InventorySnapshotQuery, bool, bool) {
	c.Header("Cache-Control", "private, no-store")
	id, err := strconv.ParseInt(c.Param("id"), 10, 32)
	query := repositories.InventorySnapshotQuery{Page: 1, Limit: legacyLimit}
	if err != nil || id <= 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "agent not found"})
		return 0, query, false, false
	}
	view := c.Query("view") == "snapshot"
	if view {
		query.Search, query.Snapshot = strings.TrimSpace(c.Query("q")), c.Query("snapshot")
		page, pageErr := strconv.ParseUint(c.DefaultQuery("page", "1"), 10, 31)
		limit, limitErr := strconv.ParseUint(c.DefaultQuery("limit", "200"), 10, 16)
		if pageErr != nil || limitErr != nil || page == 0 || limit == 0 || limit > 200 ||
			(page > 1 && query.Snapshot == "") || len(query.Snapshot) > 128 ||
			!utf8.ValidString(query.Search) || strings.IndexByte(query.Search, 0) >= 0 ||
			len(query.Search) > 512 || utf8.RuneCountInString(query.Search) > 128 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid inventory snapshot page or search"})
			return 0, query, false, false
		}
		query.Page, query.Limit = int(page), int(limit)
	}
	return int(id), query, view, true
}

func writeInventoryReadError(c *gin.Context, err error, id int, kind string) {
	switch {
	case errors.Is(err, sql.ErrNoRows):
		c.JSON(http.StatusNotFound, gin.H{"error": "agent not found"})
	case errors.Is(err, repositories.ErrInventorySnapshotChanged):
		c.JSON(http.StatusConflict, gin.H{
			"code": kind + "_snapshot_changed", "error": "a newer " + kind + " snapshot is available",
		})
	default:
		slog.Error("inventory snapshot read failed", "kind", kind, "agent_id", id, "tenant_id", tenantIDFromContext(c), "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "unable to read " + kind + " snapshot"})
	}
}

func markInventoryFreshness(snapshot *models.InventorySnapshotPage, staleAfter time.Duration) {
	switch {
	case snapshot.ReceivedAt == nil:
		snapshot.Status = "awaiting_snapshot"
	case time.Since(*snapshot.ReceivedAt) > staleAfter:
		snapshot.Status = "stale"
	default:
		snapshot.Status = "current"
	}
}

// GetAgentUsersList returns all OS users for an agent.
// Route: GET /api/agents/:id/users
func GetAgentUsersList(c *gin.Context) {

	id := c.Param("id")
	if !agentOwnedBy404(c, id) {
		return
	}

	rows, err := repositories.GetUsersByAgent(id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	if rows == nil {
		rows = []models.Users{}
	}

	c.JSON(http.StatusOK, rows)
}

// GetAgentPackagesList returns the package inventory for an authenticated tenant.
// Route: GET /api/agents/:id/packages
func GetAgentPackagesList(c *gin.Context) {
	id, query, view, ok := readInventoryQuery(c, 500)
	if !ok {
		return
	}
	if view {
		snapshot, err := repositories.GetAgentPackageSnapshot(c.Request.Context(), id, tenantIDFromContext(c), query)
		if err != nil {
			writeInventoryReadError(c, err, id, "package")
			return
		}
		markInventoryFreshness(&snapshot.InventorySnapshotPage, 6*time.Hour+time.Minute)
		c.JSON(http.StatusOK, snapshot)
		return
	}

	if !agentOwnedBy404(c, strconv.Itoa(id)) {
		return
	}
	rows, err := repositories.GetAgentPackagesList(strconv.Itoa(id))
	if err != nil {
		writeInventoryReadError(c, err, id, "package")
		return
	}

	if rows == nil {
		rows = []models.Package{}
	}

	c.JSON(http.StatusOK, rows)
}
