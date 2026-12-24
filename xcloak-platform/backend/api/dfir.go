package api

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"

	"xcloak-platform/models"
	"xcloak-platform/services"
)

func ListForensicCollections(c *gin.Context) {
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50")) // #nosec G104 -- error is intentionally ignored at this call site
	cols, err := services.ListForensicCollections(tenantIDFromContext(c), limit)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	if cols == nil {
		cols = []models.ForensicCollection{}
	}
	c.JSON(http.StatusOK, cols)
}

func TriggerForensicCollection(c *gin.Context) {
	var body struct {
		AgentID       int      `json:"agent_id"`
		IncidentID    *int     `json:"incident_id"`
		Label         string   `json:"label"`
		ArtifactTypes []string `json:"artifact_types"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if body.AgentID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "agent_id required"})
		return
	}
	validatedArtifacts, err := services.ValidateForensicArtifactTypes(body.ArtifactTypes)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	tenantID := tenantIDFromContext(c)
	if !agentBelongsToTenant(body.AgentID, tenantID) {
		c.JSON(http.StatusNotFound, gin.H{"error": "agent not found"})
		return
	}
	if body.Label == "" {
		body.Label = "Forensic Collection"
	}
	id, err := services.TriggerForensicCollection(
		body.AgentID, tenantID, body.IncidentID,
		body.Label, usernameFromContext(c), validatedArtifacts,
	)
	if err != nil {
		if errors.Is(err, services.ErrInvalidArtifactType) {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"collection_id": id})
}

func GetCollectionArtifacts(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	artifacts, err := services.GetCollectionArtifacts(id, tenantIDFromContext(c))
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	if artifacts == nil {
		artifacts = []models.ForensicArtifact{}
	}
	c.JSON(http.StatusOK, artifacts)
}

func GetForensicTimeline(c *gin.Context) {
	incidentID, _ := strconv.Atoi(c.Param("incident_id")) // #nosec G104 -- error is intentionally ignored at this call site
	events, err := services.BuildForensicTimeline(incidentID, tenantIDFromContext(c))
	if err != nil {
		c.JSON(404, gin.H{"error": err.Error()})
		return
	}
	if events == nil {
		events = []models.ForensicTimelineEvent{}
	}
	c.JSON(http.StatusOK, events)
}

// ── Alert Clustering ───────────────────────────────────────────────────────

func ListAlertClusters(c *gin.Context) {
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100")) // #nosec G104 -- error is intentionally ignored at this call site
	clusters, err := services.GetAlertClusters(tenantIDFromContext(c), limit)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	if clusters == nil {
		clusters = []models.AlertCluster{}
	}
	c.JSON(http.StatusOK, clusters)
}

func GetClusterAlerts(c *gin.Context) {
	_, members, ok := clusterEvidence(c)
	if ok {
		c.JSON(http.StatusOK, members)
	}
}

func SuppressCluster(c *gin.Context) {
	id, ok := clusterRequestID(c)
	if !ok {
		return
	}
	if err := services.SetClusterStatus(c.Request.Context(), tenantIDFromContext(c), id, "suppressed"); err != nil {
		writeClusterError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "suppressed"})
}

func TriggerClustering(c *gin.Context) {
	run, err := services.ClusterAlerts(c.Request.Context(), tenantIDFromContext(c))
	if err != nil {
		writeClusterError(c, err)
		return
	}
	c.JSON(http.StatusOK, run)
}

// ── Framework Compliance ───────────────────────────────────────────────────

func GetFrameworkAssessment(c *gin.Context) {
	framework := c.Param("framework")
	tenantID := tenantIDFromContext(c)
	result, err := services.AssessFramework(framework, tenantID)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, result)
}

func GetAllFrameworkAssessments(c *gin.Context) {
	results := services.AssessAllFrameworks(tenantIDFromContext(c))
	c.JSON(http.StatusOK, results)
}
