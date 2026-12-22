package api

import (
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"

	"xcloak-platform/models"
	"xcloak-platform/services"
)

// RunHunt — POST /api/hunt/run (and read-only GET /api/hunt/run)
// Body: { "query_type": "process", "query_text": "nmap", "save": true, "name": "Nmap scan" }
func RunHunt(c *gin.Context) {

	var body struct {
		QueryType string `json:"query_type"`
		QueryText string `json:"query_text"`
		Save      bool   `json:"save"`
		Name      string `json:"name"`
	}

	if err := c.ShouldBindJSON(&body); err != nil || body.QueryType == "" || body.QueryText == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "query_type and query_text are required"})
		return
	}

	roleVal, _ := c.Get("role")
	role, _ := roleVal.(string)
	isDemoVal, _ := c.Get("is_demo")
	isDemo, _ := isDemoVal.(bool)

	if body.Save {
		if c.Request.Method == http.MethodGet {
			c.JSON(http.StatusBadRequest, gin.H{"error": "saving hunt queries is not allowed on GET requests"})
			return
		}
		if isDemo || role == "" || role == "viewer" {
			c.JSON(http.StatusForbidden, gin.H{"error": "write access required to save hunt queries"})
			return
		}
	}

	queryID := 0
	tenantID := tenantIDFromContext(c)

	if body.Save {
		name := body.Name
		if name == "" {
			name = body.QueryType + ": " + body.QueryText
		}
		saved, err := services.SaveHuntQuery(models.HuntQuery{
			Name:      name,
			QueryType: body.QueryType,
			QueryText: body.QueryText,
			CreatedBy: usernameFromContext(c),
		}, tenantID)
		if err == nil {
			queryID = saved.ID
		}
	}

	result, err := services.RunHuntQueryForRole(queryID, body.QueryType, body.QueryText, tenantID, role)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, result)
}

// GetHuntQueries — GET /api/hunt/queries
func GetHuntQueries(c *gin.Context) {
	queries, err := services.GetHuntQueries(tenantIDFromContext(c))
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	if queries == nil {
		queries = []models.HuntQuery{}
	}
	c.JSON(200, queries)
}

// RerunHuntQuery — POST /api/hunt/queries/:id/run
func RerunHuntQuery(c *gin.Context) {
	id := c.Param("id")
	tenantID := tenantIDFromContext(c)
	roleVal, _ := c.Get("role")
	role, _ := roleVal.(string)

	q, err := services.GetHuntQueryByID(id, tenantID)
	if err != nil {
		c.JSON(404, gin.H{"error": "query not found"})
		return
	}

	result, err := services.RunHuntQueryForRole(q.ID, q.QueryType, q.QueryText, tenantID, role)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}

	c.JSON(200, result)
}

// DeleteHuntQuery — DELETE /api/hunt/queries/:id
func DeleteHuntQuery(c *gin.Context) {
	if err := services.DeleteHuntQuery(c.Param("id"), tenantIDFromContext(c)); err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(200, gin.H{"message": "deleted"})
}

// PromoteHuntToSigmaRule — POST /api/sigma/rules/from-hunt
// Creates a Sigma rule seeded from a hunt query result.
func PromoteHuntToSigmaRule(c *gin.Context) {
	var body struct {
		Name      string `json:"name"       binding:"required"`
		QueryType string `json:"query_type"`
		QueryText string `json:"query_text" binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	rule := models.SigmaRule{
		Title:       body.Name,
		Description: fmt.Sprintf("Promoted from hunt: %s query %q", body.QueryType, body.QueryText),
		Status:      "experimental",
		Severity:    "medium",
		Keywords:    []string{body.QueryText},
		Condition:   "keywords",
		Enabled:     false,
	}

	if err := services.CreateSigmaRule(rule, tenantIDFromContext(c)); err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(201, gin.H{"message": "detection rule created"})
}
