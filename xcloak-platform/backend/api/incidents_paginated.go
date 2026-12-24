package api

import (
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"xcloak-platform/repositories"
)

// GetIncidentsPaginated — GET /api/incidents/paginated
// Query: page, per_page, status, severity, q
func GetIncidentsPaginated(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))         // #nosec G104 -- error is intentionally ignored at this call site
	perPage, _ := strconv.Atoi(c.DefaultQuery("per_page", "25")) // #nosec G104 -- error is intentionally ignored at this call site
	status := c.Query("status")
	severity, query := c.Query("severity"), strings.TrimSpace(c.Query("q"))
	if utf8.RuneCountInString(query) > 160 {
		c.JSON(400, gin.H{"error": "search must be 160 characters or fewer"})
		return
	}

	result, err := repositories.GetIncidentsPaginated(c.Request.Context(), tenantIDFromContext(c), page, perPage, status, severity, query)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not load incidents"})
		return
	}

	c.JSON(200, result)
}
