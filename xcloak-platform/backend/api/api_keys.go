package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

// CreateAPIKeyHandler — POST /api/api-keys (admin only)
// Accepts a built-in or tenant custom role and an optional lifetime in days.
// expires_in_days is optional — omit/0 for a key that never expires.
func CreateAPIKeyHandler(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	if userIDFromContext(c) <= 0 {
		c.JSON(http.StatusForbidden, gin.H{"error": "sign in as an administrator to create an API key"})
		return
	}

	var body struct {
		Label         string `json:"label"`
		Role          string `json:"role"`
		ExpiresInDays int    `json:"expires_in_days"`
	}

	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid API key configuration"})
		return
	}
	body.Label = strings.TrimSpace(body.Label)
	if body.Label == "" || utf8.RuneCountInString(body.Label) > 80 || body.Role == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "enter a label of 1 to 80 characters and choose a role"})
		return
	}
	if body.ExpiresInDays < 0 || body.ExpiresInDays > 36500 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "expiration must be between 0 and 36500 days"})
		return
	}

	var expiresAt *time.Time
	if body.ExpiresInDays > 0 {
		t := time.Now().AddDate(0, 0, body.ExpiresInDays)
		expiresAt = &t
	}

	fullKey, key, err := services.CreateAPIKey(tenantIDFromContext(c), usernameFromContext(c), body.Label, body.Role, expiresAt)
	if errors.Is(err, repositories.ErrAPIKeyRoleNotFound) {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to create API key"})
		return
	}

	c.JSON(200, gin.H{
		"key":     fullKey, // shown exactly once — never retrievable again
		"api_key": key,
	})
}

// GetAPIKeysHandler — GET /api/api-keys (manage_api_keys)
func GetAPIKeysHandler(c *gin.Context) {
	c.Header("Cache-Control", "no-store")

	keys, err := services.GetAPIKeys(tenantIDFromContext(c))
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to list API keys"})
		return
	}

	c.JSON(200, keys)
}

// RevokeAPIKeyHandler — DELETE /api/api-keys/:id (manage_api_keys)
func RevokeAPIKeyHandler(c *gin.Context) {

	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(400, gin.H{"error": "invalid key id"})
		return
	}

	if err := services.RevokeAPIKey(id, tenantIDFromContext(c), usernameFromContext(c)); err != nil {
		if errors.Is(err, repositories.ErrAPIKeyNotFound) {
			c.JSON(404, gin.H{"error": "api key not found"})
			return
		}
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to revoke API key"})
		return
	}

	c.JSON(200, gin.H{"message": "api key revoked"})
}
