package api

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"xcloak-platform/models"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

// GetUsers — GET /api/users (admin only)
func GetUsers(c *gin.Context) {

	users, err := repositories.GetAllUsers(tenantIDFromContext(c))
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}

	if users == nil {
		users = []models.User{}
	}

	c.JSON(200, users)
}

// InviteUserHandler — POST /api/users/invite (admin only)
// Body: { "username": "...", "email": "...", "role": "analyst" }
// Creates the user in the caller's tenant and delivers a one-time setup link.
func InviteUserHandler(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
	var body struct {
		Username string `json:"username" binding:"required,max=100"`
		Email    string `json:"email" binding:"required,email,max=254"`
		Role     string `json:"role" binding:"required,max=50"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.Username) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "enter a username, email address, and role"})
		return
	}
	body.Username = strings.TrimSpace(body.Username)
	body.Email = strings.ToLower(body.Email)
	tenantID := tenantIDFromContext(c)
	if !services.IsValidRole(body.Role, tenantID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid user role"})
		return
	}

	invite, err := services.InviteUser(c.Request.Context(), body.Username, body.Email, body.Role, tenantID)
	switch {
	case errors.Is(err, services.ErrInvitationConflict):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	case err != nil:
		slog.Error("could not create user invitation", "tenant_id", tenantID, "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "unable to create invitation"})
		return
	}

	services.LogTenantEvent(tenantIDFromContext(c), "INVITE_USER", "Invited "+body.Username+" ("+body.Role+")", c.GetString("username"))
	if invite.Link != "" {
		c.JSON(http.StatusOK, gin.H{
			"invite_link": invite.Link, "expires_at": invite.ExpiresAt,
			"message": "Share the invitation link with " + body.Username,
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "Invite sent to " + body.Email, "expires_at": invite.ExpiresAt})
}

// UpdateUserRole — PUT /api/users/:id/role
// Body: { "role": "analyst" }
func UpdateUserRole(c *gin.Context) {

	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid user id"})
		return
	}

	var body struct {
		Role string `json:"role"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	if !services.IsValidRole(body.Role, tenantIDFromContext(c)) {
		c.JSON(400, gin.H{"error": "invalid role — must be admin, analyst, viewer, or an existing custom role"})
		return
	}

	if err := repositories.UpdateUserRole(c.Request.Context(), id, body.Role, tenantIDFromContext(c)); err != nil {
		writeUserChangeError(c, err)
		return
	}

	services.LogTenantEvent(tenantIDFromContext(c), "UPDATE_USER_ROLE", strconv.Itoa(id)+" -> "+body.Role, c.GetString("username"))

	c.JSON(200, gin.H{"message": "Role updated"})
}

// ToggleUserActive — PATCH /api/users/:id/toggle
func ToggleUserActive(c *gin.Context) {

	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid user id"})
		return
	}

	var body struct {
		Active *bool `json:"is_active"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Active == nil {
		c.JSON(400, gin.H{"error": "is_active must be true or false"})
		return
	}

	if err := repositories.SetUserActive(c.Request.Context(), id, *body.Active, tenantIDFromContext(c), c.GetString("role") == "admin"); err != nil {
		writeUserChangeError(c, err)
		return
	}

	services.LogTenantEvent(tenantIDFromContext(c), "SET_USER_ACTIVE", strconv.Itoa(id)+" active="+strconv.FormatBool(*body.Active), c.GetString("username"))
	c.JSON(200, gin.H{"message": "User status updated"})
}

// DeleteUser — DELETE /api/users/:id (admin only)
func DeleteUser(c *gin.Context) {

	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid user id"})
		return
	}

	// Prevent self-deletion
	callerID, _ := c.Get("user_id")
	if callerID != nil {
		if cid, ok := callerID.(float64); ok && int(cid) == id {
			c.JSON(400, gin.H{"error": "cannot delete your own account"})
			return
		}
	}

	if err := repositories.DeleteUser(c.Request.Context(), id, tenantIDFromContext(c), c.GetString("role") == "admin"); err != nil {
		writeUserChangeError(c, err)
		return
	}

	services.LogTenantEvent(tenantIDFromContext(c), "DELETE_USER", strconv.Itoa(id), c.GetString("username"))

	c.JSON(200, gin.H{"message": "User deleted"})
}

func writeUserChangeError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, repositories.ErrUserNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, repositories.ErrLastAdministrator):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case errors.Is(err, repositories.ErrAdministratorChangeDenied):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
	default:
		slog.Error("could not update user account", "tenant_id", tenantIDFromContext(c), "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "unable to update user account"})
	}
}
