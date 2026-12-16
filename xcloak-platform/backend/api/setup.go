package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"strings"

	"github.com/gin-gonic/gin"

	"xcloak-platform/auth"
	"xcloak-platform/database"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

const setupTenant = 1 // The initial tenant created by the schema migration.

var errAlreadyInitialized = errors.New("setup has already completed")

func SelfHostedSetupEnabled() bool {
	return os.Getenv("XCLOAK_SELF_HOSTED") == "true"
}

// SetupCodeRequired governs account bootstrap independently of transport.
func SetupCodeRequired() bool {
	return SelfHostedSetupEnabled() || os.Getenv("XCLOAK_REQUIRE_SETUP_CODE") == "true"
}

func SetupStatus(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	if !SetupCodeRequired() {
		c.JSON(http.StatusOK, gin.H{"enabled": false, "required": false})
		return
	}

	var initialized bool
	ctx := c.Request.Context()
	err := database.WithTenantTx(ctx, setupTenant, func(tx *sql.Tx) error {
		var err error
		initialized, err = repositories.InitialUserSetupComplete(ctx, tx, setupTenant)
		return err
	})
	if err != nil {
		slog.Error("setup status unavailable", "err", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Setup status is temporarily unavailable."})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"enabled": true, "required": !initialized, "release": os.Getenv("XCLOAK_RELEASE_VERSION"),
		"release_url": os.Getenv("XCLOAK_RELEASE_URL"),
	})
}

func CompleteSetup(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	if !SetupCodeRequired() {
		c.Status(http.StatusNotFound)
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
	var req struct {
		Code         string `json:"code" binding:"required,len=48"`
		Organization string `json:"organization" binding:"required,max=120"`
		Username     string `json:"username" binding:"required,min=3,max=50,alphanum"`
		Email        string `json:"email" binding:"required,email,max=254"`
		Password     string `json:"password" binding:"required,max=72"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.Organization) == "" || len(req.Password) > 72 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Enter a valid setup code, organization, username, email, and password."})
		return
	}
	expected, err := hex.DecodeString(os.Getenv("XCLOAK_SETUP_CODE_SHA256"))
	if err != nil || len(expected) != sha256.Size {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "The server operator must configure the setup code."})
		return
	}
	provided := sha256.Sum256([]byte(req.Code))
	if subtle.ConstantTimeCompare(expected, provided[:]) != 1 {
		c.JSON(http.StatusForbidden, gin.H{"error": "The setup code is incorrect."})
		return
	}

	policy, err := repositories.GetSecurityPolicy(setupTenant)
	if err != nil {
		slog.Error("setup password policy unavailable", "err", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Setup is temporarily unavailable."})
		return
	}
	if err := services.ValidatePasswordComplexity(req.Password, policy); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Couldn't prepare the administrator password."})
		return
	}

	ctx := c.Request.Context()
	err = database.WithTenantTx(ctx, setupTenant, func(tx *sql.Tx) error {
		// Serialize first-admin requests before deciding whether to write.
		var id int
		if err := tx.QueryRowContext(ctx, "SELECT id FROM tenants WHERE id = $1 FOR UPDATE", setupTenant).Scan(&id); err != nil {
			return err
		}
		initialized, err := repositories.InitialUserSetupComplete(ctx, tx, id)
		if err != nil {
			return err
		}
		if initialized {
			return errAlreadyInitialized
		}
		if _, err := tx.ExecContext(ctx, "UPDATE tenants SET name = $2, initial_setup_completed_at = now() WHERE id = $1", id, strings.TrimSpace(req.Organization)); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO users (tenant_id, username, email, password_hash, role, is_active)
			VALUES ($1, $2, $3, $4, 'admin', true)
		`, id, req.Username, strings.ToLower(req.Email), hash)
		return err
	})
	switch {
	case errors.Is(err, errAlreadyInitialized):
		c.JSON(http.StatusConflict, gin.H{"error": "Setup is complete. Sign in with your administrator account."})
	case err != nil:
		slog.Error("could not complete server setup", "err", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Setup couldn't be saved. Check the server logs and retry."})
	default:
		c.JSON(http.StatusCreated, gin.H{"ok": true})
	}
}
