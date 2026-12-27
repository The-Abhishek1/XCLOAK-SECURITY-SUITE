package services

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"xcloak-platform/database"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
)

// ErrAgentLimitExceeded is returned when a tenant has reached its plan/license endpoint cap.
var ErrAgentLimitExceeded = errors.New("agent limit reached for your active plan or license")

// RegisterAgent issues a fresh token after consuming the tenant's one-time enrollment credential.
func RegisterAgent(ctx context.Context, agent models.Agent, installToken string) (int, string, error) {
	if database.DB != nil && installToken != "" {
		var tid int
		if err := database.DB.QueryRowContext(ctx,
			`SELECT tenant_id FROM agent_install_tokens WHERE token = $1 AND NOT used`, installToken,
		).Scan(&tid); err == nil && tid > 0 {
			if !CheckAgentLimit(tid) {
				return 0, "", ErrAgentLimitExceeded
			}
		}
	}

	token, err := generateToken()
	if err != nil {
		return 0, "", err
	}

	agent.PlatformCategory = ClassifyOS(agent.OS)

	agentID, err := repositories.RegisterAgent(ctx, agent, installToken, token)
	if err != nil {
		return 0, "", err
	}

	return agentID, token, nil
}

func GetAgentByToken(token string) (*models.Agent, error) {
	return repositories.GetAgentByToken(token)
}

func GetAgents(tenantID int) ([]models.Agent, error) {
	return repositories.GetAgents(tenantID)
}

// GetAllAgents returns every agent across every tenant — for internal
// background jobs only, see repositories.GetAllAgents.
func GetAllAgents() ([]models.Agent, error) {
	return repositories.GetAllAgents()
}

func GetAgentByID(id string, tenantID int) (*models.Agent, error) {
	return repositories.GetAgentByID(id, tenantID)
}

func Heartbeat(ctx context.Context, req models.HeartbeatRequest, tenantID int, credentialDigest []byte) error {
	return repositories.UpdateAgentHeartbeat(ctx, req, tenantID, credentialDigest, ClassifyOS)
}

// RotateAgentToken generates a replacement and returns it only after the credential and audit commit.
func RotateAgentToken(ctx context.Context, agentID, tenantID int, rotatedBy string, expectedDigest []byte) (string, time.Time, error) {
	newToken, err := generateToken()
	if err != nil {
		return "", time.Time{}, err
	}
	rotatedAt, err := repositories.RotateAgentToken(ctx, agentID, tenantID, newToken, expectedDigest, rotatedBy)
	if err != nil {
		return "", time.Time{}, err
	}
	go PublishTenantAuditEvent(tenantID, "AGENT_TOKEN_ROTATED", fmt.Sprintf("token rotated for agent #%d", agentID), rotatedBy)
	return newToken, rotatedAt, nil
}

// generateToken produces a cryptographically random 32-byte hex token (64 chars).
func generateToken() (string, error) {

	b := make([]byte, 32)

	if _, err := rand.Read(b); err != nil {
		return "", err
	}

	return hex.EncodeToString(b), nil
}
