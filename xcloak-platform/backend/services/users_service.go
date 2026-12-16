package services

import (
	"context"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
)

func SaveUsers(ctx context.Context, agentID, tenantID int, users []models.Users,
) error {

	return repositories.SaveUsers(ctx, agentID, tenantID, users)
}
