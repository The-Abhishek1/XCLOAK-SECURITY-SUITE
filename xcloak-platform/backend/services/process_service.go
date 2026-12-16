package services

import (
	"context"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
)

func SaveProcesses(ctx context.Context, agentID, tenantID int, processes []models.Process,
) error {

	return repositories.SaveProcesses(ctx, agentID, tenantID, processes)
}
