package services

import (
	"context"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
)

func SavePackages(ctx context.Context, agentID, tenantID int, packages []models.Package,
) error {

	return repositories.SavePackages(ctx, agentID, tenantID, packages)
}
