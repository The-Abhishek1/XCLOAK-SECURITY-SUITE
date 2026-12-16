package services

import (
	"context"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
)

func SaveConnections(ctx context.Context, agentID, tenantID int, connections []models.Connection,
) error {

	err := repositories.SaveConnections(ctx, agentID, tenantID, connections)

	if err != nil {
		return err
	}

	for _, conn := range connections {

		if IsKafkaEnabled() {
			PublishConnectionMatchJob(conn)
		} else {
			CheckConnectionIOC(conn)
		}
	}

	return nil
}
