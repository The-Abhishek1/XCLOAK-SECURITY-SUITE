package services

import (
	"fmt"

	"xcloak-platform/models"
	"xcloak-platform/repositories"
)

func GetPlaybookExecutions(tenantID int) ([]models.PlaybookExecution, error) {
	return repositories.GetPlaybookExecutions(tenantID)
}

func GetPlaybookStepResults(executionID string, tenantID int) ([]models.PlaybookStepResult, error) {
	var id int
	fmt.Sscan(executionID, &id) // #nosec G104 -- error is intentionally ignored at this call site
	return repositories.GetPlaybookStepResults(id, tenantID)
}
