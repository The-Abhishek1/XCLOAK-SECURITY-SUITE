package services

import (
	"fmt"
	"time"

	"xcloak-platform/models"
	"xcloak-platform/repositories"
)

func CreateCase(req models.Case, userID int, username string) (models.Case, error) {
	req.Status = "open"
	req.Phase = "identification"
	req.SLAHours = repositories.SLAHoursForSeverity(req.Severity)
	t := repositories.SLABreachTime(req.Severity)
	req.SLABreachAt = &t

	c, err := repositories.CreateCase(req)
	if err != nil {
		return c, err
	}

	repositories.AddCaseComment(models.CaseComment{ // #nosec G104 -- error is intentionally ignored at this call site
		CaseID:   c.ID,
		Username: "system",
		Body:     fmt.Sprintf("Case created by %s. SLA: %dh (breach at %s).", username, req.SLAHours, t.Format(time.RFC3339)),
		IsSystem: true,
	})
	return c, nil
}

func UpdateCase(req models.Case, username string) error {
	old, err := repositories.GetCaseByID(req.ID, req.TenantID)
	if err != nil {
		return err
	}

	if req.Status == "closed" && old.Status != "closed" && req.ClosedAt == nil {
		now := time.Now()
		req.ClosedAt = &now
	}

	if err := repositories.UpdateCase(req); err != nil {
		return err
	}

	// System comment on status/phase change
	if old.Status != req.Status || old.Phase != req.Phase {
		msg := fmt.Sprintf("%s changed status to %q (phase: %s).", username, req.Status, req.Phase)
		repositories.AddCaseComment(models.CaseComment{ // #nosec G104 -- error is intentionally ignored at this call site
			CaseID:   req.ID,
			Username: "system",
			Body:     msg,
			IsSystem: true,
		})
	}
	return nil
}

// StartSLAChecker runs every 5 minutes, marks breached cases and adds a system comment.
func StartSLAChecker() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		cases, err := repositories.FindCasesBreachingSLA()
		if err != nil {
			continue
		}
		for _, c := range cases {
			repositories.MarkCaseSLABreached(c.ID)          // #nosec G104 -- error is intentionally ignored at this call site
			repositories.AddCaseComment(models.CaseComment{ // #nosec G104 -- error is intentionally ignored at this call site
				CaseID:   c.ID,
				Username: "system",
				Body:     fmt.Sprintf("⚠ SLA BREACH: %s case exceeded %dh SLA threshold.", c.Severity, repositories.SLAHoursForSeverity(c.Severity)),
				IsSystem: true,
			})
		}
	}
}
