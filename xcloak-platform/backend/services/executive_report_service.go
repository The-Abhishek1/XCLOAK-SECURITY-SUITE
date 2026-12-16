package services

import (
	"bytes"
	"context"
	"database/sql"
	"time"

	"github.com/google/uuid"

	"xcloak-platform/database"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
)

const ExecutiveReportID = "builtin-executive-report"

func BuildExecutiveMetrics(ctx context.Context, tenantID int) (models.ExecutiveMetrics, error) {
	var metrics models.ExecutiveMetrics
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"); err != nil {
			return err
		}
		var err error
		metrics, err = repositories.ReadExecutiveMetrics(ctx, tx, tenantID)
		return err
	})
	return metrics, err
}

func BuildExecutiveReport(ctx context.Context, tenantID int, name string) ([]byte, error) {
	metrics, err := BuildExecutiveMetrics(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := GenerateExecutivePDF(&buf, metrics, name); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func generateExecutiveArtifact(ctx context.Context, tid int, d rpeDelivery) (rpeArtifact, error) {
	start := time.Now().UTC()
	content, err := BuildExecutiveReport(ctx, tid, d.name)
	if err != nil {
		return rpeArtifact{}, err
	}
	artifact := rpeArtifact{ExecutionID: "EXC-" + uuid.NewString(), Name: d.name, Format: "pdf", Content: content}
	err = database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		return storeRPEArtifact(ctx, tx, tid, ExecutiveReportID, "scheduler", "scheduled", d.scheduleID, d.attemptID, start, artifact)
	})
	if err != nil {
		return rpeArtifact{}, err
	}
	return artifact, nil
}
