package services

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jung-kurt/gofpdf"
	"github.com/lib/pq"

	"xcloak-platform/database"
)

var ErrRPEReportNotFound = errors.New("saved report not found")

type rpeMetric struct {
	Key   string `json:"key"`
	Name  string `json:"name"`
	Value any    `json:"value"`
}

type RPEReportSnapshot struct {
	Title           string         `json:"title"`
	GeneratedAt     time.Time      `json:"generated_at"`
	GeneratedBy     string         `json:"generated_by"`
	Classification  string         `json:"classification"`
	Summary         string         `json:"executive_summary"`
	KeyMetrics      map[string]any `json:"key_metrics"`
	Recommendations []string       `json:"recommendations"`
	Metrics         []rpeMetric    `json:"-"`
	Company         string         `json:"company,omitempty"`
	Accent          string         `json:"accent,omitempty"`
	PeriodDays      int            `json:"period_days,omitempty"`
	Sections        []rpeSection   `json:"sections,omitempty"`
}

type rpeArtifact struct {
	ExecutionID string
	Name        string
	Format      string
	Content     []byte
}

func safeRPECSVCell(value string) string {
	trimmed := strings.TrimSpace(value)
	if strings.HasPrefix(value, "\t") || strings.HasPrefix(value, "\r") || strings.HasPrefix(value, "\n") ||
		(trimmed != "" && strings.ContainsRune("=+-@", rune(trimmed[0]))) {
		return "'" + value
	}
	return value
}

func renderRPEReport(report RPEReportSnapshot, format string) ([]byte, string, error) {
	var out bytes.Buffer
	switch format {
	case "json":
		raw, err := json.MarshalIndent(report, "", "  ")
		return raw, "json", err
	case "csv":
		c := csv.NewWriter(&out)
		he := []string{"metric", "value"}
		if len(report.Sections) > 0 {
			he = []string{"section", "metric", "value"}
		}
		if err := c.Write(he); err != nil {
			return nil, "", err
		}
		if len(report.Sections) > 0 {
			for _, section := range report.Sections {
				if section.Summary != "" {
					if err := c.Write([]string{safeRPECSVCell(section.Key), "summary", safeRPECSVCell(section.Summary)}); err != nil {
						return nil, "", err
					}
				}
				for _, metric := range section.Metrics {
					if err := c.Write([]string{safeRPECSVCell(section.Key), safeRPECSVCell(metric.Key), safeRPECSVCell(rpeMetricValue(metric.Value))}); err != nil {
						return nil, "", err
					}
				}
			}
		} else {
			for _, metric := range report.Metrics {
				if err := c.Write([]string{safeRPECSVCell(metric.Key), safeRPECSVCell(rpeMetricValue(metric.Value))}); err != nil {
					return nil, "", err
				}
			}
		}
		c.Flush()
		return out.Bytes(), "csv", c.Error()
	case "pdf":
		pdf := gofpdf.New("P", "mm", "A4", "")
		pdf.AddPage()
		text := pdf.UnicodeTranslatorFromDescriptor("")
		pdf.SetFont("Helvetica", "B", 18)
		pdf.MultiCell(0, 9, text(report.Title), "", "L", false)
		pdf.SetFont("Helvetica", "", 11)
		pdf.MultiCell(0, 6, text("XCloak security summary · "+report.GeneratedAt.Format(time.RFC3339)), "", "L", false)
		if report.Company != "" {
			pdf.MultiCell(0, 6, text(report.Company), "", "L", false)
		}
		if len(report.Sections) > 0 {
			accent, err := strconv.ParseUint(strings.TrimPrefix(report.Accent, "#"), 16, 24)
			if err == nil {
				pdf.SetDrawColor(int(accent>>16), int(accent>>8&255), int(accent&255))
				pdf.SetLineWidth(0.8)
				pdf.Line(10, pdf.GetY()+2, 200, pdf.GetY()+2)
			}
			pdf.Ln(5)
			for _, section := range report.Sections {
				pdf.SetFont("Helvetica", "B", 12)
				pdf.MultiCell(0, 7, text(section.Title), "", "L", false)
				pdf.SetFont("Helvetica", "", 11)
				if section.Summary != "" {
					pdf.MultiCell(0, 6, text(section.Summary), "", "L", false)
				}
				for _, metric := range section.Metrics {
					pdf.MultiCell(0, 6, text(metric.Name+": "+rpeMetricValue(metric.Value)), "", "L", false)
				}
				pdf.Ln(3)
			}
		} else {
			pdf.MultiCell(0, 6, text(report.Summary), "", "L", false)
			pdf.Ln(5)
			for _, metric := range report.Metrics {
				pdf.MultiCell(0, 6, text(metric.Name+": "+rpeMetricValue(metric.Value)), "", "L", false)
			}
		}
		err := pdf.Output(&out)
		return out.Bytes(), "pdf", err
	default:
		fmt.Fprintf(&out, "%s\nGenerated %s by %s\nClassification: %s\n",
			report.Title, report.GeneratedAt.Format(time.RFC3339), report.GeneratedBy, report.Classification)
		if report.Company != "" {
			fmt.Fprintln(&out, report.Company)
		}
		for _, section := range report.Sections {
			fmt.Fprintf(&out, "\n%s\n", strings.ToUpper(section.Title))
			if section.Summary != "" {
				fmt.Fprintln(&out, section.Summary)
			}
			for _, metric := range section.Metrics {
				fmt.Fprintf(&out, "%s: %s\n", metric.Name, rpeMetricValue(metric.Value))
			}
		}
		if len(report.Sections) == 0 {
			fmt.Fprintf(&out, "\nEXECUTIVE SUMMARY\n%s\n\nKEY METRICS\n", report.Summary)
			for _, metric := range report.Metrics {
				fmt.Fprintf(&out, "%s: %s\n", metric.Name, rpeMetricValue(metric.Value))
			}
		}
		return out.Bytes(), "txt", nil
	}
}

func rpeMetricValue(value any) string {
	switch v := value.(type) {
	case nil:
		return "Unavailable"
	case float64:
		return strconv.FormatFloat(v, 'f', 1, 64)
	default:
		return fmt.Sprint(v)
	}
}

func generateRPEArtifact(ctx context.Context, tid int, reportID, actor, format, trigger, scheduleID string, attemptID int64) (rpeArtifact, error) {
	var err error
	for range 3 {
		var artifact rpeArtifact
		artifact, err = storeRPESnapshot(ctx, tid, reportID, actor, format, trigger, scheduleID, attemptID)
		var pg *pq.Error
		if !errors.As(err, &pg) || (pg.Code != "40001" && pg.Code != "40P01") {
			return artifact, err
		}
	}
	return rpeArtifact{}, err
}

func storeRPESnapshot(ctx context.Context, tid int, reportID, actor, format, trigger, scheduleID string, attemptID int64) (rpeArtifact, error) {
	var artifact rpeArtifact
	start := time.Now().UTC()
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"); err != nil {
			return err
		}
		var title string
		var raw []byte
		err := tx.QueryRowContext(ctx, `SELECT name,layout FROM rpe_reports WHERE tenant_id=$1 AND report_id=$2 FOR UPDATE`,
			tid, reportID).Scan(&title, &raw)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrRPEReportNotFound
		}
		if err != nil {
			return err
		}
		var layout *RPELayout
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &layout); err != nil {
				return err
			}
			if err := layout.Validate(); err != nil {
				return err
			}
		}
		snapshot, err := buildRPESnapshot(ctx, tx, tid, title, actor, start, layout)
		if err != nil {
			return err
		}
		content, extension, err := renderRPEReport(snapshot, format)
		if err != nil {
			return err
		}
		artifact = rpeArtifact{ExecutionID: "EXC-" + uuid.NewString(), Name: snapshot.Title, Format: extension, Content: content}
		if err := storeRPEArtifact(ctx, tx, tid, reportID, actor, trigger, scheduleID, attemptID, start, artifact); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE rpe_reports SET last_generated_at=now() AT TIME ZONE 'UTC',last_generated_by=$1,
			generation_count=COALESCE(generation_count,0)+1,updated_at=now() AT TIME ZONE 'UTC'
			WHERE tenant_id=$2 AND report_id=$3`, actor, tid, reportID); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return rpeArtifact{}, err
	}
	return artifact, nil
}

func storeRPEArtifact(ctx context.Context, tx *sql.Tx, tid int, reportID, actor, trigger, scheduleID string,
	attemptID int64, start time.Time, artifact rpeArtifact) error {
	extension, content := artifact.Format, artifact.Content
	url := "/api/rpe/download/" + artifact.ExecutionID
	if _, err := tx.ExecContext(ctx, `INSERT INTO rpe_executions
			(tenant_id,execution_id,report_id,report_name,schedule_id,started_at,completed_at,duration_ms,status,
			export_format,triggered_by,executed_by,file_size_bytes,download_url)
			VALUES ($1,$2,$3,$4,NULLIF($5,''),$6,now() AT TIME ZONE 'UTC',$7,'completed',$8,$9,$10,$11,$12)`,
		tid, artifact.ExecutionID, reportID, artifact.Name, scheduleID, start, time.Since(start).Milliseconds(), extension, trigger, actor, len(content), url); err != nil {
		return err
	}
	var binary []byte
	var legacy string
	if extension == "pdf" {
		binary = content
	} else {
		legacy = string(content)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO rpe_exports
			(tenant_id,export_id,report_id,report_name,execution_id,format,file_size_bytes,exported_by,download_url,content,binary_content)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, tid, "EXP-"+uuid.NewString(), reportID, artifact.Name, artifact.ExecutionID,
		extension, len(content), actor, url, legacy, binary); err != nil {
		return err
	}
	if attemptID != 0 {
		var linkedID int64
		if err := tx.QueryRowContext(ctx, `UPDATE rpe_deliveries SET execution_id=$1
				WHERE tenant_id=$2 AND id=$3 AND status='running' RETURNING id`, artifact.ExecutionID, tid, attemptID).Scan(&linkedID); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO rpe_audit (tenant_id,action,object_type,object_id,object_name,actor,details)
			VALUES ($1,'report_generated','report',$2,$3,$4,$5)`, tid, reportID, artifact.Name, actor, "Format: "+extension); err != nil {
		return err
	}
	if attemptID != 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO rpe_notifications (tenant_id,event_type,title,message,report_id,report_name)
			VALUES ($1,'report_generated','Report Generated',$2,$3,$4)`, tid, "Generated: "+artifact.Name, reportID, artifact.Name)
	return err
}

func GenerateRPEReport(ctx context.Context, tid int, reportID, actor, format string) (string, error) {
	artifact, err := generateRPEArtifact(ctx, tid, reportID, actor, format, "manual", "", 0)
	return artifact.ExecutionID, err
}
