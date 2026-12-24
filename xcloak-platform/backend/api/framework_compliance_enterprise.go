package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"xcloak-platform/database"
	"xcloak-platform/services"
)

// ── helpers ─────────────────────────────────────────────────────────────────

func insertFCEAudit(ctx context.Context, tx *sql.Tx, tid int, action, objType, objID, objName, actor, details string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO fce_audit
		(tenant_id,action,object_type,object_id,object_name,actor,details)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`, tid, action, objType, objID, objName, actor, details)
	return err
}

func fceNullStr(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}

// ── dashboard ───────────────────────────────────────────────────────────────

func GetFCEDashboard(c *gin.Context) {
	ctx, tid := c.Request.Context(), tenantIDFromContext(c)
	var total, active, assessed, passed, failed, unreviewed, critical, open, overdue, score int
	var breakdown, lowest json.RawMessage

	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `
			WITH frameworks AS (
				SELECT framework_id,name,is_active,last_assessment_at,overall_score,
				       passed_controls,failed_controls,not_assessed,COALESCE(compliance_status,'not_assessed') AS status
				FROM fce_frameworks WHERE tenant_id=$1
			), results AS (
				SELECT * FROM frameworks WHERE is_active AND last_assessment_at IS NOT NULL
			), grouped AS (
				SELECT status,count(*) AS count FROM frameworks WHERE is_active GROUP BY status
			), lowest AS (
				SELECT framework_id,name,COALESCE(overall_score,0) AS overall_score,
				       COALESCE(failed_controls,0) AS failed_controls,status AS compliance_status
				FROM results ORDER BY overall_score,framework_id LIMIT 5
			), remediations AS (
				SELECT due_date FROM fce_remediations WHERE tenant_id=$1 AND COALESCE(status,'open') NOT IN ('closed','cancelled')
			)
			SELECT (SELECT count(*) FROM frameworks),
			       (SELECT count(*) FROM frameworks WHERE is_active),
			       count(*),COALESCE(floor(avg(overall_score)),0)::integer,
			       COALESCE(sum(passed_controls),0),COALESCE(sum(failed_controls),0),COALESCE(sum(not_assessed),0),
			       (SELECT count(*) FROM fce_controls c JOIN frameworks f ON f.framework_id=c.framework_id
			        WHERE c.tenant_id=$1 AND f.is_active AND c.risk_level='critical' AND c.assessment_status='failed'),
			       (SELECT count(*) FROM remediations),
			       (SELECT count(*) FROM remediations WHERE due_date < (NOW() AT TIME ZONE 'UTC')::date),
			       (SELECT COALESCE(jsonb_agg(to_jsonb(g) ORDER BY g.status),'[]'::jsonb) FROM grouped g),
			       (SELECT COALESCE(jsonb_agg(to_jsonb(l) ORDER BY l.overall_score,l.framework_id),'[]'::jsonb) FROM lowest l)
			FROM results
		`, tid).Scan(&total, &active, &assessed, &score, &passed, &failed, &unreviewed, &critical, &open, &overdue, &breakdown, &lowest)
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load the framework dashboard"})
		return
	}

	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, gin.H{
		"can_manage":       services.HasPermission(c.GetString("role"), tid, "manage_compliance"),
		"total_frameworks": total, "active_frameworks": active, "assessed_frameworks": assessed,
		"overall_score": score, "passed_controls": passed, "failed_controls": failed,
		"not_assessed": unreviewed, "critical_findings": critical, "open_remediations": open,
		"overdue_count": overdue, "status_breakdown": breakdown, "bottom_frameworks": lowest,
	})
}

// ── frameworks ───────────────────────────────────────────────────────────────

func GetFCEFrameworks(c *gin.Context) {
	tid := tenantIDFromContext(c)
	category := c.Query("category")
	q := `SELECT id, framework_id, name, version, category, description, total_controls,
		  passed_controls, failed_controls, not_applicable, not_assessed, overall_score,
		  compliance_status, last_assessment_at, next_assessment_at, owner, is_active,
		  is_builtin, tags, created_at, updated_at
		  FROM fce_frameworks WHERE tenant_id=$1`
	args := []interface{}{tid}
	if category != "" {
		q += ` AND category=$2`
		args = append(args, category)
	}
	q += ` ORDER BY category, overall_score ASC`

	type Row struct {
		ID               int        `json:"id"`
		FrameworkID      string     `json:"framework_id"`
		Name             string     `json:"name"`
		Version          string     `json:"version"`
		Category         string     `json:"category"`
		Description      *string    `json:"description"`
		TotalControls    int        `json:"total_controls"`
		PassedControls   int        `json:"passed_controls"`
		FailedControls   int        `json:"failed_controls"`
		NotApplicable    int        `json:"not_applicable"`
		NotAssessed      int        `json:"not_assessed"`
		OverallScore     int        `json:"overall_score"`
		ComplianceStatus string     `json:"compliance_status"`
		LastAssessment   *time.Time `json:"last_assessment_at"`
		NextAssessment   *time.Time `json:"next_assessment_at"`
		Owner            *string    `json:"owner"`
		IsActive         bool       `json:"is_active"`
		IsBuiltin        bool       `json:"is_builtin"`
		Tags             string     `json:"tags"`
		CreatedAt        time.Time  `json:"created_at"`
		UpdatedAt        time.Time  `json:"updated_at"`
	}
	result := []Row{}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r Row
			rows.Scan(&r.ID, &r.FrameworkID, &r.Name, &r.Version, &r.Category, &r.Description, // #nosec G104 -- error is intentionally ignored at this call site
				&r.TotalControls, &r.PassedControls, &r.FailedControls, &r.NotApplicable, &r.NotAssessed,
				&r.OverallScore, &r.ComplianceStatus, &r.LastAssessment, &r.NextAssessment,
				&r.Owner, &r.IsActive, &r.IsBuiltin, &r.Tags, &r.CreatedAt, &r.UpdatedAt)
			result = append(result, r)
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, result)
}

func PostFCEFramework(c *gin.Context) {
	tid := tenantIDFromContext(c)
	actor := usernameFromContext(c)
	var body struct {
		Name        string `json:"name" binding:"required,max=240"`
		Version     string `json:"version"`
		Category    string `json:"category" binding:"omitempty,oneof=security cloud privacy financial healthcare custom"`
		Description string `json:"description"`
		Owner       string `json:"owner"`
		Tags        string `json:"tags"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.Name) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "name required"})
		return
	}
	if body.Category == "" {
		body.Category = "custom"
	}
	if body.Version == "" {
		body.Version = "1.0"
	}
	if body.Tags == "" {
		body.Tags = "[]"
	}
	body.Name = strings.TrimSpace(body.Name)
	fid := "FWK-" + uuid.NewString()
	ctx := c.Request.Context()
	var id int
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx,
			`INSERT INTO fce_frameworks (tenant_id,framework_id,name,version,category,description,owner,tags)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
			tid, fid, body.Name, body.Version, body.Category,
			fceNullStr(body.Description), fceNullStr(body.Owner), body.Tags,
		).Scan(&id)
		if err != nil {
			return err
		}
		return insertFCEAudit(ctx, tx, tid, "framework_added", "framework", fid, body.Name, actor,
			fmt.Sprintf("Category: %s, Version: %s", body.Category, body.Version))
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not create the framework"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"id": id, "framework_id": fid})
}

func PatchFCEFramework(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	var body struct {
		Name        *string `json:"name" binding:"omitempty,min=1,max=240"`
		Version     *string `json:"version" binding:"omitempty,min=1,max=80"`
		Category    *string `json:"category" binding:"omitempty,oneof=security cloud privacy financial healthcare custom"`
		Description *string `json:"description" binding:"omitempty,max=4000"`
		Owner       *string `json:"owner" binding:"omitempty,max=240"`
		Active      *bool   `json:"is_active"`
	}
	if err != nil || id <= 0 || c.ShouldBindJSON(&body) != nil ||
		(body.Name == nil && body.Version == nil && body.Category == nil && body.Description == nil && body.Owner == nil && body.Active == nil) ||
		(body.Name != nil && strings.TrimSpace(*body.Name) == "") {
		c.JSON(http.StatusBadRequest, gin.H{"error": "provide a valid framework update"})
		return
	}
	ctx, tid, actor := c.Request.Context(), tenantIDFromContext(c), usernameFromContext(c)
	err = database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		var fid, name string
		err := tx.QueryRowContext(ctx, `UPDATE fce_frameworks SET
			name=COALESCE(btrim($3),name),version=COALESCE($4,version),category=COALESCE($5,category),
			description=CASE WHEN $6::text IS NULL THEN description ELSE NULLIF($6,'') END,
			owner=CASE WHEN $7::text IS NULL THEN owner ELSE NULLIF($7,'') END,
			is_active=COALESCE($8,is_active),updated_at=NOW() AT TIME ZONE 'UTC'
			WHERE tenant_id=$1 AND id=$2 RETURNING framework_id,name`,
			tid, id, body.Name, body.Version, body.Category, body.Description, body.Owner, body.Active).Scan(&fid, &name)
		if err != nil {
			return err
		}
		return insertFCEAudit(ctx, tx, tid, "framework_modified", "framework", fid, name, actor, "Framework definition updated")
	})
	if err != nil {
		writeFCEError(c, err, "could not update the framework")
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func DeleteFCEFramework(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid framework ID"})
		return
	}
	ctx, tid, actor := c.Request.Context(), tenantIDFromContext(c), usernameFromContext(c)
	err = database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		var fid, name string
		var builtin bool
		err := tx.QueryRowContext(ctx, `SELECT framework_id,name,COALESCE(is_builtin,false) FROM fce_frameworks
			WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, tid, id).Scan(&fid, &name, &builtin)
		if err != nil {
			return err
		}
		var hasRecords bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM fce_controls WHERE tenant_id=$1 AND framework_id=$2)
			OR EXISTS(SELECT 1 FROM fce_assessments WHERE tenant_id=$1 AND framework_id=$2)
			OR EXISTS(SELECT 1 FROM fce_evidence WHERE tenant_id=$1 AND framework_id=$2)
			OR EXISTS(SELECT 1 FROM fce_remediations WHERE tenant_id=$1 AND framework_id=$2)`, tid, fid).Scan(&hasRecords)
		if err != nil {
			return err
		}
		if builtin || hasRecords {
			return fmt.Errorf("%w: deactivate this framework to preserve its records", errFCEConflict)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM fce_frameworks WHERE tenant_id=$1 AND id=$2`, tid, id); err != nil {
			return err
		}
		return insertFCEAudit(ctx, tx, tid, "framework_deleted", "framework", fid, name, actor, "")
	})
	if err != nil {
		writeFCEError(c, err, "could not delete the framework")
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// ── controls ─────────────────────────────────────────────────────────────────

func GetFCEControls(c *gin.Context) {
	tid := tenantIDFromContext(c)
	frameworkID := c.Query("framework_id")
	status := c.Query("status")
	risk := c.Query("risk_level")
	search := strings.TrimSpace(c.Query("search"))
	after := c.Query("after_id")
	var afterID int64
	if after != "" {
		var err error
		afterID, err = strconv.ParseInt(after, 10, 32)
		if err != nil || afterID <= 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid control cursor"})
			return
		}
	}
	limit := parseLimit(c, 500)

	q := `SELECT id, framework_id, control_id, name, description, category, priority,
		  requirement, assessment_status, risk_level, owner, (SELECT count(*) FROM fce_evidence e WHERE e.tenant_id=c.tenant_id
		    AND e.framework_id=c.framework_id AND e.control_id=c.control_id
		    AND (e.expires_at IS NULL OR e.expires_at>NOW() AT TIME ZONE 'UTC')), notes,
		  last_reviewed_at AT TIME ZONE 'UTC', reviewed_by, COALESCE(score,0), created_at, updated_at
		  FROM fce_controls c WHERE tenant_id=$1`
	args := []interface{}{tid}
	idx := 2
	if frameworkID != "" {
		q += fmt.Sprintf(` AND framework_id=$%d`, idx)
		args = append(args, frameworkID)
		idx++
	}
	if status != "" {
		q += fmt.Sprintf(` AND assessment_status=$%d`, idx)
		args = append(args, status)
		idx++
	}
	if risk != "" {
		q += fmt.Sprintf(` AND risk_level=$%d`, idx)
		args = append(args, risk)
		idx++
	}
	if search != "" {
		// #nosec G202 -- SQL concatenation uses internal clause builders; user values stay parameterized
		q += fmt.Sprintf(` AND (
			strpos(lower(name),lower($%[1]d)) > 0 OR strpos(lower(control_id),lower($%[1]d)) > 0
			OR strpos(lower(description),lower($%[1]d)) > 0 OR strpos(lower(requirement),lower($%[1]d)) > 0)`, idx)
		args = append(args, search)
		idx++
	}
	if afterID > 0 {
		q += fmt.Sprintf(` AND (c.framework_id,c.control_id,c.id) > (
			SELECT framework_id,control_id,id FROM fce_controls WHERE tenant_id=$1 AND id=$%d)`, idx)
		args = append(args, afterID)
		idx++
	}
	q += fmt.Sprintf(` ORDER BY framework_id, control_id, id LIMIT $%d`, idx)
	args = append(args, limit+1)

	type Row struct {
		ID               int        `json:"id"`
		FrameworkID      string     `json:"framework_id"`
		ControlID        string     `json:"control_id"`
		Name             string     `json:"name"`
		Description      *string    `json:"description"`
		Category         string     `json:"category"`
		Priority         string     `json:"priority"`
		Requirement      *string    `json:"requirement"`
		AssessmentStatus string     `json:"assessment_status"`
		RiskLevel        string     `json:"risk_level"`
		Owner            *string    `json:"owner"`
		EvidenceCount    int        `json:"evidence_count"`
		Notes            *string    `json:"notes"`
		LastReviewedAt   *time.Time `json:"last_reviewed_at"`
		ReviewedBy       *string    `json:"reviewed_by"`
		Score            int        `json:"score"`
		CreatedAt        *time.Time `json:"created_at"`
		UpdatedAt        *time.Time `json:"updated_at"`
	}
	result := []Row{}
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(c.Request.Context(), q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r Row
			if err := rows.Scan(&r.ID, &r.FrameworkID, &r.ControlID, &r.Name, &r.Description, &r.Category,
				&r.Priority, &r.Requirement, &r.AssessmentStatus, &r.RiskLevel, &r.Owner,
				&r.EvidenceCount, &r.Notes, &r.LastReviewedAt, &r.ReviewedBy, &r.Score,
				&r.CreatedAt, &r.UpdatedAt); err != nil {
				return err
			}
			result = append(result, r)
		}
		return rows.Err()
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load framework controls"})
		return
	}
	if len(result) > limit {
		c.Header("X-Next-Control-ID", strconv.Itoa(result[limit-1].ID))
		result = result[:limit]
	}
	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, result)
}

var errFCEConflict = errors.New("framework state does not allow this operation")
var errFCEEmptyAssessment = errors.New("record a pass or fail for at least one applicable control before saving an assessment")

func writeFCEError(c *gin.Context, err error, fallback string) {
	switch {
	case errors.Is(err, sql.ErrNoRows):
		c.JSON(http.StatusNotFound, gin.H{"error": "record not found"})
	case errors.Is(err, errFCEConflict), errors.Is(err, errFCEEmptyAssessment):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": fallback})
	}
}

func PostFCEControl(c *gin.Context) {
	var body struct {
		FrameworkID string `json:"framework_id" binding:"required,max=120"`
		ControlID   string `json:"control_id" binding:"required,max=120"`
		Name        string `json:"name" binding:"required,max=240"`
		Requirement string `json:"requirement" binding:"max=4000"`
		Risk        string `json:"risk_level" binding:"omitempty,oneof=critical high medium low"`
	}
	if err := c.ShouldBindJSON(&body); err != nil ||
		strings.TrimSpace(body.ControlID) == "" || strings.TrimSpace(body.Name) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "select a framework and enter a control ID and name"})
		return
	}
	body.ControlID, body.Name = strings.TrimSpace(body.ControlID), strings.TrimSpace(body.Name)
	if body.Risk == "" {
		body.Risk = "medium"
	}

	ctx, tid, actor := c.Request.Context(), tenantIDFromContext(c), usernameFromContext(c)
	var id int
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		var active bool
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(is_active,false) FROM fce_frameworks
			WHERE tenant_id=$1 AND framework_id=$2 FOR UPDATE`, tid, body.FrameworkID).Scan(&active); err != nil {
			return err
		}
		if !active {
			return errFCEConflict
		}
		err := tx.QueryRowContext(ctx, `INSERT INTO fce_controls
			(tenant_id,framework_id,control_id,name,requirement,risk_level)
			SELECT $1,$2,$3,$4,NULLIF($5,''),$6
			WHERE NOT EXISTS (SELECT 1 FROM fce_controls WHERE tenant_id=$1 AND framework_id=$2 AND control_id=$3)
			RETURNING id`, tid, body.FrameworkID, body.ControlID, body.Name, body.Requirement, body.Risk).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: control ID already exists in this framework", errFCEConflict)
		}
		if err != nil {
			return err
		}
		return insertFCEAudit(ctx, tx, tid, "control_added", "control", body.ControlID, body.Name, actor, "Framework: "+body.FrameworkID)
	})
	if err != nil {
		writeFCEError(c, err, "could not add the control")
		return
	}
	c.JSON(http.StatusCreated, gin.H{"id": id, "control_id": body.ControlID})
}

func PatchFCEControl(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	var body struct {
		Status *string `json:"assessment_status" binding:"omitempty,oneof=passed failed not_assessed not_applicable"`
		Risk   *string `json:"risk_level" binding:"omitempty,oneof=critical high medium low"`
		Owner  *string `json:"owner" binding:"omitempty,max=240"`
		Notes  *string `json:"notes" binding:"omitempty,max=4000"`
		Score  *int    `json:"score" binding:"omitempty,min=0,max=100"`
	}
	if err != nil || id <= 0 || c.ShouldBindJSON(&body) != nil ||
		(body.Status == nil && body.Risk == nil && body.Owner == nil && body.Notes == nil && body.Score == nil) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "provide a valid control update"})
		return
	}

	ctx, tid, actor := c.Request.Context(), tenantIDFromContext(c), usernameFromContext(c)
	err = database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		var name, controlID, frameworkID string
		err := tx.QueryRowContext(ctx, `UPDATE fce_controls SET
			assessment_status=COALESCE($3,assessment_status),risk_level=COALESCE($4,risk_level),
			owner=CASE WHEN $5::text IS NULL THEN owner ELSE NULLIF($5,'') END,
			notes=CASE WHEN $6::text IS NULL THEN notes ELSE NULLIF($6,'') END,
			score=COALESCE($7,score),
			reviewed_by=CASE WHEN $3::text IS NOT NULL OR $7::int IS NOT NULL THEN $8 ELSE reviewed_by END,
			last_reviewed_at=CASE WHEN $3::text IS NOT NULL OR $7::int IS NOT NULL
				THEN NOW() AT TIME ZONE 'UTC' ELSE last_reviewed_at END,
			updated_at=NOW() AT TIME ZONE 'UTC'
			WHERE tenant_id=$1 AND id=$2 RETURNING name,control_id,framework_id`,
			tid, id, body.Status, body.Risk, body.Owner, body.Notes, body.Score, actor).Scan(&name, &controlID, &frameworkID)
		if err != nil {
			return err
		}
		details := "Framework: " + frameworkID
		if body.Status != nil {
			details += ", status: " + *body.Status
		}
		return insertFCEAudit(ctx, tx, tid, "control_modified", "control", controlID, name, actor, details)
	})
	if err != nil {
		writeFCEError(c, err, "could not update the control")
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// ── gap analysis ──────────────────────────────────────────────────────────────

func GetFCEGapAnalysis(c *gin.Context) {
	tid := tenantIDFromContext(c)
	frameworkID := c.Query("framework_id")

	q := `SELECT id, framework_id, control_id, name, category, risk_level, assessment_status, COALESCE(score,0), (SELECT count(*) FROM fce_evidence e WHERE e.tenant_id=c.tenant_id
		    AND e.framework_id=c.framework_id AND e.control_id=c.control_id
		    AND (e.expires_at IS NULL OR e.expires_at>NOW() AT TIME ZONE 'UTC'))
		  FROM fce_controls c WHERE tenant_id=$1 AND assessment_status IN ('failed','not_assessed')
            AND EXISTS (SELECT 1 FROM fce_frameworks f WHERE f.tenant_id=c.tenant_id AND f.framework_id=c.framework_id AND f.is_active)`
	args := []interface{}{tid}
	if frameworkID != "" {
		q += ` AND framework_id=$2`
		args = append(args, frameworkID)
	}
	q += ` ORDER BY CASE risk_level WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END, framework_id`

	type GapRow struct {
		ID          int    `json:"id"`
		FrameworkID string `json:"framework_id"`
		ControlID   string `json:"control_id"`
		Name        string `json:"name"`
		Category    string `json:"category"`
		RiskLevel   string `json:"risk_level"`
		Status      string `json:"status"`
		Score       int    `json:"score"`
		Evidence    int    `json:"evidence_count"`
	}
	gaps := []GapRow{}
	var criticalCount, highCount, missingEvidence int
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(c.Request.Context(), q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r GapRow
			if err := rows.Scan(&r.ID, &r.FrameworkID, &r.ControlID, &r.Name, &r.Category, &r.RiskLevel, &r.Status, &r.Score, &r.Evidence); err != nil {
				return err
			}
			if r.RiskLevel == "critical" {
				criticalCount++
			}
			if r.RiskLevel == "high" {
				highCount++
			}
			if r.Evidence == 0 {
				missingEvidence++
			}
			gaps = append(gaps, r)
		}
		return rows.Err()
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load framework gaps"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"gaps":             gaps,
		"total_gaps":       len(gaps),
		"critical_count":   criticalCount,
		"high_count":       highCount,
		"missing_evidence": missingEvidence,
	})
}

// ── assessments ───────────────────────────────────────────────────────────────

func GetFCEAssessments(c *gin.Context) {
	tid := tenantIDFromContext(c)
	type Row struct {
		ID            int        `json:"id"`
		AssessmentID  string     `json:"assessment_id"`
		FrameworkID   string     `json:"framework_id"`
		FrameworkName string     `json:"framework_name"`
		Type          string     `json:"assessment_type"`
		Status        string     `json:"status"`
		StartedAt     time.Time  `json:"started_at"`
		CompletedAt   *time.Time `json:"completed_at"`
		StartedBy     string     `json:"started_by"`
		TotalControls int        `json:"total_controls"`
		Passed        int        `json:"passed"`
		Failed        int        `json:"failed"`
		NotApplicable int        `json:"not_applicable"`
		NotAssessed   int        `json:"not_assessed"`
		Score         int        `json:"score"`
		Notes         *string    `json:"notes"`
	}
	result := []Row{}
	ctx := c.Request.Context()
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx,
			`SELECT id, assessment_id, framework_id, framework_name, assessment_type, status,
			 started_at, completed_at, started_by, total_controls, passed, failed, not_applicable, not_assessed, score, notes
			 FROM fce_assessments WHERE tenant_id=$1 ORDER BY started_at DESC LIMIT 100`, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r Row
			if err := rows.Scan(&r.ID, &r.AssessmentID, &r.FrameworkID, &r.FrameworkName, &r.Type, &r.Status,
				&r.StartedAt, &r.CompletedAt, &r.StartedBy, &r.TotalControls, &r.Passed, &r.Failed,
				&r.NotApplicable, &r.NotAssessed, &r.Score, &r.Notes); err != nil {
				return err
			}
			result = append(result, r)
		}
		return rows.Err()
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load assessment history"})
		return
	}
	c.JSON(http.StatusOK, result)
}

func PostFCEAssessment(c *gin.Context) {
	var body struct {
		FrameworkID string `json:"framework_id" binding:"required,max=120"`
		Type        string `json:"assessment_type" binding:"omitempty,oneof=manual"`
		Notes       string `json:"notes" binding:"max=4000"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "select a valid framework and provide up to 4,000 characters of notes"})
		return
	}

	ctx, tid, actor := c.Request.Context(), tenantIDFromContext(c), usernameFromContext(c)
	assessmentID := "ASS-" + uuid.NewString()
	var id, score int
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		var name string
		var active bool
		err := tx.QueryRowContext(ctx, `SELECT name,COALESCE(is_active,false) FROM fce_frameworks
			WHERE tenant_id=$1 AND framework_id=$2 FOR UPDATE`, tid, body.FrameworkID).Scan(&name, &active)
		if err != nil {
			return err
		}
		if !active {
			return errFCEConflict
		}

		var total, passed, failed, na, unreviewed int
		err = tx.QueryRowContext(ctx, `SELECT count(*),
			count(*) FILTER(WHERE assessment_status='passed'),
			count(*) FILTER(WHERE assessment_status='failed'),
			count(*) FILTER(WHERE assessment_status='not_applicable'),
			count(*) FILTER(WHERE assessment_status NOT IN ('passed','failed','not_applicable'))
			FROM fce_controls WHERE tenant_id=$1 AND framework_id=$2`, tid, body.FrameworkID).
			Scan(&total, &passed, &failed, &na, &unreviewed)
		if err != nil {
			return err
		}
		if passed+failed == 0 {
			return errFCEEmptyAssessment
		}
		score = int(int64(passed) * 100 / int64(total-na))
		status := "partially_compliant"
		switch {
		case passed == total-na:
			status = "compliant"
		case passed == 0 && unreviewed == 0:
			status = "non_compliant"
		}
		now := time.Now().UTC()
		err = tx.QueryRowContext(ctx, `INSERT INTO fce_assessments
			(tenant_id,assessment_id,framework_id,framework_name,assessment_type,status,started_by,
			 started_at,completed_at,total_controls,passed,failed,not_applicable,not_assessed,score,notes)
			VALUES ($1,$2,$3,$4,'manual','completed',$5,$6,$6,$7,$8,$9,$10,$11,$12,NULLIF($13,''))
			RETURNING id`, tid, assessmentID, body.FrameworkID, name, actor, now, total, passed, failed, na, unreviewed, score, body.Notes).Scan(&id)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE fce_frameworks SET overall_score=$3,total_controls=$4,
			passed_controls=$5,failed_controls=$6,not_applicable=$7,not_assessed=$8,compliance_status=$9,
			last_assessment_at=$10,updated_at=$10 WHERE tenant_id=$1 AND framework_id=$2`,
			tid, body.FrameworkID, score, total, passed, failed, na, unreviewed, status, now)
		if err != nil {
			return err
		}
		err = insertFCEAudit(ctx, tx, tid, "assessment_completed", "assessment", assessmentID, name, actor, fmt.Sprintf("Score: %d%%, Passed: %d, Failed: %d, Unreviewed: %d", score, passed, failed, unreviewed))
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO fce_notifications
			(tenant_id,event_type,title,message,severity,framework_id)
			VALUES ($1,'assessment_completed','Assessment completed',$2,'info',$3)`,
			tid, fmt.Sprintf("%s assessment recorded a score of %d%%.", name, score), body.FrameworkID)
		return err
	})
	if err != nil {
		writeFCEError(c, err, "could not record the assessment")
		return
	}
	c.JSON(http.StatusOK, gin.H{"id": id, "assessment_id": assessmentID, "score": score})
}

// ── analytics ─────────────────────────────────────────────────────────────────

func GetFCEAnalytics(c *gin.Context) {
	ctx, tid := c.Request.Context(), tenantIDFromContext(c)
	var frameworks, failures, risks json.RawMessage
	var totalEvidence, verifiedEvidence int
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `
			WITH frameworks AS (
				SELECT framework_id,name,overall_score AS score,COALESCE(compliance_status,'not_assessed') AS status
				FROM fce_frameworks WHERE tenant_id=$1 AND is_active AND last_assessment_at IS NOT NULL
			), failures AS (
				SELECT category,COUNT(*) AS count FROM fce_controls WHERE tenant_id=$1 AND assessment_status='failed'
				GROUP BY category ORDER BY count DESC,category LIMIT 8
			), risks AS (
				SELECT risk_level AS risk,COUNT(*) AS count FROM fce_controls WHERE tenant_id=$1 AND assessment_status='failed'
				GROUP BY risk_level
			)
			SELECT (SELECT COALESCE(jsonb_agg(to_jsonb(f) ORDER BY f.score DESC,f.framework_id),'[]'::jsonb) FROM frameworks f),
			       (SELECT COALESCE(jsonb_agg(to_jsonb(f) ORDER BY f.count DESC,f.category),'[]'::jsonb) FROM failures f),
			       (SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY r.count DESC,r.risk),'[]'::jsonb) FROM risks r),
			       COUNT(*),COUNT(*) FILTER (WHERE verified)
			FROM fce_evidence WHERE tenant_id=$1
		`, tid).Scan(&frameworks, &failures, &risks, &totalEvidence, &verifiedEvidence)
	})
	if err != nil {
		writeFCEError(c, err, "could not load framework analytics")
		return
	}
	stats, err := getFCERemediationStats(ctx, tid)
	if err != nil {
		writeFCEError(c, err, "could not load remediation totals")
		return
	}
	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, gin.H{
		"by_framework": frameworks, "failed_by_category": failures, "risk_distribution": risks,
		"total_remediations": stats.Total, "closed_remediations": stats.Closed,
		"overdue_remediations": stats.Overdue, "cancelled_remediations": stats.Cancelled,
		"remediation_progress": stats.progress(), "total_evidence": totalEvidence, "verified_evidence": verifiedEvidence,
	})
}

// ── audit ─────────────────────────────────────────────────────────────────────

func GetFCEAudit(c *gin.Context) {
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 100)
	type Row struct {
		ID         int       `json:"id"`
		Action     string    `json:"action"`
		ObjectType string    `json:"object_type"`
		ObjectID   *string   `json:"object_id"`
		ObjectName *string   `json:"object_name"`
		Actor      string    `json:"actor"`
		Details    *string   `json:"details"`
		CreatedAt  time.Time `json:"created_at"`
	}
	result := []Row{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query( // #nosec G104 -- error is intentionally ignored at this call site
			`SELECT id, action, object_type, object_id, object_name, actor, details, created_at
			 FROM fce_audit WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT $2`, tid, limit)
		if rows == nil {
			return nil
		}
		defer rows.Close()
		for rows.Next() {
			var r Row
			rows.Scan(&r.ID, &r.Action, &r.ObjectType, &r.ObjectID, &r.ObjectName, &r.Actor, &r.Details, &r.CreatedAt) // #nosec G104 -- error is intentionally ignored at this call site
			result = append(result, r)
		}
		return nil
	})
	c.JSON(http.StatusOK, result)
}

// ── AI ─────────────────────────────────────────────────────────────────────────

func PostFCEAI(c *gin.Context) {
	tid := tenantIDFromContext(c)
	var body struct {
		Action    string `json:"action"`
		Framework string `json:"framework"`
		Context   string `json:"context"`
	}
	c.ShouldBindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site

	db := database.DB

	// ── Gather real compliance context for this tenant ──────────────────────
	var ctx strings.Builder
	// #nosec G104 -- error is intentionally ignored at this call site
	frows, _ := db.Query(`SELECT name, overall_score, failed_controls, passed_controls, compliance_status
		FROM fce_frameworks WHERE tenant_id=$1 AND is_active=TRUE ORDER BY overall_score ASC`, tid)
	if frows != nil {
		ctx.WriteString("Active frameworks:\n")
		for frows.Next() {
			var name, status string
			var score, failed, passed int
			frows.Scan(&name, &score, &failed, &passed, &status) // #nosec G104 -- error is intentionally ignored at this call site
			fmt.Fprintf(&ctx, "- %s: %d%% (%s), %d failed / %d passed controls\n", name, score, status, failed, passed)
		}
		frows.Close() // #nosec G104 -- error is intentionally ignored at this call site
	}

	// fce_controls.framework_id is a TEXT code (e.g. "FWK-000123"), not the
	// integer fce_frameworks.id — joining on f.id=c.framework_id compares
	// integer to text, which Postgres rejects outright ("operator does not
	// exist: integer = text"). The discarded Query() error meant crows was
	// always nil, so "Top failing controls" never appeared in the AI's
	// context regardless of how many real failing controls existed. Same
	// bug class already fixed in GetVMCompliance (api/vulnerability_management)
	// against the same two tables — found here independently.
	// #nosec G104 -- error is intentionally ignored at this call site
	crows, _ := db.Query(`SELECT c.control_id, c.name, f.name, c.risk_level, c.category
		FROM fce_controls c JOIN fce_frameworks f ON f.framework_id=c.framework_id AND f.tenant_id=c.tenant_id
		WHERE c.tenant_id=$1 AND c.assessment_status='failed'
		ORDER BY CASE c.risk_level WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END LIMIT 10`, tid)
	if crows != nil {
		ctx.WriteString("\nTop failing controls:\n")
		for crows.Next() {
			var cid, cname, fname, risk, cat string
			crows.Scan(&cid, &cname, &fname, &risk, &cat) // #nosec G104 -- error is intentionally ignored at this call site
			fmt.Fprintf(&ctx, "- [%s] %s %s (%s) — risk:%s category:%s\n", fname, cid, cname, "failed", risk, cat)
		}
		crows.Close() // #nosec G104 -- error is intentionally ignored at this call site
	}

	reqCtx := c.Request.Context()
	err := database.WithTenantTx(reqCtx, tid, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(reqCtx, `SELECT title, COALESCE(status,'open'), due_date::text
			FROM fce_remediations WHERE tenant_id=$1 AND COALESCE(status,'open') NOT IN ('closed','cancelled')
			ORDER BY due_date ASC NULLS LAST,id LIMIT 10`, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		ctx.WriteString("\nOpen remediations:\n")
		for rows.Next() {
			var title, status string
			var due *string
			if err := rows.Scan(&title, &status, &due); err != nil {
				return err
			}
			dueDate := "no due date"
			if due != nil {
				dueDate = *due
			}
			fmt.Fprintf(&ctx, "- %s (%s, due %s)\n", title, status, dueDate)
		}
		return rows.Err()
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not read open remediations"})
		return
	}
	stats, err := getFCERemediationStats(reqCtx, tid)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not read remediation totals"})
		return
	}
	fmt.Fprintf(&ctx, "\nOverdue remediations: %d\n", stats.Overdue)

	if body.Framework != "" {
		fmt.Fprintf(&ctx, "\nFocus framework: %s\n", body.Framework)
	}
	if body.Context != "" {
		fmt.Fprintf(&ctx, "\nAdditional context: %s\n", body.Context)
	}
	compliancectx := ctx.String()

	var task string
	switch body.Action {
	case "compliance_summary":
		task = "Write a concise compliance posture summary across all active frameworks, framework by framework, ending with an overall weighted assessment and top priority."
	case "explain_failures":
		task = "Analyze the top failing controls and explain, for each, what the gap likely means and its potential impact if exploited or found in an audit."
	case "recommend_remediation":
		task = "Produce a prioritized remediation roadmap (immediate/short-term/long-term) for the failing controls and open remediations, with rough effort estimates."
	case "suggest_evidence":
		task = "List the audit evidence that should be gathered for the active frameworks, grouped by framework."
	case "predict_audit_readiness":
		task = "Assess current audit readiness given the framework scores and open remediations, call out critical gaps that would cause audit failure, and project readiness once open items are resolved."
	case "executive_summary":
		task = "Write a compliance executive briefing for leadership: overall posture, key risks, and a recommended decision, in a business (not technical) tone."
	default:
		c.JSON(400, gin.H{"error": "unknown action"})
		return
	}

	prompt := fmt.Sprintf(`You are a compliance analyst reviewing this organization's real framework compliance data.

%s

Task: %s

Base your answer strictly on the data above. If data is sparse, say so rather than inventing specifics. Respond in plain text (no markdown headers), suitable for direct display to the user.`, compliancectx, task)

	if resp, err := callTenantLLM(tid, prompt); err == nil && strings.TrimSpace(resp) != "" {
		c.JSON(http.StatusOK, gin.H{"response": strings.TrimSpace(resp), "action": body.Action})
		return
	}
	fallback := fmt.Sprintf(
		"Compliance Framework Telemetry Summary (%s)\n\n%s\nRecommended Next Steps:\n- Remediate failing controls and overdue tasks under Remediation.\n- Configure an LLM provider in Settings → AI → Models for AI-authored audit guidance.",
		strings.ReplaceAll(body.Action, "_", " "),
		strings.TrimSpace(compliancectx),
	)
	c.JSON(http.StatusOK, gin.H{"response": fallback, "action": body.Action})
}
