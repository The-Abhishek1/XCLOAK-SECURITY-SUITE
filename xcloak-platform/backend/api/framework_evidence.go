package api

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/google/uuid"
	"xcloak-platform/database"
)

const (
	maxFCEFileBytes     = 8 << 20
	fceEvidencePageSize = 100
)

var errFCEEvidenceSource = errors.New("record a source or attach a file before marking the evidence verified")

type fceEvidenceInput struct {
	FrameworkID  string `json:"framework_id" binding:"required,max=120"`
	ControlID    string `json:"control_id" binding:"max=120"`
	Name         string `json:"name" binding:"required,max=240"`
	Description  string `json:"description" binding:"max=4000"`
	EvidenceType string `json:"evidence_type" binding:"omitempty,oneof=document screenshot log report certificate config test_result attestation"`
	FileName     string `json:"file_name" binding:"max=255"`
	Source       string `json:"source" binding:"max=2000"`
	Tags         string `json:"tags" binding:"max=2000"`
}

type fceEvidenceRow struct {
	ID           int        `json:"id"`
	EvidenceID   string     `json:"evidence_id"`
	FrameworkID  string     `json:"framework_id"`
	ControlID    *string    `json:"control_id"`
	Name         string     `json:"name"`
	Description  *string    `json:"description"`
	EvidenceType string     `json:"evidence_type"`
	FileName     *string    `json:"file_name"`
	FileSize     int64      `json:"file_size_bytes"`
	FileHash     *string    `json:"file_hash"`
	HasFile      bool       `json:"has_file"`
	Source       *string    `json:"source"`
	UploadedBy   string     `json:"uploaded_by"`
	Verified     bool       `json:"verified"`
	VerifiedBy   *string    `json:"verified_by"`
	VerifiedAt   *time.Time `json:"verified_at"`
	ExpiresAt    *time.Time `json:"expires_at"`
	Tags         string     `json:"tags"`
	CreatedAt    *time.Time `json:"created_at"`
}

func GetFCEEvidence(c *gin.Context) {
	var before int64
	if value := c.Query("before_id"); value != "" {
		var err error
		before, err = strconv.ParseInt(value, 10, 32)
		if err != nil || before <= 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid evidence cursor"})
			return
		}
	}
	ctx, tid := c.Request.Context(), tenantIDFromContext(c)
	result := make([]fceEvidenceRow, 0)
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id,evidence_id,framework_id,control_id,name,description,evidence_type,
			file_name,COALESCE(file_size_bytes,0),file_hash,file_content IS NOT NULL,source,uploaded_by,COALESCE(verified,false),
			verified_by,verified_at AT TIME ZONE 'UTC',expires_at AT TIME ZONE 'UTC',COALESCE(tags,'[]'),created_at AT TIME ZONE 'UTC'
			FROM fce_evidence WHERE tenant_id=$1
			  AND ($2='' OR framework_id=$2) AND ($3='' OR control_id=$3)
			  AND ($4=0 OR id<$4) ORDER BY id DESC LIMIT $5`,
			tid, c.Query("framework_id"), c.Query("control_id"), before, fceEvidencePageSize+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r fceEvidenceRow
			if err := rows.Scan(&r.ID, &r.EvidenceID, &r.FrameworkID, &r.ControlID, &r.Name, &r.Description,
				&r.EvidenceType, &r.FileName, &r.FileSize, &r.FileHash, &r.HasFile, &r.Source, &r.UploadedBy,
				&r.Verified, &r.VerifiedBy, &r.VerifiedAt, &r.ExpiresAt, &r.Tags, &r.CreatedAt); err != nil {
				return err
			}
			result = append(result, r)
		}
		return rows.Err()
	})
	if err != nil {
		writeFCEError(c, err, "could not load evidence")
		return
	}
	if len(result) > fceEvidencePageSize {
		result = result[:fceEvidencePageSize]
		c.Header("X-Next-Evidence-ID", strconv.Itoa(result[len(result)-1].ID))
	}
	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, result)
}

func readFCEEvidenceInput(c *gin.Context, body *fceEvidenceInput) ([]byte, error) {
	mediaType, _, err := mime.ParseMediaType(c.GetHeader("Content-Type"))
	if err != nil {
		return nil, err
	}
	if mediaType == "application/json" {
		return nil, c.ShouldBindJSON(body)
	}
	if mediaType != "multipart/form-data" {
		return nil, errors.New("expected JSON or multipart form")
	}

	if err := c.Request.ParseMultipartForm(1 << 20); err != nil {
		return nil, err
	}
	form := c.Request.MultipartForm
	defer form.RemoveAll()
	files := form.File["file"]
	if len(files) != 1 || len(form.File) != 1 || len(form.Value["metadata"]) != 1 {
		return nil, errors.New("expected one file and its metadata")
	}
	if err := json.Unmarshal([]byte(form.Value["metadata"][0]), body); err != nil {
		return nil, err
	}

	file := files[0]
	if file.Size > maxFCEFileBytes {
		return nil, &http.MaxBytesError{Limit: maxFCEFileBytes}
	}
	body.FileName = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, path.Base(strings.ReplaceAll(file.Filename, "\\", "/"))))
	if body.FileName == "" || body.FileName == "." || body.FileName == ".." || body.FileName == "/" {
		return nil, errors.New("invalid file name")
	}
	reader, err := file.Open()
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	content, err := io.ReadAll(io.LimitReader(reader, maxFCEFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(content) > maxFCEFileBytes {
		return nil, &http.MaxBytesError{Limit: maxFCEFileBytes}
	}
	if len(content) == 0 {
		return nil, errors.New("empty file")
	}
	return content, nil
}

func PostFCEEvidence(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxFCEFileBytes+(64<<10))
	var body fceEvidenceInput
	content, err := readFCEEvidenceInput(c, &body)
	if err != nil {
		var limit *http.MaxBytesError
		if errors.As(err, &limit) || errors.Is(err, multipart.ErrMessageTooLarge) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "evidence files may be up to 8 MiB"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "provide a valid evidence record and a nonempty file if uploading"})
		return
	}
	body.FrameworkID = strings.TrimSpace(body.FrameworkID)
	body.ControlID = strings.TrimSpace(body.ControlID)
	body.Name = strings.TrimSpace(body.Name)
	body.Source = strings.TrimSpace(body.Source)
	if err := binding.Validator.ValidateStruct(&body); err != nil || !utf8.ValidString(body.FileName) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "provide a framework, evidence name, and valid metadata"})
		return
	}
	if body.EvidenceType == "" {
		body.EvidenceType = "document"
	}
	if body.Tags == "" {
		body.Tags = "[]"
	}
	var hash string
	var fileData any
	if content != nil {
		hash = fmt.Sprintf("%x", sha256.Sum256(content))
		fileData = content
	}

	ctx, tid, actor := c.Request.Context(), tenantIDFromContext(c), usernameFromContext(c)
	eid := "EVD-" + uuid.NewString()
	var id int
	err = database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		var active bool
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(is_active,false) FROM fce_frameworks
			WHERE tenant_id=$1 AND framework_id=$2 FOR SHARE`, tid, body.FrameworkID).Scan(&active); err != nil {
			return err
		}
		if !active {
			return fmt.Errorf("%w: activate this framework before adding evidence", errFCEConflict)
		}
		if body.ControlID != "" {
			var match int
			if err := tx.QueryRowContext(ctx, `SELECT id FROM fce_controls WHERE tenant_id=$1 AND framework_id=$2 AND control_id=$3
				ORDER BY id LIMIT 1 FOR KEY SHARE`, tid, body.FrameworkID, body.ControlID).Scan(&match); err != nil {
				return err
			}
		}
		if err := tx.QueryRowContext(ctx, `INSERT INTO fce_evidence
			(tenant_id,evidence_id,framework_id,control_id,name,description,evidence_type,file_name,source,uploaded_by,tags,
			 file_size_bytes,file_hash,file_content,created_at,updated_at)
			VALUES ($1,$2,$3,NULLIF($4,''),$5,NULLIF($6,''),$7,NULLIF($8,''),NULLIF($9,''),$10,$11,
			        $12,NULLIF($13,''),$14,NOW() AT TIME ZONE 'UTC',NOW() AT TIME ZONE 'UTC') RETURNING id`,
			tid, eid, body.FrameworkID, body.ControlID, body.Name, body.Description, body.EvidenceType, body.FileName, body.Source,
			actor, body.Tags, len(content), hash, fileData).Scan(&id); err != nil {
			return err
		}
		action := "evidence_reference_added"
		details := "Framework: " + body.FrameworkID
		if body.ControlID != "" {
			details += ", control: " + body.ControlID
		}
		if content != nil {
			action = "evidence_uploaded"
			details += ", SHA-256: " + hash
		}
		return insertFCEAudit(ctx, tx, tid, action, "evidence", eid, body.Name, actor, details)
	})
	if err != nil {
		writeFCEError(c, err, "could not save evidence")
		return
	}
	status := http.StatusOK
	if content != nil {
		status = http.StatusCreated
	}
	c.JSON(status, gin.H{"id": id, "evidence_id": eid})
}

func DownloadFCEEvidence(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid evidence ID"})
		return
	}
	ctx, tid := c.Request.Context(), tenantIDFromContext(c)
	var content []byte
	var name, hash string
	err = database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT file_name,file_hash,file_content FROM fce_evidence
			WHERE tenant_id=$1 AND id=$2 AND file_content IS NOT NULL`, tid, id).Scan(&name, &hash, &content)
	})
	if err != nil {
		writeFCEError(c, err, "could not download evidence")
		return
	}
	if hash != fmt.Sprintf("%x", sha256.Sum256(content)) {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "stored evidence failed its integrity check"})
		return
	}
	c.Header("Cache-Control", "private, no-store")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	c.Data(http.StatusOK, "application/octet-stream", content)
}

func PatchFCEEvidenceVerification(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	var body struct {
		Verified *bool `json:"verified" binding:"required"`
	}
	if err != nil || id <= 0 || c.ShouldBindJSON(&body) != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "provide a valid evidence verification update"})
		return
	}
	ctx, tid, actor := c.Request.Context(), tenantIDFromContext(c), usernameFromContext(c)
	err = database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		var eid, name string
		var verified, hasSource bool
		err := tx.QueryRowContext(ctx, `SELECT evidence_id,name,COALESCE(verified,false),
			file_content IS NOT NULL OR COALESCE(btrim(source),'')<>'' FROM fce_evidence
			WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, tid, id).Scan(&eid, &name, &verified, &hasSource)
		if err != nil {
			return err
		}
		if verified == *body.Verified {
			return nil
		}
		if *body.Verified && !hasSource {
			return errFCEEvidenceSource
		}
		if _, err := tx.ExecContext(ctx, `UPDATE fce_evidence SET verified=$3,
			verified_by=CASE WHEN $3 THEN $4 ELSE NULL END,
			verified_at=CASE WHEN $3 THEN NOW() AT TIME ZONE 'UTC' ELSE NULL END,
			updated_at=NOW() AT TIME ZONE 'UTC' WHERE tenant_id=$1 AND id=$2`, tid, id, *body.Verified, actor); err != nil {
			return err
		}
		action := "evidence_verification_cleared"
		if *body.Verified {
			action = "evidence_verified"
		}
		return insertFCEAudit(ctx, tx, tid, action, "evidence", eid, name, actor, "")
	})
	if errors.Is(err, errFCEEvidenceSource) {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	if err != nil {
		writeFCEError(c, err, "could not update evidence verification")
		return
	}
	c.JSON(http.StatusOK, gin.H{"verified": *body.Verified})
}

func DeleteFCEEvidence(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid evidence ID"})
		return
	}
	ctx, tid, actor := c.Request.Context(), tenantIDFromContext(c), usernameFromContext(c)
	err = database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		var eid, name, framework string
		var hash *string
		err := tx.QueryRowContext(ctx, `DELETE FROM fce_evidence WHERE id=$1 AND tenant_id=$2
			RETURNING evidence_id,name,framework_id,file_hash`, id, tid).Scan(&eid, &name, &framework, &hash)
		if err != nil {
			return err
		}
		details := "Framework: " + framework
		if hash != nil {
			details += ", SHA-256: " + *hash
		}
		return insertFCEAudit(ctx, tx, tid, "evidence_deleted", "evidence", eid, name, actor, details)
	})
	if err != nil {
		writeFCEError(c, err, "could not delete the evidence")
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
