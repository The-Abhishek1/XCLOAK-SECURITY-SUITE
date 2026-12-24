package api

import (
	"encoding/base64"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"xcloak-platform/models"
	"xcloak-platform/repositories"
)

const maxAgentFileUploadBytes = 50 << 20 // 50 MiB

// sanitizeUploadDisplayName rejects empty names, path traversal sequences, and
// path separators, returning the safe base filename for display metadata.
func sanitizeUploadDisplayName(name string) (string, bool) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || trimmed == "." || trimmed == ".." {
		return "", false
	}
	if strings.ContainsAny(trimmed, "/\\\x00") || strings.Contains(trimmed, "..") {
		return "", false
	}
	base := filepath.Base(trimmed)
	if base == "" || base == "." || base == ".." || base != trimmed {
		return "", false
	}
	return base, true
}

func ReceiveFile(c *gin.Context) {
	authAgentID := agentIDFromContext(c)
	if authAgentID <= 0 {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "agent authentication required"})
		return
	}

	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAgentFileUploadBytes)

	var upload models.FileUpload
	if err := c.ShouldBindJSON(&upload); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": err.Error(),
		})
		return
	}

	// Never trust caller-supplied agent_id; bind strictly to authenticated agent.
	upload.AgentID = authAgentID

	displayName, ok := sanitizeUploadDisplayName(upload.FileName)
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "invalid file_name",
		})
		return
	}

	data, err := base64.StdEncoding.DecodeString(upload.Content)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "invalid base64 content",
		})
		return
	}

	if err := os.MkdirAll("uploads", 0750); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "failed to prepare uploads directory",
		})
		return
	}

	absUploads, err := filepath.Abs("uploads")
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "failed to resolve uploads directory",
		})
		return
	}

	storedName := uuid.NewString()
	storedPath := filepath.Join("uploads", storedName)
	absStored, err := filepath.Abs(storedPath)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "failed to resolve upload path",
		})
		return
	}
	rel, err := filepath.Rel(absUploads, absStored)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "invalid storage path",
		})
		return
	}

	if err := os.WriteFile(absStored, data, 0600); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "failed to save file",
		})
		return
	}

	repositories.SaveCollectedFile( // #nosec G104 -- error is intentionally ignored at this call site
		upload.AgentID,
		upload.OriginalPath,
		displayName,
		storedPath,
	)

	c.JSON(http.StatusOK, gin.H{
		"message": "File Received",
	})
}
