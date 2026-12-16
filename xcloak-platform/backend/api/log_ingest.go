package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"xcloak-platform/models"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

const maxIngestBytes = 10 << 20
const maxEventsPerRequest = 5000
const logSourceCtxKey = "log_source"

var errTooManyLogEvents = errors.New("at most 5000 events are allowed per request")

func IngestLogs(c *gin.Context) {
	value, ok := c.Get(logSourceCtxKey)
	src, valid := value.(*models.LogSource)
	if !ok || !valid || src.AgentID == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid or missing X-Api-Key"})
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxIngestBytes)
	body, err := io.ReadAll(c.Request.Body)
	if err != nil {
		status, message := http.StatusBadRequest, "unable to read request body"
		var limit *http.MaxBytesError
		if errors.As(err, &limit) {
			status, message = http.StatusRequestEntityTooLarge, "request exceeds 10 MiB"
		}
		c.JSON(status, gin.H{"error": message})
		return
	}
	messages, err := parseIngestBody(body, c.ContentType())
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errTooManyLogEvents) {
			status = http.StatusRequestEntityTooLarge
		}
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}
	logs := make([]models.Log, 0, len(messages))
	receivedAt := time.Now()
	for _, message := range messages {
		logs = append(logs, models.Log{
			AgentID: *src.AgentID, TenantID: src.TenantID, LogSource: src.Name,
			LogMessage: message, CollectedAt: receivedAt,
		})
	}
	if err := services.SaveSourceLogs(c.Request.Context(), src.ID, logs); err != nil {
		if errors.Is(err, repositories.ErrLogSourceUnavailable) {
			c.JSON(http.StatusForbidden, gin.H{"error": "log source is unavailable"})
			return
		}
		slog.Error("ingest: saving logs", "source_id", src.ID, "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "unable to store logs"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"received": len(logs)})
}

func RequireLogSourceAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		key := strings.TrimSpace(c.GetHeader("X-Api-Key"))
		if key == "" {
			scheme, credentials, _ := strings.Cut(c.GetHeader("Authorization"), " ")
			if strings.EqualFold(scheme, "Bearer") {
				key = strings.TrimSpace(credentials)
			}
		}
		if key == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "X-Api-Key header required"})
			return
		}
		src, err := repositories.GetLogSourceByAPIKey(c.Request.Context(), repositories.HashAPIKey(key))
		if err != nil {
			slog.Error("ingest: looking up source", "err", err)
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "log source lookup unavailable"})
			return
		}
		if src == nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid API key"})
			return
		}
		c.Set(logSourceCtxKey, src)
		c.Set("tenant_id", src.TenantID)
		c.Next()
	}
}

func parseIngestBody(body []byte, contentType string) ([]string, error) {
	if !utf8.Valid(body) || bytes.IndexByte(body, 0) >= 0 {
		return nil, errors.New("body must contain valid UTF-8 text")
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, errors.New("no log events in body")
	}
	mode := contentType
	switch mode {
	case "application/json", "application/x-ndjson", "application/ndjson", "text/plain":
	default:
		mode = "text/plain"
		if trimmed[0] == '[' || trimmed[0] == '{' {
			mode = "application/json"
			if trimmed[0] == '{' && !json.Valid(trimmed) {
				mode = "application/x-ndjson"
			}
		}
	}
	messages := []string{}
	switch mode {
	case "application/json":
		if trimmed[0] == '[' {
			decoder := json.NewDecoder(bytes.NewReader(trimmed))
			if _, err := decoder.Token(); err != nil {
				return nil, errors.New("invalid JSON array")
			}
			for decoder.More() {
				if len(messages) == maxEventsPerRequest {
					return nil, errTooManyLogEvents
				}
				var raw json.RawMessage
				if err := decoder.Decode(&raw); err != nil || len(raw) == 0 || raw[0] != '{' {
					return nil, errors.New("JSON array must contain valid objects")
				}
				messages = append(messages, string(raw))
			}
			if _, err := decoder.Token(); err != nil || len(bytes.TrimSpace(trimmed[decoder.InputOffset():])) > 0 {
				return nil, errors.New("invalid JSON array")
			}
		} else {
			if trimmed[0] != '{' || !json.Valid(trimmed) {
				return nil, errors.New("expected a valid JSON object or array of objects")
			}
			messages = append(messages, string(trimmed))
		}
	default:
		for line := range bytes.SplitSeq(body, []byte("\n")) {
			line = bytes.TrimSuffix(line, []byte("\r"))
			value := bytes.TrimSpace(line)
			if len(value) == 0 {
				continue
			}
			if len(messages) == maxEventsPerRequest {
				return nil, errTooManyLogEvents
			}
			if mode == "application/x-ndjson" || mode == "application/ndjson" {
				if value[0] != '{' || !json.Valid(value) {
					return nil, errors.New("each nonempty NDJSON line must be a valid object")
				}
				line = value
			}
			messages = append(messages, string(line))
		}
	}
	if len(messages) == 0 {
		return nil, errors.New("no log events in body")
	}
	return messages, nil
}
