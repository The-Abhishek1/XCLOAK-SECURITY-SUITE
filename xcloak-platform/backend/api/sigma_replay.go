package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"xcloak-platform/services"
)

const sigmaReplayMaxBody = 256 << 10

// PostSigmaReplay evaluates stored logs or submitted test events without
// changing rules or creating live alerts.
func PostSigmaReplay(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, sigmaReplayMaxBody)
	var req struct {
		RuleID  int                           `json:"rule_id"`
		Hours   int                           `json:"hours"`
		Samples *[]services.SigmaReplaySample `json:"samples"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "Replay request exceeds 256 KiB."})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "Provide a valid replay request."})
		return
	}
	if req.RuleID < 0 || req.Hours < 0 || req.Hours > 168 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Use a valid rule ID and a time window of 1–168 hours."})
		return
	}
	if req.Hours == 0 {
		req.Hours = 24
	}

	var samples []services.SigmaReplaySample
	if req.Samples != nil {
		samples = *req.Samples
		if req.RuleID == 0 || len(samples) < 1 || len(samples) > 100 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Choose one rule and provide 1–100 labeled events."})
			return
		}
		for _, sample := range samples {
			if sample.ExpectedMatch == nil || strings.TrimSpace(sample.Message) == "" || len(sample.Message) > 8192 || len(sample.Source) > 100 {
				c.JSON(http.StatusBadRequest, gin.H{"error": "Each event needs a message (up to 8 KiB), an optional source (up to 100 bytes), and a boolean expected_match."})
				return
			}
		}
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()
	tenantID := tenantIDFromContext(c)
	result, err := services.ReplaySigma(ctx, tenantID, req.RuleID, req.Hours, samples)
	switch {
	case errors.Is(err, services.ErrReplayRuleNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "Sigma rule not found."})
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		c.JSON(http.StatusGatewayTimeout, gin.H{"error": "Replay timed out. Try one rule or a shorter time window."})
	case errors.Is(ctx.Err(), context.Canceled):
		return
	case err != nil:
		slog.Error("Sigma replay failed", "tenant_id", tenantID, "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Replay could not load the rules or events."})
	default:
		c.JSON(http.StatusOK, result)
	}
}
