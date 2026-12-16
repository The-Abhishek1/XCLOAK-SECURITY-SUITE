package api

import (
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/lib/pq"

	"xcloak-platform/models"
	"xcloak-platform/repositories"
)

func GetLogSources(c *gin.Context) {
	sources, err := repositories.GetLogSources(tenantIDFromContext(c))
	if err != nil {
		logSourceError(c, err)
		return
	}
	c.JSON(http.StatusOK, sources)
}

func CreateLogSource(c *gin.Context) {
	var body struct {
		Name       string `json:"name"`
		SourceType string `json:"source_type"`
		IPAddress  string `json:"ip_address"`
		Format     string `json:"format"`
		DeviceType string `json:"device_type"`
	}
	if c.ShouldBindJSON(&body) != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid log source configuration"})
		return
	}

	src := &models.LogSource{
		TenantID: tenantIDFromContext(c), Enabled: true,
		Name: strings.TrimSpace(body.Name), SourceType: strings.TrimSpace(body.SourceType),
		IPAddress: strings.TrimSpace(body.IPAddress), Format: strings.TrimSpace(body.Format),
		DeviceType: strings.TrimSpace(body.DeviceType),
	}
	if src.SourceType != "syslog" && src.SourceType != "http" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "source type must be syslog or http"})
		return
	}
	if src.IPAddress != "" {
		ip, err := netip.ParseAddr(src.IPAddress)
		if src.SourceType != "syslog" || err != nil || ip.Zone() != "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "enter a valid sender IP for a syslog source"})
			return
		}
		src.IPAddress = ip.Unmap().String()
	}
	if src.Format == "" {
		src.Format = "auto"
	}
	if !validLogSourceFields(c, &src.Name, &src.DeviceType, &src.Format) {
		return
	}

	id, key, err := repositories.CreateLogSource(src)
	if err != nil {
		logSourceError(c, err)
		return
	}
	src.ID, src.APIKey = id, key
	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusCreated, src)
}

func UpdateLogSource(c *gin.Context) {
	id, ok := logSourceID(c)
	if !ok {
		return
	}
	var body struct {
		Name       *string `json:"name"`
		DeviceType *string `json:"device_type"`
		Format     *string `json:"format"`
		Enabled    *bool   `json:"enabled"`
	}
	if c.ShouldBindJSON(&body) != nil || body.Enabled == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "valid JSON with an enabled field is required"})
		return
	}
	if !validLogSourceFields(c, body.Name, body.DeviceType, body.Format) {
		return
	}
	if err := repositories.UpdateLogSource(c.Request.Context(), id, tenantIDFromContext(c), body.Name, body.DeviceType, body.Format, *body.Enabled); err != nil {
		logSourceError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func DeleteLogSource(c *gin.Context) {
	id, ok := logSourceID(c)
	if !ok {
		return
	}
	if err := repositories.DeleteLogSource(id, tenantIDFromContext(c)); err != nil {
		logSourceError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func logSourceID(c *gin.Context) (int, bool) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 32)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid log source id"})
		return 0, false
	}
	return int(id), true
}

func validLogSourceFields(c *gin.Context, name, device, format *string) bool {
	for _, field := range []struct {
		label string
		value *string
		min   int
		max   int
	}{{"name", name, 1, 100}, {"device type", device, 0, 100}, {"format", format, 1, 30}} {
		if field.value == nil {
			continue
		}
		*field.value = strings.TrimSpace(*field.value)
		length := utf8.RuneCountInString(*field.value)
		if length < field.min || length > field.max || strings.ContainsRune(*field.value, 0) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid log source " + field.label})
			return false
		}
	}
	return true
}

func logSourceError(c *gin.Context, err error) {
	var conflict *pq.Error
	switch {
	case errors.Is(err, sql.ErrNoRows):
		c.JSON(http.StatusNotFound, gin.H{"error": "log source not found"})
	case errors.As(err, &conflict) && conflict.Code == "23505":
		c.JSON(http.StatusConflict, gin.H{"error": "a log source with that name or sender IP already exists"})
	default:
		slog.Error("log source request failed", "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "unable to complete log source request"})
	}
}
