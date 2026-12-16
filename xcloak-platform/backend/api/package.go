package api

import (
	"log/slog"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"xcloak-platform/models"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

func ReceivePackages(c *gin.Context) {
	agentID, tenantID := agentIDFromContext(c), tenantIDFromContext(c)
	if c.Query("snapshot") == "by_source" {
		receivePackageSurvey(c, agentID, tenantID)
		return
	}
	packages, ok := readInventoryUpload[models.Package](c, "package")
	if !ok {
		return
	}
	for i := range packages {
		if !validPackage(packages[i]) || !validPackageText(packages[i].Source, 32) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid package record"})
			return
		}
		packages[i].AgentID = agentID
	}
	if err := services.SavePackages(c.Request.Context(), agentID, tenantID, packages); err != nil {
		slog.Error("package upload failed", "agent_id", agentID, "tenant_id", tenantID, "count", len(packages), "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "unable to store package inventory"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "Packages Received"})
}

func receivePackageSurvey(c *gin.Context, agentID, tenantID int) {
	survey, ok := readInventoryPayload[models.PackageSurvey](c, "package survey")
	if !ok {
		return
	}
	if !validPackageSurvey(survey) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid package source survey"})
		return
	}
	if err := repositories.SavePackageSurvey(c.Request.Context(), agentID, tenantID, survey); err != nil {
		slog.Error("package survey failed", "agent_id", agentID, "tenant_id", tenantID, "sources", len(survey.Sources), "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "unable to store package source survey"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "Packages Received", "survey_saved": true})
}

func validPackageSurvey(survey models.PackageSurvey) bool {
	if len(survey.Sources) == 0 || len(survey.Sources) > 8 {
		return false
	}
	seen := make(map[string]bool)
	for _, source := range survey.Sources {
		switch source.Source {
		case "dpkg", "rpm", "pacman", "snap", "flatpak", "pip", "registry", "appx":
		default:
			return false
		}
		if seen[source.Source] {
			return false
		}
		seen[source.Source] = true
		switch source.State {
		case "collected":
			if source.Packages == nil {
				return false
			}
			entries := make(map[[3]string]bool)
			for _, pkg := range source.Packages {
				tag := [3]string{pkg.PackageName, pkg.Version, pkg.Architecture}
				if entries[tag] || !validPackage(pkg) {
					return false
				}
				entries[tag] = true
			}
		case "failed", "unavailable":
			if len(source.Packages) != 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func validPackage(pkg models.Package) bool {
	return strings.TrimSpace(pkg.PackageName) != "" && validPackageText(pkg.PackageName, 255) &&
		validPackageText(pkg.Version, 255) && validPackageText(pkg.Architecture, 64) &&
		validPackageText(pkg.SourcePackage, 255) && validPackageText(pkg.SourceVersion, 255)
}

func validPackageText(value string, limit int) bool {
	return strings.IndexByte(value, 0) == -1 && utf8.RuneCountInString(value) <= limit
}
