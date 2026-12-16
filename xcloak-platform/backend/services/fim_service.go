package services

import (
	"context"
	"fmt"
	"log/slog"
	"path"
	"strings"

	"xcloak-platform/models"
	"xcloak-platform/repositories"
)

// ProcessFIMScan commits the scan receipt, baseline, and change records
// atomically before emitting notifications.
func ProcessFIMScan(ctx context.Context, tenantID int, scan models.FIMScanPayload) error {
	receipt := models.FIMScanReceipt{
		Files: len(scan.Files), WatchedRoots: len(scan.WatchPaths),
		ExcludedPaths: len(scan.ExcludedPaths), Coverage: "unreported",
	}
	var complete []string
	if scan.CompletePaths != nil {
		complete = *scan.CompletePaths
		receipt.CheckedRoots = len(complete)
		receipt.Coverage = "complete"
		if len(complete) != len(scan.WatchPaths) || len(scan.ExcludedPaths) > 0 {
			receipt.Coverage = "partial"
		}
	} else if scan.SkipDeletion {
		receipt.Coverage = "partial"
	}

	var alerts []models.FIMAlert
	err := repositories.WithFIMTransaction(ctx, scan.AgentID, tenantID, func(tx repositories.FIMTransaction) error {
		baseline, err := tx.Baselines()
		if err != nil {
			return err
		}
		initialized := tx.BaselineInitialized || len(baseline) > 0
		receipt.BaselineInitialized = initialized || len(scan.Files) > 0 || receipt.Coverage == "complete"
		if !initialized {
			for _, f := range scan.Files {
				if err := tx.StoreBaseline(f); err != nil {
					return err
				}
			}
			return tx.StoreReceipt(receipt)
		}

		pending, err := tx.Pending()
		if err != nil {
			return err
		}
		existing := make(map[string]models.FIMBaseline, len(baseline))
		for _, b := range baseline {
			existing[b.FilePath] = b
		}
		seen := make(map[string]bool, len(scan.Files))
		record := func(change models.FIMAlert) error {
			if last, ok := pending[change.FilePath]; ok {
				if sameFIMObservation(last, change) {
					return nil
				}
				if err := tx.FinishReview(last.ID, "superseded"); err != nil {
					return err
				}
			}
			change, err := tx.RecordChange(change)
			if err == nil {
				alerts = append(alerts, change)
			}
			return err
		}
		resolve := func(path string) error {
			if previous, ok := pending[path]; ok {
				return tx.FinishReview(previous.ID, "resolved")
			}
			return nil
		}
		for _, f := range scan.Files {
			seen[f.FilePath] = true
			prior, known := existing[f.FilePath]
			if f.Mode == "" && known {
				f.Mode, f.UID, f.GID = prior.FileMode, prior.FileUID, prior.FileGID
			}
			change := models.FIMAlert{
				FilePath: f.FilePath, OldHash: prior.SHA256, NewHash: f.SHA256,
				OldMode: prior.FileMode, NewMode: f.Mode, OldUID: prior.FileUID, NewUID: f.UID,
				OldGID: prior.FileGID, NewGID: f.GID, NewFileSize: f.FileSize, NewModTime: f.ModTime,
			}
			switch {
			case !known:
				change.ChangeType = "created"
			case prior.SHA256 != f.SHA256:
				change.ChangeType = "modified"
			case prior.FileMode != "" && (prior.FileMode != f.Mode || prior.FileUID != f.UID || prior.FileGID != f.GID):
				change.ChangeType = "permission_change"
			default:
				if err := resolve(f.FilePath); err != nil {
					return err
				}
				// Older baselines may lack ownership metadata. A matching
				// hash can establish the initial metadata without a change event.
				if prior.FileMode == "" && f.Mode != "" {
					if err := tx.StoreBaseline(f); err != nil {
						return err
					}
				}
				continue
			}
			if err := record(change); err != nil {
				return err
			}
		}

		excluded := make(map[string]bool, len(scan.ExcludedPaths))
		for _, path := range scan.ExcludedPaths {
			excluded[path] = true
		}
		missing := func(candidate string) bool {
			if !strings.HasPrefix(candidate, "/") || seen[candidate] || !FIMPathInScope(candidate, complete) {
				return false
			}
			// An excluded directory or symlink also invalidates coverage
			// for paths previously tracked underneath it.
			for {
				if excluded[candidate] {
					return false
				}
				if candidate == "/" {
					return true
				}
				candidate = path.Dir(candidate)
			}
		}
		for _, old := range baseline {
			if missing(old.FilePath) {
				if err := record(models.FIMAlert{FilePath: old.FilePath, ChangeType: "deleted",
					OldHash: old.SHA256, OldMode: old.FileMode, OldUID: old.FileUID, OldGID: old.FileGID}); err != nil {
					return err
				}
			}
		}
		for file, change := range pending {
			if change.ChangeType == "created" && missing(file) {
				if err := resolve(file); err != nil {
					return err
				}
			} else if !seen[file] && !missing(file) && FIMPathInScope(file, scan.WatchPaths) {
				if err := tx.FinishReview(change.ID, "unverified"); err != nil {
					return err
				}
			}
		}
		return tx.StoreReceipt(receipt)
	})
	if err != nil {
		return err
	}
	for _, change := range alerts {
		notifyFIMChange(change)
	}
	return nil
}

func sameFIMObservation(a, b models.FIMAlert) bool {
	return a.ChangeType == b.ChangeType && a.NewHash == b.NewHash &&
		a.NewMode == b.NewMode && a.NewUID == b.NewUID && a.NewGID == b.NewGID && a.NewFileSize == b.NewFileSize
}

func FIMPathInScope(path string, roots []string) bool {
	for _, root := range roots {
		if path == root || root == "/" || strings.HasPrefix(path, root+"/") {
			return true
		}
	}
	return false
}

func notifyFIMChange(change models.FIMAlert) {
	agentID, path, changeType := change.AgentID, change.FilePath, change.ChangeType
	if IsKafkaEnabled() {
		go PublishFIMAlert(agentID, path, changeType, change.NewHash)
	} else {
		go queueFIMQuarantineIfCritical(agentID, path, changeType)
	}

	severity := "high"
	if changeType == "created" {
		severity = "medium"
	}
	logMessage := fmt.Sprintf("%s: %s", changeType, path)
	if change.OldHash != "" {
		logMessage += fmt.Sprintf(" (hash was: %s)", truncate(change.OldHash, 12))
	}
	if change.OldMode != "" && change.NewMode != "" && change.OldMode != change.NewMode {
		logMessage += fmt.Sprintf(" [mode: %s → %s]", change.OldMode, change.NewMode)
	}
	if err := CreateAlert(models.Alert{
		AgentID: agentID, Severity: severity, RuleName: "File Integrity Violation",
		LogMessage: logMessage, MitreTactic: "Defense Evasion", MitreTechnique: "T1565",
		MitreName: "Data Manipulation", Fingerprint: fmt.Sprintf("fim-%d-%s-%s", agentID, changeType, path),
	}); err != nil {
		slog.Warn("FIM notification failed", "agent_id", agentID, "change_id", change.ID, "error", err)
	}
}
