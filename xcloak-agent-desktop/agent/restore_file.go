package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"xcloak-agent-desktop/models"
)

type RestorePayload struct {
	QuarantinePath string `json:"quarantine_path"`
	RestorePath    string `json:"restore_path"`
}

// RestoreQuarantinedFile moves a quarantined file back to its original path
// recorded in the local quarantine manifest. Refuses paths outside the secure
// quarantine directory, symlinks, arbitrary destination paths, and protected
// OS directories.
func RestoreQuarantinedFile(task models.AgentTask) string {
	msg, err := restoreQuarantinedFile(task)
	if err != nil {
		return "restore_file: " + err.Error()
	}
	return msg
}

func restoreQuarantinedFile(task models.AgentTask) (string, error) {
	var payload RestorePayload
	if err := json.Unmarshal(task.Payload, &payload); err != nil {
		return "", fmt.Errorf("invalid payload: %w", err)
	}

	if payload.QuarantinePath == "" || payload.RestorePath == "" {
		return "", fmt.Errorf("missing quarantine_path or restore_path")
	}

	qDir, err := ensureQuarantineDir()
	if err != nil {
		return "", fmt.Errorf("quarantine directory unavailable: %w", err)
	}
	qDirReal, err := filepath.EvalSymlinks(qDir)
	if err != nil {
		return "", fmt.Errorf("resolve quarantine directory: %w", err)
	}

	// Reject symlinks and non-regular source files before resolving symlinks.
	srcLstat, err := os.Lstat(payload.QuarantinePath)
	if err != nil {
		return "", fmt.Errorf("source not found: %s", payload.QuarantinePath)
	}
	if srcLstat.Mode()&os.ModeSymlink != 0 || !srcLstat.Mode().IsRegular() {
		return "", fmt.Errorf("refusing symlink or non-regular quarantine source: %s", payload.QuarantinePath)
	}

	qPathReal, err := filepath.EvalSymlinks(payload.QuarantinePath)
	if err != nil {
		return "", fmt.Errorf("resolve quarantine source: %w", err)
	}

	// Enforce strict confinement within the quarantine directory.
	rel, err := filepath.Rel(qDirReal, qPathReal)
	if err != nil || rel == "." || rel == ".." ||
		strings.HasPrefix(rel, ".."+string(os.PathSeparator)) ||
		filepath.IsAbs(rel) || filepath.Base(qPathReal) == quarantineManifestName {
		return "", fmt.Errorf("source path %s is outside quarantine directory", payload.QuarantinePath)
	}

	// Verify against the locally persisted quarantine manifest.
	entry, ok, err := lookupQuarantineManifestEntry(qDirReal, qPathReal)
	if err != nil {
		return "", fmt.Errorf("read quarantine manifest: %w", err)
	}
	if !ok {
		return "", fmt.Errorf("source %s is not recorded in local quarantine manifest", payload.QuarantinePath)
	}

	cleanRestore := filepath.Clean(payload.RestorePath)
	if !filepath.IsAbs(cleanRestore) {
		return "", fmt.Errorf("restore_path must be absolute")
	}
	if cleanRestore != filepath.Clean(entry.OriginalPath) {
		return "", fmt.Errorf("restore_path %s does not match recorded original_path", payload.RestorePath)
	}
	if isProtectedSystemPath(cleanRestore) {
		return "", fmt.Errorf("refusing to restore into protected system path %s", cleanRestore)
	}

	// Verify content integrity before restoring.
	if entry.SHA256 != "" {
		actualHash, err := boundedFileSHA256(qPathReal, maxQuarantineCopyBytes)
		if err != nil {
			return "", fmt.Errorf("verify quarantine file integrity: %w", err)
		}
		if !strings.EqualFold(actualHash, entry.SHA256) {
			return "", fmt.Errorf("quarantined file integrity check failed")
		}
	}

	// Reject symlink destination or symlink parent directory.
	if dstLstat, statErr := os.Lstat(cleanRestore); statErr == nil {
		if dstLstat.Mode()&os.ModeSymlink != 0 || !dstLstat.Mode().IsRegular() {
			return "", fmt.Errorf("refusing to overwrite symlink or non-regular destination: %s", cleanRestore)
		}
	}

	destDir := filepath.Dir(cleanRestore)
	if err := os.MkdirAll(destDir, 0755); err != nil {
		return "", fmt.Errorf("cannot create dest dir %s: %w", destDir, err)
	}
	if dInfo, err := os.Lstat(destDir); err != nil || dInfo.Mode()&os.ModeSymlink != 0 || !dInfo.IsDir() {
		return "", fmt.Errorf("refusing symlink or invalid destination directory %s", destDir)
	}

	// Move file; on EXDEV fall back to bounded streaming copy with 0600.
	if err := os.Rename(qPathReal, cleanRestore); err != nil {
		if _, copyErr := safeCopyFile(qPathReal, cleanRestore, maxQuarantineCopyBytes, 0600); copyErr != nil {
			return "", fmt.Errorf("move and copy both failed: %v / %v", err, copyErr)
		}
		if rmErr := os.Remove(qPathReal); rmErr != nil {
			return "", fmt.Errorf("restored copy succeeded but failed to remove quarantined file: %w", rmErr)
		}
	}

	deleteQuarantineManifestEntry(qDirReal, qPathReal)
	return fmt.Sprintf("restored: %s → %s", qPathReal, cleanRestore), nil
}
