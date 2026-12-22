//go:build !windows

package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"xcloak-agent-desktop/models"
)

func QuarantineFile(task models.AgentTask) error {
	var payload QuarantineFilePayload
	if err := json.Unmarshal(task.Payload, &payload); err != nil {
		return err
	}
	if payload.Path == "" {
		return fmt.Errorf("quarantine_file: empty path")
	}

	cleanPath := filepath.Clean(payload.Path)
	if !filepath.IsAbs(cleanPath) {
		return fmt.Errorf("quarantine_file: path must be absolute")
	}
	if isProtectedSystemPath(cleanPath) {
		return fmt.Errorf("quarantine_file: refusing protected system path %s", cleanPath)
	}

	linfo, err := os.Lstat(cleanPath)
	if err != nil {
		return fmt.Errorf("quarantine_file: stat %s: %w", cleanPath, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return fmt.Errorf("quarantine_file: refusing symlink or non-regular file %s", cleanPath)
	}

	qDir, err := ensureQuarantineDir()
	if err != nil {
		return fmt.Errorf("quarantine_file: secure quarantine dir: %w", err)
	}

	// Compute SHA-256 before moving (bounded & O_NOFOLLOW).
	digest, err := boundedFileSHA256(cleanPath, maxQuarantineCopyBytes)
	if err != nil {
		return fmt.Errorf("quarantine_file: hash source: %w", err)
	}

	fileName := uniqueQuarantineFileName(cleanPath)
	newPath := filepath.Join(qDir, fileName)

	if err := os.Rename(cleanPath, newPath); err != nil {
		// Cross-filesystem EXDEV fallback: bounded streaming copy created
		// directly with 0600 (never 0644 then chmod), then remove original.
		copiedDigest, copyErr := safeCopyFile(cleanPath, newPath, maxQuarantineCopyBytes, 0600)
		if copyErr != nil {
			return fmt.Errorf("quarantine_file: move (%v) and copy (%v) both failed", err, copyErr)
		}
		digest = copiedDigest
		if rmErr := os.Remove(cleanPath); rmErr != nil {
			return fmt.Errorf("quarantine_file: copied to %s but failed to remove original: %w", newPath, rmErr)
		}
	}

	// Strip execute bits and restrict access so the quarantined artifact cannot run.
	if err := os.Chmod(newPath, 0600); err != nil {
		return fmt.Errorf("quarantine_file: chmod %s: %w", newPath, err)
	}

	if err := recordQuarantineManifestEntry(qDir, quarantineManifestEntry{
		QuarantinePath: newPath,
		OriginalPath:   cleanPath,
		SHA256:         digest,
		QuarantinedAt:  time.Now().UTC().Format(time.RFC3339),
		Reason:         payload.Reason,
	}); err != nil {
		return fmt.Errorf("quarantine_file: record manifest: %w", err)
	}

	reportQuarantinedFile(task.AgentID, cleanPath, newPath, filepath.Base(cleanPath), payload.Reason)

	fmt.Println("Quarantined:", cleanPath)
	return nil
}
