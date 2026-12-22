//go:build windows

package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"xcloak-agent-desktop/models"
)

// lockWindowsDirACL removes inherited ACEs and restricts directory access to
// SYSTEM and Administrators before files are placed inside.
func lockWindowsDirACL(dir string) error {
	out, err := exec.Command("icacls", dir,
		"/inheritance:r",
		"/grant:r", `SYSTEM:(OI)(CI)F`,
		"/grant:r", `Administrators:(OI)(CI)F`,
	).CombinedOutput()
	if err != nil {
		return fmt.Errorf("icacls dir %s: %w (%s)", dir, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// lockWindowsFileACL removes inherited ACEs and restricts file access to SYSTEM only.
func lockWindowsFileACL(path string) error {
	out, err := exec.Command("icacls", path,
		"/inheritance:r",
		"/grant:r", `SYSTEM:(F)`,
	).CombinedOutput()
	if err != nil {
		return fmt.Errorf("icacls file %s: %w (%s)", path, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// QuarantineFile on Windows moves the target file into
// %ProgramData%\XCloak\quarantine\ (never %TEMP%) with locked ACLs set BEFORE
// moving/copying files, rejects symlinks/reparse points and protected OS paths,
// and records the entry in the local quarantine manifest.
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
		return fmt.Errorf("quarantine_file: refusing symlink/reparse point or non-regular file %s", cleanPath)
	}

	qDir, err := ensureQuarantineDir()
	if err != nil {
		return fmt.Errorf("quarantine_file: cannot create dir: %w", err)
	}
	// Lock directory ACLs BEFORE moving/copying any files into it.
	if err := lockWindowsDirACL(qDir); err != nil {
		return fmt.Errorf("quarantine_file: lock quarantine dir ACL: %w", err)
	}

	digest, err := boundedFileSHA256(cleanPath, maxQuarantineCopyBytes)
	if err != nil {
		return fmt.Errorf("quarantine_file: hash source: %w", err)
	}

	uniqueName := uniqueQuarantineFileName(cleanPath)
	destPath := filepath.Join(qDir, uniqueName)

	// Move the file; fall back to bounded streaming copy then remove.
	if err := os.Rename(cleanPath, destPath); err != nil {
		copiedDigest, copyErr := safeCopyFile(cleanPath, destPath, maxQuarantineCopyBytes, 0600)
		if copyErr != nil {
			return fmt.Errorf("quarantine_file: move (%v) and copy (%v) both failed", err, copyErr)
		}
		digest = copiedDigest
		if rmErr := os.Remove(cleanPath); rmErr != nil {
			return fmt.Errorf("quarantine_file: copied to %s but failed to remove original: %w", destPath, rmErr)
		}
	}

	if err := lockWindowsFileACL(destPath); err != nil {
		return fmt.Errorf("quarantine_file: lock file ACL: %w", err)
	}

	if err := recordQuarantineManifestEntry(qDir, quarantineManifestEntry{
		QuarantinePath: destPath,
		OriginalPath:   cleanPath,
		SHA256:         digest,
		QuarantinedAt:  time.Now().UTC().Format(time.RFC3339),
		Reason:         payload.Reason,
	}); err != nil {
		return fmt.Errorf("quarantine_file: record manifest: %w", err)
	}

	reportQuarantinedFile(task.AgentID, cleanPath, destPath, filepath.Base(cleanPath), payload.Reason)

	fmt.Printf("[quarantine] %s → %s\n", cleanPath, destPath)
	return nil
}
