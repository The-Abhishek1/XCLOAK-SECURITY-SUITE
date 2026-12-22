package agent

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	maxQuarantineCopyBytes = 256 * 1024 * 1024 // 256 MiB cap on fallback copies
	quarantineManifestName = "manifest.json"
)

var (
	quarantineManifestMu sync.Mutex
	// resolveAgentStateDir can be overridden in unit tests to run unprivileged
	// without touching /var/lib/xcloak or %ProgramData%\XCloak.
	resolveAgentStateDir = defaultAgentStateDir
)

type quarantineManifestEntry struct {
	QuarantinePath string `json:"quarantine_path"`
	OriginalPath   string `json:"original_path"`
	SHA256         string `json:"sha256"`
	QuarantinedAt  string `json:"quarantined_at"`
	Reason         string `json:"reason,omitempty"`
}

type quarantineManifest struct {
	Entries map[string]quarantineManifestEntry `json:"entries"`
}

func defaultAgentStateDir() (string, error) {
	if runtime.GOOS == "windows" {
		if pd := os.Getenv("PROGRAMDATA"); pd != "" {
			return filepath.Join(pd, "XCloak"), nil
		}
		if lad := os.Getenv("LOCALAPPDATA"); lad != "" {
			return filepath.Join(lad, "XCloak"), nil
		}
		return "", fmt.Errorf("neither PROGRAMDATA nor LOCALAPPDATA is set")
	}

	// Privileged default on Linux/macOS: /var/lib/xcloak (never /tmp or /var/tmp).
	if os.Geteuid() == 0 {
		return "/var/lib/xcloak", nil
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		return filepath.Join(cfgDir, "xcloak"), nil
	}
	return "/var/lib/xcloak", nil
}

// ensureAgentStateDir creates the agent state directory with 0700 permissions
// and verifies it is not a symlink.
func ensureAgentStateDir() (string, error) {
	dir, err := resolveAgentStateDir()
	if err != nil {
		return "", err
	}
	if err := ensureSecureDir(dir); err != nil {
		return "", err
	}
	return dir, nil
}

func ensureQuarantineDir() (string, error) {
	base, err := ensureAgentStateDir()
	if err != nil {
		return "", err
	}
	qDir := filepath.Join(base, "quarantine")
	if err := ensureSecureDir(qDir); err != nil {
		return "", err
	}
	return qDir, nil
}

func ensureUpdateStageDir() (string, error) {
	base, err := ensureAgentStateDir()
	if err != nil {
		return "", err
	}
	uDir := filepath.Join(base, "updates")
	if err := ensureSecureDir(uDir); err != nil {
		return "", err
	}
	return uDir, nil
}

func ensureSecureDir(dir string) error {
	if fi, err := os.Lstat(dir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink directory: %s", dir)
		}
		if !fi.IsDir() {
			return fmt.Errorf("expected directory at %s", dir)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm() != 0700 {
			_ = os.Chmod(dir, 0700)
		}
		return nil
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("refusing symlink or non-directory: %s", dir)
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(dir, 0700)
	}
	return nil
}

func uniqueQuarantineFileName(origPath string) string {
	base := filepath.Base(origPath)
	safe := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, base)
	if safe == "" || safe == "." || safe == ".." || safe == quarantineManifestName {
		safe = "quarantined_file"
	}
	if len(safe) > 80 {
		safe = safe[:80]
	}
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	return fmt.Sprintf("%s-%d-%s", safe, time.Now().UTC().UnixNano(), hex.EncodeToString(rnd[:]))
}

// isProtectedSystemPath blocks quarantine or arbitrary restoration into
// critical OS directories.
func isProtectedSystemPath(path string) bool {
	cleaned := filepath.Clean(path)
	if runtime.GOOS == "windows" {
		lower := strings.ToLower(cleaned)
		winProtected := []string{
			`c:\windows`,
			`c:\program files`,
			`c:\program files (x86)`,
			`c:\programdata\microsoft`,
		}
		if sysRoot := strings.ToLower(os.Getenv("SystemRoot")); sysRoot != "" {
			winProtected = append(winProtected, filepath.Clean(sysRoot))
		}
		for _, prefix := range winProtected {
			if lower == prefix || strings.HasPrefix(lower, prefix+`\`) {
				return true
			}
		}
		return false
	}

	if cleaned == "/" {
		return true
	}
	unixProtected := []string{
		"/etc",
		"/usr",
		"/bin",
		"/sbin",
		"/boot",
		"/lib",
		"/lib64",
		"/proc",
		"/sys",
		"/dev",
		"/System",
		"/Library",
	}
	for _, prefix := range unixProtected {
		if cleaned == prefix || strings.HasPrefix(cleaned, prefix+"/") {
			return true
		}
	}
	return false
}

func manifestFilePath(qDir string) string {
	return filepath.Join(qDir, quarantineManifestName)
}

func loadQuarantineManifestLocked(qDir string) (*quarantineManifest, error) {
	m := &quarantineManifest{Entries: make(map[string]quarantineManifestEntry)}
	p := manifestFilePath(qDir)
	f, _, err := openRegularFileNoFollow(p)
	if err != nil {
		if os.IsNotExist(err) {
			return m, nil
		}
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 16*1024*1024))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return m, nil
	}
	if err := json.Unmarshal(data, m); err != nil {
		return nil, err
	}
	if m.Entries == nil {
		m.Entries = make(map[string]quarantineManifestEntry)
	}
	return m, nil
}

func saveQuarantineManifestLocked(qDir string, m *quarantineManifest) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(qDir, ".manifest-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0600); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return err
		}
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, manifestFilePath(qDir))
}

func recordQuarantineManifestEntry(qDir string, entry quarantineManifestEntry) error {
	quarantineManifestMu.Lock()
	defer quarantineManifestMu.Unlock()

	m, err := loadQuarantineManifestLocked(qDir)
	if err != nil {
		return err
	}
	key := filepath.Clean(entry.QuarantinePath)
	if realPath, err := filepath.EvalSymlinks(key); err == nil {
		key = realPath
		entry.QuarantinePath = realPath
	}
	m.Entries[key] = entry
	return saveQuarantineManifestLocked(qDir, m)
}

func lookupQuarantineManifestEntry(qDir, qPathReal string) (quarantineManifestEntry, bool, error) {
	quarantineManifestMu.Lock()
	defer quarantineManifestMu.Unlock()

	m, err := loadQuarantineManifestLocked(qDir)
	if err != nil {
		return quarantineManifestEntry{}, false, err
	}
	entry, ok := m.Entries[filepath.Clean(qPathReal)]
	return entry, ok, nil
}

func deleteQuarantineManifestEntry(qDir, qPathReal string) {
	quarantineManifestMu.Lock()
	defer quarantineManifestMu.Unlock()

	m, err := loadQuarantineManifestLocked(qDir)
	if err != nil {
		return
	}
	delete(m.Entries, filepath.Clean(qPathReal))
	_ = saveQuarantineManifestLocked(qDir, m)
}

// boundedFileSHA256 hashes a regular file without following symlinks, enforcing
// a byte limit so huge/special files cannot cause OOM or hangs.
func boundedFileSHA256(path string, maxBytes int64) (string, error) {
	f, fi, err := openRegularFileNoFollow(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if fi.Size() > maxBytes {
		return "", fmt.Errorf("file exceeds size limit (%d > %d bytes)", fi.Size(), maxBytes)
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxBytes+1))
	if err != nil {
		return "", err
	}
	if n > maxBytes {
		return "", fmt.Errorf("file exceeded size limit (%d bytes) while reading", maxBytes)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// safeCopyFile copies a regular file using bounded streaming io.Copy with a
// restrictive permission mode created atomically (never 0644 then chmod).
func safeCopyFile(src, dst string, maxBytes int64, perm os.FileMode) (string, error) {
	in, fi, err := openRegularFileNoFollow(src)
	if err != nil {
		return "", err
	}
	defer in.Close()
	if fi.Size() > maxBytes {
		return "", fmt.Errorf("file exceeds copy limit (%d > %d bytes)", fi.Size(), maxBytes)
	}

	// Refuse overwriting an existing symlink at destination.
	if dfi, statErr := os.Lstat(dst); statErr == nil {
		if dfi.Mode()&os.ModeSymlink != 0 || !dfi.Mode().IsRegular() {
			return "", fmt.Errorf("refusing to overwrite symlink or non-regular destination: %s", dst)
		}
	}

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, perm)
	if err != nil {
		return "", err
	}
	cleanup := true
	defer func() {
		_ = out.Close()
		if cleanup {
			_ = os.Remove(dst)
		}
	}()

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(in, maxBytes+1))
	if err != nil {
		return "", err
	}
	if n > maxBytes {
		return "", fmt.Errorf("file exceeded copy limit (%d bytes)", maxBytes)
	}
	if err := out.Sync(); err != nil {
		return "", err
	}
	cleanup = false
	return hex.EncodeToString(h.Sum(nil)), nil
}
