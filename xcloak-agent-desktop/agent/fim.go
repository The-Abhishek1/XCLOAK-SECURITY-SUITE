package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
	"unicode/utf8"
)

// DefaultWatchPaths is the default list of paths monitored for FIM.
var DefaultWatchPaths = []string{
	"/etc/passwd",
	"/etc/shadow",
	"/etc/sudoers",
	"/etc/ssh/sshd_config",
	"/etc/crontab",
	"/etc/hosts",
	"/etc/hostname",
	"/etc/resolv.conf",
	"/etc/ld.so.conf",
	"/etc/ld.so.preload",
	"/etc/pam.d",
	"/usr/bin/sudo",
	"/usr/bin/passwd",
	"/usr/bin/su",
	"/bin/bash",
	"/bin/sh",
	"/usr/sbin/sshd",
	"/usr/lib/systemd/system",
	"/etc/systemd/system",
}

// fimFileEntry matches the server's FIMFileEntry JSON shape.
// Mode, Owner, and Group enable permission/ownership change detection
// in addition to hash-based integrity checks.
type fimFileEntry struct {
	FilePath string `json:"file_path"`
	SHA256   string `json:"sha256_hash"`
	FileSize int64  `json:"file_size"`
	Mode     string `json:"mode,omitempty"` // e.g. "-rwsr-xr-x"
	UID      int64  `json:"uid,omitempty"`
	GID      int64  `json:"gid,omitempty"`
	ModTime  string `json:"mod_time,omitempty"` // RFC3339
}

type fimScanPayload struct {
	AgentID       int            `json:"agent_id"`
	Files         []fimFileEntry `json:"files"`
	WatchPaths    []string       `json:"watch_paths"`
	CompletePaths []string       `json:"complete_paths"`
	ExcludedPaths []string       `json:"excluded_paths,omitempty"`
	SkipDeletion  bool           `json:"skip_deletion,omitempty"`
}

type fimTaskPayload struct {
	WatchPaths []string `json:"watch_paths"`
}

const fimScanUploadPath = "/api/agents/fim"
const fimMaxFileSize = 100 << 20

var fimScanMutex sync.Mutex
var errFIMBudget = errors.New("file monitoring scan limit reached")

type fimScanBudget struct {
	entries int
	bytes   int64
	until   time.Time
}

func newFIMScanBudget() fimScanBudget {
	return fimScanBudget{entries: 20000, bytes: 512 << 20, until: time.Now().Add(45 * time.Second)}
}

func (b *fimScanBudget) visit() error {
	if b.entries == 0 || time.Now().After(b.until) {
		return errFIMBudget
	}
	b.entries--
	return nil
}

// RunFIMScan hashes watched files and submits observations and verified scope.
func RunFIMScan(agentID int, taskPayload []byte) (int, error) {
	if !fimScanMutex.TryLock() {
		return 0, errors.New("another file monitoring scan is running")
	}
	defer fimScanMutex.Unlock()

	var taskPL fimTaskPayload
	if len(taskPayload) != 0 {
		if err := json.Unmarshal(taskPayload, &taskPL); err != nil {
			return 0, fmt.Errorf("invalid file monitoring scan task: %w", err)
		}
	}
	paths := taskPL.WatchPaths
	if len(paths) == 0 {
		paths = DefaultWatchPaths
	}
	payload, err := collectFIMScan(agentID, paths)
	if err != nil {
		return 0, err
	}
	if err := uploadInventory(fimScanUploadPath, payload); err != nil {
		return 0, err
	}
	if payload.SkipDeletion {
		return len(payload.Files), fmt.Errorf("partial scan saved (%d files, %d/%d roots checked, %d paths excluded)",
			len(payload.Files), len(payload.CompletePaths), len(payload.WatchPaths), len(payload.ExcludedPaths))
	}
	return len(payload.Files), nil
}

func collectFIMScan(agentID int, paths []string) (fimScanPayload, error) {
	payload := fimScanPayload{AgentID: agentID, Files: []fimFileEntry{}, CompletePaths: []string{}}
	if len(paths) > 256 {
		return payload, errors.New("too many file monitoring roots")
	}
	for _, root := range paths {
		if !filepath.IsAbs(root) || len(root) > 4096 || !utf8.ValidString(root) {
			return payload, errors.New("file monitoring roots must be valid absolute paths")
		}
		path := filepath.Clean(root)
		if !slices.Contains(payload.WatchPaths, path) {
			payload.WatchPaths = append(payload.WatchPaths, path)
		}
	}
	observed, omitted := make(map[string]bool), make(map[string]bool)
	budget := newFIMScanBudget()
	for _, root := range payload.WatchPaths {
		files, excluded, err := scanFIMRoot(root, &budget)
		if err == nil {
			payload.CompletePaths = append(payload.CompletePaths, root)
		} else {
			slog.Debug("file monitoring root incomplete", "path", root, "err", err)
		}
		for _, file := range files {
			if !observed[file.FilePath] {
				payload.Files = append(payload.Files, file)
				observed[file.FilePath] = true
			}
		}
		for _, path := range excluded {
			if !omitted[path] {
				payload.ExcludedPaths = append(payload.ExcludedPaths, path)
				omitted[path] = true
			}
		}
		if errors.Is(err, errFIMBudget) {
			break
		}
	}
	payload.ExcludedPaths = slices.DeleteFunc(payload.ExcludedPaths, func(path string) bool { return observed[path] })
	payload.SkipDeletion = len(payload.CompletePaths) != len(payload.WatchPaths) || len(payload.ExcludedPaths) > 0
	return payload, nil
}

func scanFIMRoot(root string, budget *fimScanBudget) ([]fimFileEntry, []string, error) {
	info, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, budget.visit()
	}
	if err != nil {
		return nil, nil, err
	}

	if info.Mode()&os.ModeSymlink != 0 {
		// Explicit file roots can point at managed files through a symlink.
		// Never descend into a symlinked directory.
		info, err = os.Stat(root)
		if err != nil || info.IsDir() {
			return nil, []string{root}, nil
		}
	}
	var files []fimFileEntry
	var excluded []string
	var scanErr error
	check := func(path string, info os.FileInfo) error {
		if err := budget.visit(); err != nil {
			return err
		}
		if !utf8.ValidString(path) || len(path) > 4096 {
			scanErr = errors.New("a watched path cannot be represented in the scan")
			return nil
		}
		if !info.Mode().IsRegular() || info.Size() > fimMaxFileSize {
			excluded = append(excluded, path)
			return nil
		}
		if info.Size() > budget.bytes {
			return errFIMBudget
		}
		budget.bytes -= info.Size()
		entry, err := fimHashFile(path, info)
		if err != nil {
			excluded = append(excluded, path)
			slog.Debug("file monitoring could not read file", "path", path, "err", err)
		} else {
			files = append(files, entry)
		}
		return nil
	}
	if !info.IsDir() {
		err := check(root, info)
		return files, excluded, errors.Join(scanErr, err)
	}

	err = filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			scanErr = walkErr
			return nil
		}
		if entry.IsDir() {
			return budget.visit()
		}
		info, err := entry.Info()
		if err != nil {
			scanErr = err
			return nil
		}
		return check(path, info)
	})
	return files, excluded, errors.Join(scanErr, err)
}

// fimHashFile hashes the opened regular file and uses metadata from the
// same inode. Reject files that move or change while being measured.
func fimHashFile(path string, expected os.FileInfo) (fimFileEntry, error) {
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fimFileEntry{}, err
	}
	file, err := openFIMFile(target)
	if err != nil {
		return fimFileEntry{}, err
	}
	defer file.Close()
	before, err := file.Stat()
	if err != nil {
		return fimFileEntry{}, err
	}
	if !before.Mode().IsRegular() || !os.SameFile(expected, before) || before.Size() != expected.Size() ||
		before.Size() > fimMaxFileSize {
		return fimFileEntry{}, errors.New("watched path changed before hashing")
	}
	digest := sha256.New()
	size, err := io.Copy(digest, io.LimitReader(file, before.Size()+1))
	if err != nil {
		return fimFileEntry{}, err
	}
	after, err := os.Stat(path)
	if err != nil {
		return fimFileEntry{}, err
	}
	uid, gid := fimFileOwner(before)
	afterUID, afterGID := fimFileOwner(after)
	if size != before.Size() || !os.SameFile(before, after) || after.Size() != before.Size() ||
		!before.ModTime().Equal(after.ModTime()) || before.Mode() != after.Mode() || uid != afterUID || gid != afterGID {
		return fimFileEntry{}, errors.New("watched file changed while hashing")
	}
	return fimFileEntry{
		FilePath: path, SHA256: hex.EncodeToString(digest.Sum(nil)), FileSize: size,
		Mode: before.Mode().String(), UID: uid, GID: gid,
		ModTime: before.ModTime().UTC().Format(time.RFC3339Nano),
	}, nil
}
