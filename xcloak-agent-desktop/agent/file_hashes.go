package agent

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"time"

	"xcloak-agent-desktop/models"
)

// MaxFileSize skips files larger than 50MB to avoid hanging on large binaries.
const MaxFileSize = 50 * 1024 * 1024

const (
	hashMaxFilesPerRun = 20000
	hashMaxTotalBytes  = 1024 * 1024 * 1024 // 1 GiB total read budget per run
	hashMaxRunDuration = 2 * time.Minute
)

// ScanTargets are the directories scanned on every collect_file_hashes task.
// Covers common malware drop locations on Linux.
var ScanTargets = []string{
	"/bin",
	"/usr/bin",
	"/usr/local/bin",
	"/sbin",
	"/usr/sbin",
	"/tmp",
	"/var/tmp",
	"/dev/shm",
}

func CollectFileHashes(agentID int) []models.FileHash {
	var hashes []models.FileHash
	deadline := time.Now().Add(hashMaxRunDuration)
	var totalBytes int64

	for _, target := range ScanTargets {
		if time.Now().After(deadline) || len(hashes) >= hashMaxFilesPerRun || totalBytes >= hashMaxTotalBytes {
			break
		}

		_ = filepath.WalkDir(target, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d == nil {
				return nil
			}
			if time.Now().After(deadline) || len(hashes) >= hashMaxFilesPerRun || totalBytes >= hashMaxTotalBytes {
				return fs.SkipAll
			}
			if isScanSkipFSPath(path) {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type()&fs.ModeSymlink != 0 {
				return nil
			}
			if d.IsDir() {
				return nil
			}

			info, statErr := d.Info()
			if statErr != nil || !info.Mode().IsRegular() || info.Size() > MaxFileSize {
				return nil
			}

			result, hashErr := hashFile(path)
			if hashErr != nil {
				return nil
			}
			totalBytes += result.Size

			hashes = append(hashes, models.FileHash{
				AgentID:    agentID,
				FilePath:   path,
				MD5Hash:    result.MD5Hash,
				SHA256Hash: result.SHA256Hash,
				FileSize:   result.Size,
				FileName:   info.Name(),
			})

			return nil
		})
	}

	return hashes
}

type HashResult struct {
	MD5Hash    string
	SHA256Hash string
	Size       int64
}

func hashFile(path string) (HashResult, error) {
	if isScanSkipFSPath(path) {
		return HashResult{}, fmt.Errorf("skipping pseudo-filesystem path: %s", path)
	}

	file, fi, err := openRegularFileNoFollow(path)
	if err != nil {
		return HashResult{}, err
	}
	defer file.Close()

	if fi.Size() > MaxFileSize {
		return HashResult{}, fmt.Errorf("file exceeds MaxFileSize (%d > %d)", fi.Size(), MaxFileSize)
	}

	md5h := md5.New()
	sha := sha256.New()

	// Bounded single-pass read via TeeReader + LimitReader.
	limited := io.LimitReader(file, int64(MaxFileSize)+1)
	tee := io.TeeReader(limited, md5h)
	n, err := io.Copy(sha, tee)
	if err != nil {
		return HashResult{}, err
	}
	if n > MaxFileSize {
		return HashResult{}, fmt.Errorf("file exceeded MaxFileSize while reading")
	}

	return HashResult{
		MD5Hash:    hex.EncodeToString(md5h.Sum(nil)),
		SHA256Hash: hex.EncodeToString(sha.Sum(nil)),
		Size:       n,
	}, nil
}
