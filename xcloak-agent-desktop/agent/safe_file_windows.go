//go:build windows

package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// openRegularFileNoFollow checks Lstat to reject symlinks/reparse points and
// non-regular files, then opens the file and verifies fstat matches Lstat.
func openRegularFileNoFollow(path string) (*os.File, os.FileInfo, error) {
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("refusing symlink or non-regular file: %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	finfo, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		_ = f.Close()
		return nil, nil, fmt.Errorf("file changed or non-regular during open: %s", path)
	}
	return f, finfo, nil
}

// writeFileNoFollow writes content to path after verifying the target is not
// a symlink or reparse point.
func writeFileNoFollow(path string, content []byte, perm os.FileMode) error {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fmt.Errorf("refusing to write to symlink or non-regular file: %s", path)
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(content); err != nil {
		return err
	}
	return f.Sync()
}

func isPseudoFSPath(path string) bool {
	cleaned := strings.ToLower(filepath.Clean(path))
	return strings.HasPrefix(cleaned, `\\.\`) || strings.HasPrefix(cleaned, `\\?\`)
}

func isScanSkipFSPath(path string) bool {
	return isPseudoFSPath(path)
}
