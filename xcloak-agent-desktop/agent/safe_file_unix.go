//go:build !windows

package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// openRegularFileNoFollow opens path read-only without following symlinks and
// without blocking on FIFOs/devices, then verifies via fstat that the opened
// descriptor refers to a regular file.
func openRegularFileNoFollow(path string) (*os.File, os.FileInfo, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		_ = syscall.Close(fd)
		return nil, nil, fmt.Errorf("failed to wrap file descriptor for %s", path)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("refusing non-regular file: %s", path)
	}
	return f, fi, nil
}

// writeFileNoFollow writes content to path with the given mode, refusing to
// follow symlinks at the target path.
func writeFileNoFollow(path string, content []byte, perm os.FileMode) error {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fmt.Errorf("refusing to write to symlink or non-regular file: %s", path)
		}
	}
	fd, err := syscall.Open(path, syscall.O_CREAT|syscall.O_WRONLY|syscall.O_TRUNC|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, uint32(perm))
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		_ = syscall.Close(fd)
		return fmt.Errorf("failed to open file descriptor for %s", path)
	}
	defer f.Close()
	if err := f.Chmod(perm); err != nil {
		return err
	}
	if _, err := f.Write(content); err != nil {
		return err
	}
	return f.Sync()
}

// isPseudoFSPath returns true for Linux/Unix kernel pseudo-filesystems that
// should never be collected or read directly as ordinary user files.
func isPseudoFSPath(path string) bool {
	cleaned := filepath.Clean(path)
	for _, prefix := range []string{"/proc", "/sys", "/dev"} {
		if cleaned == prefix || strings.HasPrefix(cleaned, prefix+"/") {
			return true
		}
	}
	return false
}

// isScanSkipFSPath returns true for /proc and /sys (allowing /dev/shm for
// malware drop scanning while openRegularFileNoFollow still rejects devices).
func isScanSkipFSPath(path string) bool {
	cleaned := filepath.Clean(path)
	for _, prefix := range []string{"/proc", "/sys"} {
		if cleaned == prefix || strings.HasPrefix(cleaned, prefix+"/") {
			return true
		}
	}
	return false
}
