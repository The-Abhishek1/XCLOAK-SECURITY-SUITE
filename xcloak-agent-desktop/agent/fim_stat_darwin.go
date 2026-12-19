//go:build darwin

package agent

import (
	"os"
	"syscall"
)

func openFIMFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

func fimFileOwner(info os.FileInfo) (int64, int64) {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return int64(stat.Uid), int64(stat.Gid)
	}
	return 0, 0
}
