//go:build !windows

package agent

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"syscall"
)

// readNewLines reads up to maxLines lines from the current position of f.
// Returns the lines read and the exact number of bytes consumed so the caller
// can advance the stored file offset correctly.
func readNewLines(f *os.File, maxLines int) ([]string, int64) {
	var lines []string
	var totalBytes int64

	reader := bufio.NewReader(f)

	for len(lines) < maxLines {
		line, err := reader.ReadString('\n')
		if err != nil {
			// Leave an unfinished line at the cursor for the next poll.
			if err != io.EOF {
				fmt.Printf("[collector] readNewLines error: %v\n", err)
			}
			break
		}
		totalBytes += int64(len(line))
		if text := trimNewline(line); text != "" {
			lines = append(lines, text)
		}
	}

	return lines, totalBytes
}

// fileInode extracts the inode number from a FileInfo on Linux/macOS.
// Used to detect log rotation (a new file with a different inode replaces
// the old one at the same path).
func fileInode(fi os.FileInfo) uint64 {
	if stat, ok := fi.Sys().(*syscall.Stat_t); ok {
		return stat.Ino
	}
	return 0
}

// trimNewline strips trailing \n and \r from a string.
func trimNewline(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}
