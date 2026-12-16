//go:build !windows

package agent

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"xcloak-agent-desktop/models"
)

const (
	maxAuthLogLine  = 256 << 10
	maxAuthLogBatch = 1 << 20
)

type authLogCheckpoint struct {
	Path       string
	Device     uint64
	Inode      uint64
	Offset     int64
	Generation string
	Anchor     string
}

type authLogRecord struct {
	message string
	uid     string
}

type authLogTail struct {
	bytes [256]byte
	size  int
}

func (tail *authLogTail) append(chunk []byte) {
	width := len(tail.bytes)
	if len(chunk) >= width {
		copy(tail.bytes[:], chunk[len(chunk)-width:])
		tail.size = width
		return
	}
	if dropped := tail.size + len(chunk) - width; dropped > 0 {
		tail.size = copy(tail.bytes[:], tail.bytes[dropped:tail.size])
	}
	tail.size += copy(tail.bytes[tail.size:], chunk)
}

func (tail authLogTail) anchor() string {
	return fmt.Sprintf("%x", sha256.Sum256(tail.bytes[:tail.size]))
}

var authLogTailMu sync.Mutex

func collectAuthLogsTail(agentID int) error {
	authLogTailMu.Lock()
	defer authLogTailMu.Unlock()
	mode := os.Getenv("XCLOAK_AUTH_LOG_SOURCE")
	if mode == "" {
		mode = "auto"
	}
	if mode != "auto" && mode != "file" && mode != "journal" {
		return errors.New("XCLOAK_AUTH_LOG_SOURCE must be auto, file, or journal")
	}
	if mode != "journal" {
		path, err := readableAuthLogFile("/var/log/auth.log", "/var/log/secure")
		if err != nil {
			return err
		}
		if path != "" {
			return collectAuthLogFile(path, authLogCheckpointPath(agentID, "auth-log"), 2000, func(records []authLogRecord) error {
				return sendAuthLogRecords(agentID, filepath.Base(path), records)
			})
		}
		if mode == "file" {
			return errors.New("no readable Linux authentication file at /var/log/auth.log or /var/log/secure")
		}
	}
	return collectAuthJournal(authLogCheckpointPath(agentID, "auth-journal"), time.Now(), queryAuthJournal, func(records []authLogRecord) error {
		return sendAuthLogRecords(agentID, "journal.auth", records)
	})
}

func readableAuthLogFile(paths ...string) (string, error) {
	for _, path := range paths {
		file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
			continue
		}
		if err != nil {
			return "", err
		}
		info, err := file.Stat()
		file.Close()
		if err != nil {
			return "", err
		}
		if info.Mode().IsRegular() {
			return path, nil
		}
	}
	return "", nil
}

func sendAuthLogRecords(agentID int, source string, records []authLogRecord) error {
	logs := make([]models.Log, 0, len(records))
	for _, record := range records {
		logs = append(logs, models.Log{
			AgentID: agentID, LogSource: source, LogMessage: record.message, EventUID: record.uid,
		})
	}
	return uploadAuthLogs(logs)
}

func collectAuthLogFile(path, checkpoint string, limit int, deliver func([]authLogRecord) error) error {
	active, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer active.Close()
	info, err := active.Stat()
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() {
		return errors.New("could not identify regular auth log file")
	}
	next := authLogCheckpoint{Path: path, Device: uint64(stat.Dev), Inode: stat.Ino}

	data, err := os.ReadFile(checkpoint)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var previous authLogCheckpoint
	if err == nil {
		if err := json.Unmarshal(data, &previous); err != nil {
			return fmt.Errorf("read auth log checkpoint: %w", err)
		}
	}
	if previous.Path == path {
		if previous.matches(info) {
			current, err := previous.matchesCursor(active, info.Size())
			if err != nil {
				return err
			}
			if current {
				next = previous
			}
		} else {
			drained, err := drainRotatedAuthLog(checkpoint, previous, limit, deliver)
			if err != nil || drained {
				return err
			}
		}
	}

	return advanceAuthLogFile(active, info.Size(), checkpoint, next, limit, deliver)
}

func (state authLogCheckpoint) matches(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode().IsRegular() && state.Device == uint64(stat.Dev) && state.Inode == stat.Ino
}

func (state authLogCheckpoint) matchesCursor(file *os.File, size int64) (bool, error) {
	if state.Offset < 0 || state.Offset > size {
		return false, nil
	}
	if state.Anchor == "" {
		return true, nil // Earlier agents stored the offset without an anchor.
	}
	tail, err := authLogTailAt(file, state.Offset)
	return tail.anchor() == state.Anchor, err
}

func drainRotatedAuthLog(checkpoint string, previous authLogCheckpoint, limit int, deliver func([]authLogRecord) error) (bool, error) {
	dir, base := filepath.Dir(previous.Path), filepath.Base(previous.Path)
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrPermission) && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.Type().IsRegular() || (!strings.HasPrefix(name, base+".") && !strings.HasPrefix(name, base+"-")) {
			continue
		}
		info, err := entry.Info()
		if err != nil || !previous.matches(info) {
			continue
		}
		file, err := os.Open(filepath.Join(dir, name))
		if errors.Is(err, os.ErrPermission) || errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		defer file.Close()
		info, err = file.Stat()
		if err != nil {
			return false, err
		}
		if !previous.matches(info) {
			continue
		}
		current, err := previous.matchesCursor(file, info.Size())
		if err != nil {
			return false, err
		}
		if current && previous.Offset < info.Size() {
			advanced := false
			err = advanceAuthLogFile(file, info.Size(), checkpoint, previous, limit, func(records []authLogRecord) error {
				advanced = true
				return deliver(records)
			})
			return advanced, err
		}
		if current {
			return false, nil
		}
		break
	}
	slog.Warn("previous auth log is unavailable at its checkpoint", "source", base)
	return false, nil
}

func authLogTailAt(file *os.File, offset int64) (authLogTail, error) {
	var tail authLogTail
	if offset == 0 {
		return tail, nil
	}
	tail.size = len(tail.bytes)
	if offset < int64(tail.size) {
		tail.size = int(offset)
	}
	_, err := file.ReadAt(tail.bytes[:tail.size], offset-int64(tail.size))
	return tail, err
}

func advanceAuthLogFile(file *os.File, size int64, checkpoint string, state authLogCheckpoint, limit int, deliver func([]authLogRecord) error) error {
	tail, err := authLogTailAt(file, state.Offset)
	if err != nil {
		return err
	}
	anchor := tail.anchor()
	if state.Anchor != "" && state.Anchor != anchor {
		return errors.New("auth log changed before reading its batch")
	}
	if state.Generation == "" {
		state.Generation = rand.Text()
		state.Anchor = anchor
		// Persist the identity before uploading so a retry presents the same IDs.
		if err := saveAuthLogCheckpoint(checkpoint, state); err != nil {
			return err
		}
	}

	records, consumed, nextTail, err := readAuthLogBatch(file, size, state, limit, tail)
	if err != nil || consumed == 0 {
		return err
	}
	currentTail, err := authLogTailAt(file, state.Offset+consumed)
	if err != nil {
		return err
	}
	current, err := state.matchesCursor(file, size)
	if err != nil {
		return err
	}
	nextAnchor := nextTail.anchor()
	if !current || nextAnchor != currentTail.anchor() {
		return errors.New("auth log changed while reading its batch")
	}
	if len(records) > 0 {
		if err := deliver(records); err != nil {
			return err
		}
	}
	state.Offset += consumed
	state.Anchor = nextAnchor
	return saveAuthLogCheckpoint(checkpoint, state)
}

func readAuthLogBatch(file *os.File, size int64, state authLogCheckpoint, limit int, tail authLogTail) ([]authLogRecord, int64, authLogTail, error) {
	reader := bufio.NewReader(io.NewSectionReader(file, state.Offset, size-state.Offset))
	var records []authLogRecord
	var consumed int64
	batchBytes := 0
	for scanned := 0; scanned < limit; scanned++ {
		var line []byte
		var length int64
		lineTail := tail
		for {
			chunk, err := reader.ReadSlice('\n')
			length += int64(len(chunk))
			lineTail.append(chunk)
			line = append(line, chunk[:min(len(chunk), maxAuthLogLine-len(line))]...)
			if err == nil {
				break
			}
			if errors.Is(err, io.EOF) {
				return records, consumed, tail, nil // Leave an unfinished record for the next poll.
			}
			if !errors.Is(err, bufio.ErrBufferFull) {
				return nil, 0, tail, err
			}
		}
		message := trimNewline(string(line))
		if length > maxAuthLogLine {
			message += " [XCloak truncated oversized auth record]"
		}
		if batchBytes+len(message) > maxAuthLogBatch {
			break
		}
		if message != "" {
			key := sha256.New()
			fmt.Fprintf(key, "%s:%d:", state.Generation, state.Offset+consumed)
			io.WriteString(key, message)
			records = append(records, authLogRecord{message, fmt.Sprintf("linux-file-v1:%x", key.Sum(nil))})
			batchBytes += len(message)
		}
		consumed += length
		tail = lineTail
	}
	return records, consumed, tail, nil
}
