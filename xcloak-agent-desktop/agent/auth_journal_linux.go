package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const (
	authJournalLookback = 15 * time.Minute
	authJournalLimit    = 2000
)

type authJournalCheckpoint struct {
	Since  time.Time
	Cursor string
}

type authJournalBatch struct {
	records []authLogRecord
	cursor  string
	limited bool
}

func collectAuthJournal(checkpoint string, now time.Time, query func(authJournalCheckpoint) (authJournalBatch, error), deliver func([]authLogRecord) error) error {
	var state authJournalCheckpoint
	data, err := os.ReadFile(checkpoint)
	switch {
	case errors.Is(err, os.ErrNotExist):
		// A failed first upload must retry the same historical window.
		state.Since = now.UTC().Add(-authJournalLookback)
		if err := saveAuthLogCheckpoint(checkpoint, state); err != nil {
			return err
		}
	case err != nil:
		return err
	default:
		if err := json.Unmarshal(data, &state); err != nil {
			return fmt.Errorf("read authentication journal checkpoint: %w", err)
		}
		if state.Cursor == "" && state.Since.IsZero() {
			return errors.New("authentication journal checkpoint has no starting point")
		}
	}
	batch, err := query(state)
	if err != nil || len(batch.records) == 0 {
		return err
	}
	if err := deliver(batch.records); err != nil {
		return err
	}
	state.Cursor = batch.cursor
	return saveAuthLogCheckpoint(checkpoint, state)
}

func queryAuthJournal(state authJournalCheckpoint) (authJournalBatch, error) {
	args := []string{
		"--system", "--quiet", "--no-pager", "--output=export", "--lines=all",
		"--output-fields=MESSAGE,_HOSTNAME,_COMM,_PID,SYSLOG_IDENTIFIER,SYSLOG_FACILITY,PRIORITY",
	}
	if state.Cursor == "" {
		args = append(args, "--since="+state.Since.UTC().Format("2006-01-02 15:04:05.000000 UTC"))
	} else {
		// Seek inclusively so older journalctl versions cannot skip the first
		// retained entry when the saved entry has already been rotated out.
		args = append(args, "--cursor="+state.Cursor)
	}
	args = append(args,
		"SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10", "+",
		"_COMM=sshd", "_COMM=sshd-session", "_COMM=sudo", "_COMM=su",
		"_COMM=login", "_COMM=systemd-logind", "_COMM=polkitd",
	)

	ctx, stop := context.WithTimeout(context.Background(), 25*time.Second)
	defer stop()
	cmd := exec.CommandContext(ctx, "journalctl", args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return authJournalBatch{}, err
	}
	if err := cmd.Start(); err != nil {
		return authJournalBatch{}, fmt.Errorf("start authentication journal reader: %w", err)
	}
	batch, readErr := readAuthJournalBatch(stdout, state.Cursor, authJournalLimit)
	timeErr := ctx.Err()
	if readErr != nil || batch.limited {
		stop()
	}
	waitErr := cmd.Wait()
	switch {
	case timeErr != nil:
		return authJournalBatch{}, fmt.Errorf("read authentication journal: %w", timeErr)
	case readErr != nil:
		return authJournalBatch{}, readErr
	case waitErr != nil && !batch.limited:
		return authJournalBatch{}, fmt.Errorf("read system journal (check service permissions and journalctl support): %w", waitErr)
	}
	return batch, nil
}

func readAuthJournalBatch(reader io.Reader, previous string, limit int) (authJournalBatch, error) {
	input := bufio.NewReader(reader)
	var batch authJournalBatch
	messageBytes := 0
	for range limit + 1 { // Allow one extra entry for the inclusive cursor.
		fields, err := readAuthJournalEntry(input)
		if errors.Is(err, io.EOF) {
			return batch, nil
		}
		if err != nil {
			return authJournalBatch{}, fmt.Errorf("read journalctl authentication records: %w", err)
		}
		cursor := fields["__CURSOR"]
		if cursor == "" {
			return authJournalBatch{}, errors.New("journalctl returned an authentication record without a cursor")
		}
		if cursor == previous {
			continue
		}
		micros, err := strconv.ParseInt(fields["__REALTIME_TIMESTAMP"], 10, 64)
		if err != nil || micros <= 0 {
			return authJournalBatch{}, errors.New("journalctl returned an invalid authentication event time")
		}
		msg := fields["MESSAGE"]
		if msg == "" {
			msg = "[XCloak: journal message was empty or unavailable]"
		}
		identifier := fields["_COMM"]
		if identifier == "" {
			identifier = fields["SYSLOG_IDENTIFIER"]
		}
		facility, err := strconv.Atoi(fields["SYSLOG_FACILITY"])
		if err != nil || facility < 0 || facility > 23 {
			facility = 1
		}
		priority, err := strconv.Atoi(fields["PRIORITY"])
		if err != nil || priority < 0 || priority > 7 {
			priority = 5
		}
		message := fmt.Sprintf("<%d>1 %s %s %s %s - - %s", facility*8+priority,
			time.UnixMicro(micros).UTC().Format(time.RFC3339Nano),
			journalHeaderToken(fields["_HOSTNAME"]), journalHeaderToken(identifier), journalHeaderToken(fields["_PID"]), msg)
		if messageBytes+len(message) > maxAuthLogBatch {
			batch.limited = true
			return batch, nil
		}
		key := sha256.Sum256([]byte(cursor))
		batch.records = append(batch.records, authLogRecord{message, fmt.Sprintf("linux-journal-v1:%x", key)})
		batch.cursor = cursor
		messageBytes += len(message)
		if len(batch.records) >= limit {
			batch.limited = true
			return batch, nil
		}
	}
	batch.limited = true
	return batch, nil
}

func readAuthJournalEntry(reader *bufio.Reader) (map[string]string, error) {
	fields := make(map[string]string, 9)
	for {
		line, err := reader.ReadSlice('\n')
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			if errors.Is(err, io.EOF) && (len(line) != 0 || len(fields) != 0) {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
		if len(line) == 1 && line[0] == '\n' {
			return fields, nil
		}
		name, value, text := bytes.Cut(bytes.TrimSuffix(line, []byte{'\n'}), []byte{'='})
		if !text && err != nil {
			return nil, errors.New("invalid journal field header")
		}
		key := string(name)
		var limit int
		switch key {
		case "MESSAGE":
			limit = maxAuthLogLine
		case "__CURSOR", "__REALTIME_TIMESTAMP", "_HOSTNAME", "_COMM", "_PID", "SYSLOG_IDENTIFIER", "SYSLOG_FACILITY", "PRIORITY":
			limit = 512
		}
		if _, exists := fields[key]; exists {
			limit = 0
		}
		var kept []byte
		var truncated bool
		if text {
			kept, truncated, err = readAuthJournalText(reader, value, limit, err)
		} else {
			kept, truncated, err = readAuthJournalBinary(reader, limit)
		}
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		if err != nil {
			return nil, err
		}
		if limit == 0 {
			continue
		}
		if truncated {
			if key != "MESSAGE" {
				return nil, errors.New("authentication journal field exceeded the metadata limit")
			}
			kept = append(kept, " [XCloak truncated oversized auth record]"...)
		}
		fields[key] = string(kept)
	}
}

// Journal Export Format carries plain text on one line. Binary and multiline
// values use a little-endian length followed by the value and a newline.
func readAuthJournalText(reader *bufio.Reader, chunk []byte, limit int, err error) ([]byte, bool, error) {
	var kept []byte
	var truncated bool
	for {
		n := min(len(chunk), limit-len(kept))
		kept = append(kept, chunk[:n]...)
		truncated = truncated || n < len(chunk)
		if err == nil {
			return kept, truncated, nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return nil, false, err
		}
		chunk, err = reader.ReadSlice('\n')
		chunk = bytes.TrimSuffix(chunk, []byte{'\n'})
	}
}

func readAuthJournalBinary(reader *bufio.Reader, limit int) ([]byte, bool, error) {
	var size uint64
	if err := binary.Read(reader, binary.LittleEndian, &size); err != nil {
		return nil, false, err
	}
	if size > math.MaxInt64 {
		return nil, false, errors.New("invalid journal binary field size")
	}
	keptSize := size
	if keptSize > uint64(limit) {
		keptSize = uint64(limit)
	}
	kept := make([]byte, keptSize)
	if _, err := io.ReadFull(reader, kept); err != nil {
		return nil, false, err
	}
	if _, err := io.CopyN(io.Discard, reader, int64(size-keptSize)); err != nil {
		return nil, false, err
	}
	separator, err := reader.ReadByte()
	if err != nil {
		return nil, false, err
	}
	if separator != '\n' {
		return nil, false, errors.New("invalid journal binary field separator")
	}
	return kept, keptSize < size, nil
}

func journalHeaderToken(value string) string {
	if len(value) == 0 || len(value) > 255 || strings.ContainsFunc(value, func(r rune) bool {
		return r < '!' || r > '~'
	}) {
		return "-"
	}
	return value
}
