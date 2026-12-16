//go:build !windows

package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

func TestAuthLogCheckpointAdvancesOnlyAfterDelivery(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "auth.log")
	checkpoint := filepath.Join(dir, "state", "checkpoint.json")
	write := func(message string, flags int) {
		t.Helper()
		file, err := os.OpenFile(logFile, os.O_WRONLY|os.O_CREATE|flags, 0600)
		if err != nil {
			t.Fatal(err)
		}
		_, err = file.WriteString(message)
		if err := errors.Join(err, file.Close()); err != nil {
			t.Fatal(err)
		}
	}
	run := func(deliveryErr error, want ...string) []authLogRecord {
		t.Helper()
		var got []string
		var records []authLogRecord
		err := collectAuthLogFile(logFile, checkpoint, 20, func(batch []authLogRecord) error {
			records = append(records, batch...)
			for _, record := range batch {
				got = append(got, record.message)
			}
			return deliveryErr
		})
		if !errors.Is(err, deliveryErr) || !reflect.DeepEqual(got, want) {
			t.Fatalf("got %v, want %v: %v", got, want, err)
		}
		return records
	}

	write("first fixture\npartial", os.O_TRUNC)
	rejected := errors.New("temporary delivery failure")
	failed := run(rejected, "first fixture")
	data, err := os.ReadFile(checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	var state authLogCheckpoint
	if err := json.Unmarshal(data, &state); err != nil || state.Offset != 0 || state.Generation == "" {
		t.Fatalf("failed delivery must preserve the cursor and identity: %+v, %v", state, err)
	}
	if retried := run(nil, "first fixture"); !reflect.DeepEqual(failed, retried) {
		t.Fatal("retry changed the record identity")
	}
	run(nil)
	write(" entry\n", os.O_APPEND)
	run(nil, "partial entry")
	write("unread rotated record\n", os.O_APPEND)

	if err := os.Rename(logFile, logFile+".1"); err != nil {
		t.Fatal(err)
	}
	write("after rotation\n", os.O_TRUNC)
	old := run(rejected, "unread rotated record")
	if retried := run(nil, "unread rotated record"); !reflect.DeepEqual(old, retried) {
		t.Fatal("rotation changed the record identity")
	}
	current := run(nil, "after rotation")
	run(nil)
	write("after rotation and fast regrowth\n", os.O_TRUNC)
	regrown := run(nil, "after rotation and fast regrowth")
	if current[0].uid == regrown[0].uid {
		t.Fatal("truncation reused the previous generation's record identity")
	}
	write("short\nshort\n", os.O_TRUNC)
	pair := run(nil, "short", "short")
	if pair[0].uid == pair[1].uid {
		t.Fatal("identical lines at different offsets share a record identity")
	}
	if err := os.Rename(logFile, filepath.Join(dir, "moved.outside.rotation.pattern")); err != nil {
		t.Fatal(err)
	}
	write("replacement without a readable archive\n", os.O_TRUNC)
	run(nil, "replacement without a readable archive")
}

func TestAuthLogBatchBoundsAndLegacyCheckpoint(t *testing.T) {
	const prefix = "previous\n"
	dir := t.TempDir()
	path := filepath.Join(dir, "auth.log")
	checkpoint := filepath.Join(dir, "state.json")
	large := strings.Repeat("\x00", maxAuthLogLine+42)
	if err := os.WriteFile(path, []byte(prefix+strings.Repeat(large+"\n", 4)+"next\n"), 0600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := saveAuthLogCheckpoint(checkpoint, authLogCheckpoint{Path: path, Inode: fileInode(info), Device: uint64(info.Sys().(*syscall.Stat_t).Dev), Offset: int64(len(prefix))}); err != nil {
		t.Fatal(err)
	}
	check := func(want int, tail string) {
		t.Helper()
		err := collectAuthLogFile(path, checkpoint, 2000, func(records []authLogRecord) error {
			if len(records) != want || !strings.HasSuffix(records[len(records)-1].message, tail) {
				t.Fatalf("got %d records, want %d with tail %q", len(records), want, tail)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	check(3, " [XCloak truncated oversized auth record]")
	check(2, "next")
}

func TestAuthLogTruncateAfterUnacknowledgedFirstBatch(t *testing.T) {
	dir := t.TempDir()
	path, checkpoint := filepath.Join(dir, "auth.log"), filepath.Join(dir, "state.json")
	lostResponse := errors.New("upload response lost")
	var ids []string
	for _, message := range []string{"first event\n", "fresh event\n"} {
		if err := os.WriteFile(path, []byte(message), 0600); err != nil {
			t.Fatal(err)
		}
		err := collectAuthLogFile(path, checkpoint, 10, func(records []authLogRecord) error {
			ids = append(ids, records[0].uid)
			return lostResponse
		})
		if !errors.Is(err, lostResponse) {
			t.Fatal(err)
		}
	}
	if ids[0] == ids[1] {
		t.Fatal("a replacement record at the first unacknowledged offset reused its ID")
	}
}
