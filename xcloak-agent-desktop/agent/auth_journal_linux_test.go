package agent

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"xcloak-agent-desktop/models"
)

func TestAuthJournalKeepsBootstrapAndCursorUntilAcknowledged(t *testing.T) {
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "journal.json")
	lost := errors.New("lost response")
	const observed = "__REALTIME_TIMESTAMP=1797411000000000\n"
	var raw bytes.Buffer
	raw.WriteString("__CURSOR=previous\n" + observed + "MESSAGE=already read\n\n")
	raw.WriteString("__CURSOR=new-a\n" + observed + "_HOSTNAME=test-host\n_COMM=sshd\n_PID=32\nSYSLOG_FACILITY=10\nPRIORITY=6\nMESSAGE=Failed password for fixture from 192.0.2.9 port 22 ssh2\n\n")
	raw.WriteString("__CURSOR=new-b\n" + observed + "MESSAGE\n")
	if err := binary.Write(&raw, binary.LittleEndian, uint64(len("line one\nline two"))); err != nil {
		t.Fatal(err)
	}
	raw.WriteString("line one\nline two\n\n")
	raw.WriteString("__CURSOR=new-c\n" + observed + "\n")
	var attempts [][]authLogRecord
	query := func(state authJournalCheckpoint) (authJournalBatch, error) {
		if state.Cursor != "" || !state.Since.Equal(now.Add(-authJournalLookback)) {
			t.Fatalf("bootstrap boundary moved: %+v", state)
		}
		return readAuthJournalBatch(bytes.NewReader(raw.Bytes()), "previous", 3)
	}
	for attempt, result := range []error{lost, nil} {
		err := collectAuthJournal(path, now.Add(time.Duration(attempt)*time.Hour), query, func(records []authLogRecord) error {
			attempts = append(attempts, records)
			return result
		})
		if !errors.Is(err, result) {
			t.Fatal(err)
		}
	}
	if !reflect.DeepEqual(attempts[0], attempts[1]) || len(attempts[1]) != 3 {
		t.Fatalf("retry changed the batch: %v", attempts)
	}
	got := attempts[1]
	if !strings.HasPrefix(got[0].message, "<86>1 ") || !strings.Contains(got[0].message, "test-host sshd 32 - - Failed password") ||
		!strings.HasSuffix(got[1].message, " line one\nline two") || !strings.Contains(got[2].message, "empty or unavailable") ||
		got[0].uid == got[1].uid {
		t.Fatalf("unexpected journal records: %+v", got)
	}
	if err := collectAuthJournal(path, now, func(state authJournalCheckpoint) (authJournalBatch, error) {
		if state.Cursor != "new-c" {
			t.Fatalf("expected the acknowledged cursor, got %+v", state)
		}
		return readAuthJournalBatch(strings.NewReader("__CURSOR=new-c\n"+observed+"\n"), state.Cursor, 3)
	}, func([]authLogRecord) error {
		t.Fatal("an already acknowledged boundary was queued again")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestAuthJournalOversizedFieldsDoNotBlockFollowingEvents(t *testing.T) {
	const observed = "__REALTIME_TIMESTAMP=1797411000000000\n"
	var raw bytes.Buffer
	raw.WriteString("__CURSOR=big-text\n" + observed + "MESSAGE=" + strings.Repeat("A", maxAuthLogLine+1) + "\n\n")
	raw.WriteString("__CURSOR=big-binary\n" + observed + "MESSAGE\n")
	if err := binary.Write(&raw, binary.LittleEndian, uint64(maxAuthLogLine+1)); err != nil {
		t.Fatal(err)
	}
	raw.WriteString(strings.Repeat("B", maxAuthLogLine+1))
	raw.WriteString("\nMASKED_FIELD=" + strings.Repeat("hidden", maxAuthLogLine) + "\n\n")
	raw.WriteString("__CURSOR=next\n" + observed + "MESSAGE=following event\n\n")
	batch, err := readAuthJournalBatch(bytes.NewReader(raw.Bytes()), "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.records) != 3 || batch.cursor != "next" ||
		!strings.HasSuffix(batch.records[0].message, "[XCloak truncated oversized auth record]") ||
		!strings.HasSuffix(batch.records[1].message, "[XCloak truncated oversized auth record]") ||
		!strings.HasSuffix(batch.records[2].message, "following event") {
		t.Fatalf("oversized record disrupted collection: %d records, cursor %q", len(batch.records), batch.cursor)
	}
	if _, err := readAuthJournalBatch(strings.NewReader("__CURSOR=partial\nMESSAGE\n"), "", 10); err == nil {
		t.Fatal("an incomplete journal entry was acknowledged")
	}
}

func TestAuthJournalNativeCollectionFiltersRetriesAndResumesAfterRotation(t *testing.T) {
	remote := os.Getenv("XCLOAK_TEST_JOURNAL_REMOTE")
	if remote == "" {
		t.Skip("set XCLOAK_TEST_JOURNAL_REMOTE to a systemd-journal-remote binary")
	}
	journalctl, err := exec.LookPath("journalctl")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "agent-state"))
	t.Setenv("XCLOAK_AUTH_LOG_SOURCE", "journal")
	t.Setenv("XCLOAK_TEST_JOURNALCTL", journalctl)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	wrapper := `#!/bin/sh
[ "$1" = "--system" ] || exit 97
shift
exec "$XCLOAK_TEST_JOURNALCTL" "--file=$XCLOAK_TEST_JOURNAL_FILE" "$@"
`
	if err := os.WriteFile(filepath.Join(dir, "journalctl"), []byte(wrapper), 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(-time.Minute)
	buildJournal := func(name, boot string, obs []string, offset int) string {
		t.Helper()
		var records strings.Builder
		for index, entry := range obs {
			fields, message, _ := strings.Cut(entry, "|")
			fmt.Fprintf(&records, "__REALTIME_TIMESTAMP=%d\n__MONOTONIC_TIMESTAMP=%d\n_BOOT_ID=%s\n_MACHINE_ID=9fb895c16d424649ace2686cf0ea80ce\n_HOSTNAME=fixture-linux\n_PID=56\n%s\nMESSAGE=%s\n\n",
				now.Add(time.Duration(offset+index)*time.Second).UnixMicro(), 1_000_000*(index+1), boot, fields, message)
		}
		path := filepath.Join(dir, name+".journal")
		cmd := exec.Command(remote, "--split-mode=none", "--output="+path, "-")
		cmd.Stdin = strings.NewReader(records.String())
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("create isolated journal: %s (%v)", output, err)
		}
		return path
	}
	first := buildJournal("first", "642420a1960d415095fb78a065004a24", []string{
		"_COMM=sshd\nSYSLOG_FACILITY=10\nPRIORITY=6|Accepted password for fixture from 192.0.2.8 port 22 ssh2",
		"_COMM=fixture\nSYSLOG_FACILITY=3|unrelated service message",
		"_COMM=sudo\nPRIORITY=6|fixture : TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/true",
	}, 0)
	replacement := buildJournal("replacement", "8564c97358414bd88f777d70a7a6a609", []string{
		"_COMM=login\nSYSLOG_FACILITY=4|pam_unix(login:session): session opened for user fixture",
	}, 10)

	var mutex sync.Mutex
	var requests [][]models.Log
	seen := map[string]bool{}
	uploads := func() [][]models.Log {
		mutex.Lock()
		defer mutex.Unlock()
		return append([][]models.Log(nil), requests...)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agents/logs" || r.Header.Get("Authorization") != "Bearer fixture-auth-token" {
			http.Error(w, "unauthorized fixture upload", http.StatusUnauthorized)
			return
		}
		var logs []models.Log
		if err := json.NewDecoder(r.Body).Decode(&logs); err != nil {
			t.Error(err)
			http.Error(w, "invalid fixture", http.StatusBadRequest)
			return
		}
		mutex.Lock()
		defer mutex.Unlock()
		requests = append(requests, logs)
		stored := 0
		for _, log := range logs {
			if log.LogSource != "journal.auth" || !strings.HasPrefix(log.EventUID, "linux-journal-v1:") {
				t.Errorf("invalid journal receipt: %+v", log)
			}
			if !seen[log.EventUID] {
				stored++
				seen[log.EventUID] = true
			}
		}
		if len(requests) == 1 {
			http.Error(w, "fixture server committed but lost response", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintf(w, `{"message":"Logs Received","received":%d,"stored":%d,"duplicates":%d}`, len(logs), stored, len(logs)-stored)
	}))
	defer server.Close()
	t.Setenv("SERVER_URL", server.URL)
	if err := SaveToken("fixture-auth-token"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XCLOAK_TEST_JOURNAL_FILE", first)
	if err := CollectAuthLogs(1); err == nil {
		t.Fatal("rejected journal delivery was acknowledged")
	}
	for range 2 {
		if err := CollectAuthLogs(1); err != nil {
			t.Fatal(err)
		}
	}
	if sent := uploads(); len(sent) != 2 || len(sent[0]) != 2 || !reflect.DeepEqual(sent[0], sent[1]) ||
		!strings.Contains(sent[0][0].LogMessage, "Accepted password") ||
		!strings.Contains(sent[0][1].LogMessage, "TTY=pts/1") {
		t.Fatalf("unexpected native poll or retry: %+v", sent)
	}
	t.Setenv("XCLOAK_TEST_JOURNAL_FILE", replacement)
	if err := CollectAuthLogs(1); err != nil {
		t.Fatal(err)
	}
	if sent := uploads(); len(sent) != 3 || len(sent[2]) != 1 || !strings.Contains(sent[2][0].LogMessage, "session opened") {
		t.Fatalf("replacement journal lost its first retained authentication event: %+v", sent)
	}
}
