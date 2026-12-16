//go:build linux

package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScheduledTaskInventoryCronParsing(t *testing.T) {
	input := strings.Join([]string{
		"# comment",
		"CRON_TZ = UTC",
		"@daily backup /usr/bin/example --secret=fixture-value",
		"0 3 * jan-mar MON-FRI root /usr/bin/example",
		"-5 0 * * * root /usr/bin/example",
	}, "\n")
	rows, err := parseCronFile(strings.NewReader(input), "/etc/crontab", true)
	if err != nil || len(rows) != 3 || rows[0].Owner != "backup" || rows[0].Schedule != "@daily" ||
		rows[0].Line != 3 || rows[1].Owner != "root" || rows[2].Schedule != "5 0 * * *" {
		t.Fatalf("system cron inventory: %+v (%v)", rows, err)
	}
	raw, err := json.Marshal(rows)
	if err != nil || strings.Contains(string(raw), "fixture-value") || strings.Contains(string(raw), "/usr/bin/example") {
		t.Fatalf("cron inventory included command content: %s (%v)", raw, err)
	}
	rows, err = parseCronFile(strings.NewReader("@hourly /usr/bin/example"), "/var/spool/cron/crontabs/pilot", false)
	if err != nil || len(rows) != 1 || rows[0].Owner != "pilot" {
		t.Fatalf("user cron inventory: %+v (%v)", rows, err)
	}
	if _, err := parseCronFile(strings.NewReader("@hourly root"), "/etc/crontab", true); err == nil {
		t.Fatal("a cron entry with a missing command should fail the source")
	}
}

func TestScheduledTaskInventoryCronCoverage(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "system-backup"), []byte("0 2 * * * root /usr/bin/example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ignored.bak"), []byte("invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rows, err := readCronDirectories(true, dir)
	if err != nil || len(rows) != 1 || rows[0].Name != "system-backup" {
		t.Fatalf("cron directory inventory: %+v (%v)", rows, err)
	}
	if empty := scheduledTaskOutcome("cron-system", nil, nil); empty.State != "collected" || empty.Items == nil {
		t.Fatalf("confirmed empty source must contain an array: %+v", empty)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad-entry"), []byte("truncated entry\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rows, err = readCronDirectories(true, dir)
	if failed := scheduledTaskOutcome("cron-drop-ins", rows, err); failed.State != "failed" || failed.Items != nil {
		t.Fatalf("unreadable source must not deliver an incomplete snapshot: %+v", failed)
	}
}
