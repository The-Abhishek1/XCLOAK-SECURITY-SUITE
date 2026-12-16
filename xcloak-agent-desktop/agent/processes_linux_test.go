package agent

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestParsePSPreservesFirstProcessAndRejectsPartialRows(t *testing.T) {
	rows, err := parsePS(7, "1 0 root 0.0 0.1 init\n42 1 operator 0.2 1.0 process with spaces\n")
	if err != nil || len(rows) != 2 || rows[0].PID != 1 || rows[1].Name != "process with spaces" {
		t.Fatalf("headerless inventory parsed incorrectly: %+v, %v", rows, err)
	}
	for _, partial := range []string{"1 0 root 0.0 0.1 init\n42 1 broken", "1 0 root 0.0 0.1 init\n" + strings.Repeat("x", 70<<10)} {
		if rows, err := parsePS(7, partial); err == nil || len(rows) != 0 {
			t.Fatalf("partial process listing accepted: %d rows, %v", len(rows), err)
		}
	}
}

func TestNativePSIncludesFirstRowAndCurrentProcess(t *testing.T) {
	out, err := buildPSCommand(t.Context()).Output()
	if err != nil {
		t.Fatal(err)
	}
	rows, err := parsePS(7, string(out))
	if err != nil {
		t.Fatal(err)
	}
	first := strings.Fields(string(out))
	if len(first) == 0 || len(rows) == 0 || strconv.Itoa(rows[0].PID) != first[0] {
		t.Fatal("native process list omitted its first process")
	}
	for _, row := range rows {
		if row.PID == os.Getpid() {
			return
		}
	}
	t.Fatal("native process list omitted this test process")
}
