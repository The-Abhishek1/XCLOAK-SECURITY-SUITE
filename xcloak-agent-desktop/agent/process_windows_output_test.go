package agent

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestWindowsProcessFixturesPreserveCommandLines(t *testing.T) {
	cim, err := parseCIMProcesses(12, []byte(`[{"ProcessId":0,"ParentProcessId":0,"Name":"Idle"},{"ProcessId":42,"ParentProcessId":1,"Name":"fixture.exe","CommandLine":"fixture \"quoted argument\"","ExecutablePath":"C:\\Tools\\fixture.exe"}]`))
	if err != nil || len(cim) != 1 || cim[0].PID != 42 || cim[0].Cmdline != `fixture "quoted argument"` || cim[0].CPUPercent != "" {
		t.Fatalf("CIM result: %+v, %v", cim, err)
	}
	const csv = "Node,CommandLine,ExecutablePath,Name,ParentProcessId,ProcessId\r\r\n" +
		"LOCAL,\"fixture.exe \"\"hello, 世界\"\"\",C:\\Tools\\fixture.exe,fixture.exe,1,42\r\r\n"
	encoded := bytes.NewBuffer([]byte{0xff, 0xfe})
	for _, word := range utf16.Encode([]rune(csv)) {
		if err := binary.Write(encoded, binary.LittleEndian, word); err != nil {
			t.Fatal(err)
		}
	}
	wmic, err := parseWMICProcesses(12, encoded.Bytes())
	if err != nil || len(wmic) != 1 || wmic[0].Cmdline != `fixture.exe "hello, 世界"` || wmic[0].ExePath != `C:\Tools\fixture.exe` {
		t.Fatalf("WMIC result: %+v, %v", wmic, err)
	}
	if _, err := parseWMICProcesses(12, []byte(csv+"incomplete,row\r\n")); err == nil {
		t.Fatal("a partially parsed WMIC list was accepted")
	}
	if _, err := parseCIMProcesses(12, []byte(`[{"Name":"invalid"}]`)); err == nil {
		t.Fatal("a CIM record without a PID was accepted")
	}
}

func TestProcessCommandPreviewBoundsLargeArguments(t *testing.T) {
	argument := strings.Repeat("x", maxProcessCommandBytes-1) + "é" + strings.Repeat("y", 16)
	preview := processCommandPreview(argument)
	if len(preview) > maxProcessCommandBytes+64 || !strings.HasSuffix(preview, "[XCloak truncated command line]") {
		t.Fatalf("oversized command line preview length %d", len(preview))
	}
}
