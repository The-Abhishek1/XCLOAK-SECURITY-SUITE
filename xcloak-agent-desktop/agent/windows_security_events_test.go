package agent

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"xcloak-agent-desktop/models"
)

func TestWindowsSecurityXMLPreservesEventFields(t *testing.T) {
	const xml = `<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events"><System><EventID>4625</EventID><EventRecordID>171</EventRecordID><TimeCreated SystemTime="2026-12-16T08:00:00.1234567Z"/></System><EventData><Data Name="TargetUserName">José</Data><Data Name="IpAddress">192.0.2.8</Data><Data Name="LogonType">3</Data></EventData></Event></Events>`
	wide := []byte{0xff, 0xfe}
	for _, code := range utf16.Encode([]rune(`<?xml version="1.0" encoding="UTF-16"?>` + xml)) {
		wide = binary.LittleEndian.AppendUint16(wide, code)
	}
	for name, input := range map[string][]byte{"UTF-8": []byte(xml), "UTF-16": wide} {
		t.Run(name, func(t *testing.T) {
			events, err := decodeWindowsSecurity(input)
			if err != nil || len(events) != 1 || events[0].ID != 171 {
				t.Fatalf("got %v, %v", events, err)
			}
			message := events[0].logMessage()
			for _, field := range []string{"Event ID: 4625", "Event Record ID: 171", "Target Account Name: José", "Source Network Address: 192.0.2.8", "Logon Type: 3"} {
				if !strings.Contains(message, field) {
					t.Errorf("missing %q in %q", field, message)
				}
			}
		})
	}
	if _, err := decodeWindowsSecurity([]byte("<Events><Event/></Events>")); err == nil {
		t.Fatal("record without identity should be rejected")
	}
}

func TestWindowsSecurityCheckpointSurvivesRetryRestartAndReset(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "windows-security.json")
	makeEvent := func(id uint64, eventID int, stamp string) windowsSecurityEvent {
		event := windowsSecurityEvent{ID: id, EventID: eventID}
		event.Time.Value = stamp
		return event
	}
	const old = "2026-12-16T08:00:00Z"
	const cleared = "2026-12-16T09:00:00Z"
	const recent = "2026-12-16T09:01:00Z"
	first, second := makeEvent(100, 4624, old), makeEvent(101, 4625, old)
	third := makeEvent(102, 4634, old)
	clearMarker := makeEvent(1, 1102, cleared)
	newLow, newHigh := makeEvent(2, 4624, recent), makeEvent(103, 4625, recent)

	type queryStep struct {
		filterHint string
		limit      int
		newest     bool
		events     []windowsSecurityEvent
	}
	run := func(steps []queryStep, want []string, deliveryError error) {
		t.Helper()
		call := 0
		var got []models.Log
		err := collectWindowsAuthLogs(42, path, func(filter string, limit int, newest bool) ([]windowsSecurityEvent, error) {
			if call == len(steps) {
				t.Fatalf("unexpected query %q", filter)
			}
			step := steps[call]
			call++
			if !strings.Contains(filter, step.filterHint) || limit != step.limit || newest != step.newest {
				t.Fatalf("query %q, %d, newest=%t does not match fixture %+v", filter, limit, newest, step)
			}
			return append([]windowsSecurityEvent(nil), step.events...), nil
		}, func(logs []models.Log) error {
			got = logs
			return deliveryError
		})
		if !errors.Is(err, deliveryError) || call != len(steps) || len(got) != len(want) {
			t.Fatalf("received %d records and %d queries, err=%v; want %d, %d, %v", len(got), call, err, len(want), len(steps), deliveryError)
		}
		for i, wantID := range want {
			if got[i].LogSource != "Security" || got[i].AgentID != 42 ||
				!strings.Contains(got[i].LogMessage, "Event Record ID: "+wantID+"\n") {
				t.Fatalf("unexpected record %d: %+v", i, got[i])
			}
		}
	}

	initial := []queryStep{{"EventID=4624", 500, true, []windowsSecurityEvent{second, first}}}
	run(initial, []string{"100", "101"}, errors.New("rejected"))
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed upload saved state: %v", err)
	}
	run(initial, []string{"100", "101"}, nil)
	run([]queryStep{{"EventRecordID=101", 501, false, []windowsSecurityEvent{second, third}}}, []string{"102"}, nil)
	run([]queryStep{{"EventRecordID=102", 501, false, []windowsSecurityEvent{third}}}, nil, nil)
	run([]queryStep{
		{"EventRecordID=102", 501, false, []windowsSecurityEvent{newHigh}},
		{"EventID=1102", 1, true, []windowsSecurityEvent{clearMarker}},
		{"EventID=4624", 500, true, []windowsSecurityEvent{newHigh, newLow}},
	}, []string{"2", "103"}, nil)
	run([]queryStep{{"EventRecordID=103", 501, false, []windowsSecurityEvent{newHigh}}}, nil, nil)
}
