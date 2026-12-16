//go:build windows

package agent

import "testing"

func TestWindowsEventLogQuery(t *testing.T) {
	// Application is readable without granting access to the Security log.
	events, err := queryWindowsEventLog("Application", "*", 1, true)
	if err != nil {
		t.Fatalf("read native event XML: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("expected one Application record, got %d", len(events))
	}

	events, err = queryWindowsEventLog("Application", "*[System[EventID=0 and EventID=1]]", 1, false)
	if err != nil || len(events) != 0 {
		t.Fatalf("empty native query returned %d records: %v", len(events), err)
	}
}
