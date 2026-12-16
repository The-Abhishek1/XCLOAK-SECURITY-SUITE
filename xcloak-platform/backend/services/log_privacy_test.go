package services

import (
	"strings"
	"testing"

	"xcloak-platform/models"
)

func TestRedactLogIdentifiers(t *testing.T) {
	log := models.Log{
		LogSource:  "auth.log",
		LogMessage: "Nov 25 09:30:00 fixture sshd[100]: Accepted publickey for alice from 192.0.2.12 port 41001 ssh2 contact=alice@example.test uid=0",
	}
	fields := NormalizeLog(log.LogSource, log.LogMessage)
	if fields.User != "alice" || fields.SrcIP != "192.0.2.12" {
		t.Fatalf("fixture was not parsed as an SSH log: %+v", fields)
	}
	message, redacted := redactLogIdentifiers(log, fields)
	for _, sensitive := range []string{"alice", "192.0.2.12", "alice@example.test", "uid=0"} {
		if strings.Contains(message, sensitive) || strings.Contains(MarshalParsedFields(redacted), sensitive) {
			t.Errorf("redaction retained %q", sensitive)
		}
	}
	if !strings.Contains(message, "Accepted publickey") || !strings.Contains(message, "41001") {
		t.Errorf("redaction altered diagnostic context: %s", message)
	}
}

func TestWindowsSecurityLogNormalizationAndRedaction(t *testing.T) {
	log := models.Log{
		LogSource: "Security",
		LogMessage: "Event ID: 4625\nEvent Record ID: 1017\nLog Name: Security\nTime Created: 2026-12-16T08:00:00Z\n" +
			"Target Account Name: 101\nSubject Account Name: Event\nSource Network Address: 192.0.2.8\nLogon Type: 3",
	}
	fields := NormalizeLog(log.LogSource, log.LogMessage)
	if fields.EventID != "4625" || fields.EventRecordID != "1017" || fields.Timestamp != "2026-12-16T08:00:00Z" ||
		fields.User != "101" || fields.SubjectUser != "Event" || fields.SrcIP != "192.0.2.8" || fields.AuthResult != "failure" {
		t.Fatalf("unexpected normalized Windows evidence: %+v", fields)
	}
	message, redacted := redactLogIdentifiers(log, fields)
	if redacted.EventRecordID != fields.EventRecordID || redacted.EventID != fields.EventID ||
		redacted.Timestamp != fields.Timestamp || redacted.AuthResult != fields.AuthResult || redacted.LogonType != "3" {
		t.Fatalf("redaction changed evidence metadata: %+v", redacted)
	}
	for _, value := range []string{"Target Account Name: 101", "Subject Account Name: Event", "192.0.2.8"} {
		if strings.Contains(message, value) {
			t.Errorf("retained %q in %q", value, message)
		}
	}
}
