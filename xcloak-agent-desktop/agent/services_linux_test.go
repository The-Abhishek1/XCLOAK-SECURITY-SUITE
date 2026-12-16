package agent

import "testing"

func TestSystemdServiceSnapshotDistinguishesRunningFromExited(t *testing.T) {
	snapshot, err := parseSystemdServices(1, "auditd.service loaded active running Audit\nufw.service loaded active exited Firewall\n")
	if err != nil || len(snapshot) != 2 || snapshot[0].ServiceState != "running" || snapshot[1].ServiceState != "exited" {
		t.Fatalf("incorrect daemon state: %+v, %v", snapshot, err)
	}
	if snapshot, err := parseSystemdServices(1, "auditd.service loaded"); snapshot != nil || err == nil {
		t.Fatalf("malformed output was accepted: %+v, %v", snapshot, err)
	}
}
