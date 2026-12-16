package agent

import (
	"errors"
	"testing"
)

type memoryDiskPolicy struct {
	present, ownedByAgent bool
	value                 uint64
	writeErr              error
}

func (m *memoryDiskPolicy) read() (uint64, bool, error) { return m.value, m.present, nil }
func (m *memoryDiskPolicy) owned() (bool, error)        { return m.ownedByAgent, nil }
func (m *memoryDiskPolicy) setOwned(owned bool) error   { m.ownedByAgent = owned; return nil }
func (m *memoryDiskPolicy) deny() error {
	if m.writeErr != nil {
		return m.writeErr
	}
	m.present, m.value = true, 1
	return nil
}
func (m *memoryDiskPolicy) clear() error { m.present = false; return nil }

func TestRemovableDiskPolicyLifecycle(t *testing.T) {
	store := &memoryDiskPolicy{}
	check := func(mode string, optIn, secure bool, want string) {
		t.Helper()
		state, err := reconcileRemovableDiskPolicy(mode, optIn, secure, store)
		if err != nil || state != want {
			t.Fatalf("%s policy state %q, error %v, want %q", mode, state, err, want)
		}
	}
	check("deny", false, true, "local_opt_in_required")
	check("deny", true, false, "secure_transport_required")
	if store.present || store.ownedByAgent {
		t.Fatal("unapproved policy altered local configuration")
	}
	check("deny", true, true, "configured")
	check("deny", true, true, "configured")
	if !store.present || !store.ownedByAgent {
		t.Fatal("deny value and ownership were not saved")
	}
	check("monitor", true, true, "monitoring")
	if store.present || store.ownedByAgent {
		t.Fatal("withdrawal did not remove the owned setting")
	}

	store.present, store.value = true, 1
	check("deny", true, true, "externally_configured")
	check("monitor", true, true, "externally_configured")
	if !store.present || store.ownedByAgent {
		t.Fatal("external policy was changed or claimed")
	}
	store.value = 0
	check("deny", true, true, "conflict")
	if store.value != 0 {
		t.Fatal("endpoint policy overrode an existing value")
	}
}

func TestRemovableDiskPolicyReportsWriteError(t *testing.T) {
	store := &memoryDiskPolicy{writeErr: errors.New("test write rejected")}
	if state, err := reconcileRemovableDiskPolicy("deny", true, true, store); state == "configured" || err == nil {
		t.Fatalf("failed native write returned state %q and error %v", state, err)
	}
}
