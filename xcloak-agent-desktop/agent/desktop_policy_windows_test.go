//go:build windows

package agent

import (
	"fmt"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"
)

func TestWindowsPolicyRegistryUsesDWORD(t *testing.T) {
	root := registry.CURRENT_USER
	path := fmt.Sprintf(`Software\XCloakPolicyTest-%d`, time.Now().UnixNano())
	t.Cleanup(func() {
		if err := registry.DeleteKey(root, path); err != nil {
			t.Logf("remove test key: %v", err)
		}
	})
	if err := setPolicyDWORD(root, path, denyWriteValue); err != nil {
		t.Fatal(err)
	}
	value, present, err := readPolicyDWORD(root, path, denyWriteValue)
	if err != nil || !present || value != 1 {
		t.Fatalf("unexpected stored setting %d, present %t, error %v", value, present, err)
	}
	if err := removePolicyDWORD(root, path, denyWriteValue); err != nil {
		t.Fatal(err)
	}
	if _, present, err := readPolicyDWORD(root, path, denyWriteValue); err != nil || present {
		t.Fatalf("removed setting remains, present %t, error %v", present, err)
	}
}
