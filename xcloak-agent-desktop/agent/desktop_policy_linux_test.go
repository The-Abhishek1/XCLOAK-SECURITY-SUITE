//go:build linux

package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLinuxUSBInventoryIncludesOnlyUSBDisks(t *testing.T) {
	root := t.TempDir()
	class := filepath.Join(root, "class")
	if err := os.Mkdir(class, 0700); err != nil {
		t.Fatal(err)
	}
	usb := filepath.Join(root, "device", "usb")
	create := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	create(filepath.Join(usb, "idVendor"), "abcd")
	create(filepath.Join(usb, "idProduct"), "1234")
	for _, fixture := range []struct{ name, base, kind string }{
		{"external", usb, "disk"},
		{"partition", usb, "partition"},
		{"internal", filepath.Join(root, "device", "nvme"), "disk"},
	} {
		node := filepath.Join(fixture.base, fixture.name)
		create(filepath.Join(node, "uevent"), "DEVTYPE="+fixture.kind+"\n")
		create(filepath.Join(node, "device", "model"), "Test removable storage\n")
		if err := os.Symlink(node, filepath.Join(class, fixture.name)); err != nil {
			t.Fatal(err)
		}
	}
	devices, err := linuxUSBDevices(class)
	if err != nil || len(devices) != 1 || devices[0].Name != "Test removable storage" || len(devices[0].Key) != 32 {
		t.Fatalf("unexpected USB scan: %#v, %v", devices, err)
	}
}
