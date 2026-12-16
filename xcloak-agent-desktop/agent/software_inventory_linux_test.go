//go:build linux

package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSoftwareInventoryLinuxParsers(t *testing.T) {
	const modules = "first 4096 2 dependent,other, Live 0xdeadbeef\nsecond 8192 0 - Unloading 0x1234\n"
	drivers, err := parseLinuxModules(strings.NewReader(modules))
	if err != nil || len(drivers) != 2 || drivers[0].SizeBytes == nil || *drivers[0].SizeBytes != 4096 ||
		drivers[0].UsedBy != "dependent,other" || drivers[1].UsedBy != "" || drivers[1].State != "unloading" {
		t.Fatalf("kernel modules: %+v (%v)", drivers, err)
	}
	encoded, err := json.Marshal(drivers)
	if err != nil || strings.Contains(string(encoded), "0xdeadbeef") {
		t.Fatalf("invalid module payload: %s (%v)", encoded, err)
	}
	if _, err := parseLinuxModules(strings.NewReader("broken -1 0 - Live 0\n")); err == nil {
		t.Fatal("negative module size accepted")
	}

	units, err := parseSystemdStartup("a.service enabled disabled\nb.service enabled-runtime enabled\n")
	if err != nil || len(units) != 2 || units[1].State != "enabled-runtime" {
		t.Fatalf("systemd startup: %+v (%v)", units, err)
	}
	if _, err := parseSystemdStartup("a.service disabled disabled\n"); err == nil {
		t.Fatal("unexpected systemd state accepted")
	}

	dir := t.TempDir()
	for name, body := range map[string]string{
		"hidden.desktop":      "[Desktop Entry]\nName=Hidden helper\nHidden=true\nExec=example --credential=omit-this\n",
		"conditional.desktop": "[Desktop Entry]\nName=Session helper\nOnlyShowIn=GNOME;\n",
		"ignored.txt":         "ignored",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	startup, err := readXDGAutoStart(dir)
	if err != nil || len(startup) != 2 || startup[0].State != "conditional" || startup[1].State != "hidden" ||
		startup[1].Name != "Hidden helper" || startup[1].Location != filepath.Join(dir, "hidden.desktop") {
		t.Fatalf("XDG inventory: %+v (%v)", startup, err)
	}
	encoded, err = json.Marshal(startup)
	if err != nil || strings.Contains(string(encoded), "omit-this") {
		t.Fatalf("invalid XDG payload: %s (%v)", encoded, err)
	}
	empty, err := readXDGAutoStart(filepath.Join(dir, "absent"))
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("absent machine-wide autostart: %+v (%v)", empty, err)
	}
}
