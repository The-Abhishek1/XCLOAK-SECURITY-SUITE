package agent

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLinuxSecurityPostureChecksRequireEvidence(t *testing.T) {
	fixture := t.TempDir()
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	efi := filepath.Join(fixture, secureBootVariable)
	if observed := readEFISecureBoot(efi); observed != nil {
		t.Fatal("missing EFI variable became a disabled result")
	}
	for _, status := range []byte{0, 1, 2} {
		write(efi, []byte{7, 0, 0, 0, status})
		value := readEFISecureBoot(efi)
		if status == 2 && value != nil || status < 2 && (value == nil || *value != (status == 1)) {
			t.Fatalf("incorrect EFI measurement for %d: %v", status, value)
		}
	}
	tpm := filepath.Join(fixture, "tpm")
	if readVisibleTPM(tpm) != nil {
		t.Fatal("missing TPM class became an absence claim")
	}
	if err := os.Mkdir(tpm, 0700); err != nil {
		t.Fatal(err)
	}
	if value := readVisibleTPM(tpm); value == nil || *value {
		t.Fatal("empty TPM class did not report zero visible devices")
	}
	if err := os.Mkdir(filepath.Join(tpm, "tpm0"), 0700); err != nil {
		t.Fatal(err)
	}
	if value := readVisibleTPM(tpm); value == nil || !*value {
		t.Fatal("visible TPM device did not get reported")
	}
	root := filepath.Join(fixture, "root")
	write(filepath.Join(root, "dm/uuid"), []byte("LVM-fixture"))
	write(filepath.Join(root, "slaves/encrypted-a/dm/uuid"), []byte("CRYPT-LUKS2-fixture-a"))
	budget := 64
	if !rootUsesDMCrypt(root, &budget, 0) {
		t.Fatal("encrypted path below an LVM volume was missed")
	}
	write(filepath.Join(root, "slaves/unverified-path/dm/uuid"), []byte("LVM-unverified"))
	budget = 64
	if rootUsesDMCrypt(root, &budget, 0) {
		t.Fatal("mixed root backing was reported as encrypted")
	}
}

func TestDesktopSecurityPostureIncludesAgeInHeartbeat(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if err := SaveToken("desktop-posture-fixture"); err != nil {
		t.Fatal(err)
	}
	off := false
	prior := lastDesktopPosture.Swap(&postureReading{desktopPosture: desktopPosture{SecureBoot: &off},
		observedAt: time.Now().Add(-3 * time.Minute)})
	t.Cleanup(func() { lastDesktopPosture.Store(prior) })
	received := make(chan postureHeartbeat, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Posture postureHeartbeat `json:"security_posture"`
		}
		if r.URL.Path != "/api/agents/heartbeat" || r.Header.Get("Authorization") != "Bearer desktop-posture-fixture" ||
			json.NewDecoder(r.Body).Decode(&payload) != nil {
			w.WriteHeader(400)
			return
		}
		received <- payload.Posture
		fmt.Fprint(w, `{"message":"Heartbeat Received"}`)
	}))
	defer server.Close()
	t.Setenv("SERVER_URL", server.URL)
	SendHeartbeat(1)
	select {
	case data := <-received:
		if data.AgeSeconds < 179 || data.AgeSeconds > 185 || data.SecureBoot == nil || *data.SecureBoot || data.TPMPresent != nil {
			t.Fatalf("unexpected heartbeat posture: %+v", data)
		}
	default:
		t.Fatal("heartbeat was not delivered")
	}
}

func TestIsolationTaskFailureIsNotReportedAsCompleted(t *testing.T) {
	for output, want := range map[string]string{
		"host isolated": "completed", "isolate failed: permission denied": "failed",
		"task timed out after 5m0s": "failed", "task failed: panic: fixture": "failed",
	} {
		if actual := taskResultStatus("isolate_host", output); actual != want {
			t.Fatalf("task result %q mapped to %q, want %q", output, actual, want)
		}
	}
}

func TestNativeLinuxSecurityPostureCollector(t *testing.T) {
	prior := lastDesktopPosture.Load()
	t.Cleanup(func() { lastDesktopPosture.Store(prior) })
	collectDesktopPosture()
	reading := desktopPostureHeartbeat(time.Now())
	if reading == nil || reading.AgeSeconds > 2 {
		t.Fatalf("native collector failed to record a fresh reading: %+v", reading)
	}
	if reading.FirewallProfiles != nil || reading.DefenderAntivirus != nil ||
		reading.SystemDiskProtected != nil && !*reading.SystemDiskProtected {
		t.Fatalf("native Linux collector made an unsupported claim: %+v", reading)
	}
}
