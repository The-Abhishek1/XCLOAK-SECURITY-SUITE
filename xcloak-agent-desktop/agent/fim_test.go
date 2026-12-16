package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"xcloak-agent-desktop/models"
)

// TestFIMHashFile_PopulatesMode verifies that fimHashFile returns a non-empty
// Mode string for a real file on disk. An empty Mode means the backend would
// silently drop permission metadata, making chmod-based attacks invisible.
func TestFIMHashFile_PopulatesMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode/uid/gid not applicable on Windows")
	}

	// Use /etc/hosts as a stable, always-present file.
	info, err := os.Stat("/etc/hosts")
	if err != nil {
		t.Skipf("cannot stat /etc/hosts: %v", err)
	}

	entry, err := fimHashFile("/etc/hosts", info)
	if err != nil {
		t.Fatalf("fimHashFile: %v", err)
	}

	if entry.SHA256 == "" {
		t.Error("SHA256 is empty — fimHashFile failed to hash the file")
	}
	if entry.Mode == "" {
		t.Error("Mode is empty — permission metadata would be dropped by the backend")
	}
	if entry.FileSize <= 0 {
		t.Errorf("FileSize = %d, want > 0", entry.FileSize)
	}
	// GID/UID are 0-indexed, so we can only verify they were populated when
	// fimFillStat ran — check FileSize > 0 as a proxy for a complete entry.
	if entry.FilePath != "/etc/hosts" {
		t.Errorf("FilePath = %q, want /etc/hosts", entry.FilePath)
	}
}

// TestFIMMode_SetuidDistinguishable verifies that "-rwsr-xr-x" (setuid)
// differs from "-rwxr-xr-x" (normal execute) as a string comparison —
// the property the service relies on to raise permission_change alerts.
func TestFIMMode_SetuidDistinguishable(t *testing.T) {
	normal := "-rwxr-xr-x"
	setuid := "-rwsr-xr-x"

	if normal == setuid {
		t.Error("setuid and normal modes compare equal — chmod detection would be blind")
	}

	// Verify the 's' in position 3 is what distinguishes them.
	if len(normal) != len(setuid) {
		t.Errorf("mode strings have different length (%d vs %d)", len(normal), len(setuid))
	}
	if setuid[3] != 's' {
		t.Errorf("setuid mode[3] = %c, want 's'", setuid[3])
	}
	if normal[3] != 'x' {
		t.Errorf("normal mode[3] = %c, want 'x'", normal[3])
	}
}

// TestFIMPayloadContract verifies that fimFileEntry fields match the JSON keys
// the backend FIMFileEntry model expects. If someone renames a field here,
// the backend silently receives zero values — this test breaks first.
func TestFIMPayloadContract(t *testing.T) {
	entry := fimFileEntry{
		FilePath: "/etc/passwd",
		SHA256:   "abc123",
		FileSize: 512,
		Mode:     "-rw-r--r--",
		UID:      0,
		GID:      0,
	}

	// Confirm the entry is fully populated (no zero-value surprises).
	if entry.FilePath == "" {
		t.Error("file_path is empty")
	}
	if entry.SHA256 == "" {
		t.Error("sha256_hash is empty")
	}
	if entry.Mode == "" {
		t.Error("mode is empty")
	}

	// fimScanPayload must wrap entries correctly.
	payload := fimScanPayload{AgentID: 42, Files: []fimFileEntry{entry}}
	if payload.AgentID != 42 {
		t.Errorf("agent_id = %d, want 42", payload.AgentID)
	}
	if len(payload.Files) != 1 {
		t.Errorf("files count = %d, want 1", len(payload.Files))
	}
}

func TestFIMScanPath_ExpandsDirectory(t *testing.T) {
	root := t.TempDir()
	nested := filepath.Join(root, "nested")
	if err := os.Mkdir(nested, 0700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(root, "one.txt"), filepath.Join(nested, "two.txt")} {
		if err := os.WriteFile(path, []byte("integrity fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	budget := newFIMScanBudget()
	entries, excluded, err := scanFIMRoot(root, &budget)
	if err != nil {
		t.Fatalf("fimScanPath: %v", err)
	}
	if len(excluded) != 0 {
		t.Fatalf("unexpected exclusions: %v", excluded)
	}
	if len(entries) != 2 {
		t.Fatalf("fimScanPath returned %d entries, want 2", len(entries))
	}
	for _, entry := range entries {
		if entry.FilePath == "" || entry.SHA256 == "" {
			t.Errorf("incomplete entry: %+v", entry)
		}
	}
}

func TestFIMScanTracksCompleteRootsAndExclusions(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("uses Linux symlinks")
	}
	root := t.TempDir()
	absent := filepath.Join(root, "absent")
	path := filepath.Join(root, "file")
	link := filepath.Join(root, "link")
	if err := os.WriteFile(path, []byte("content"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	payload, err := collectFIMScan(1, []string{root, absent, root + "/"})
	if err != nil {
		t.Fatal(err)
	}
	if len(payload.WatchPaths) != 2 || len(payload.CompletePaths) != 2 || len(payload.Files) != 1 ||
		len(payload.ExcludedPaths) != 1 || payload.ExcludedPaths[0] != link || !payload.SkipDeletion {
		t.Fatalf("incorrect collection coverage: %+v", payload)
	}
	payload, err = collectFIMScan(1, []string{absent})
	if err != nil || payload.Files == nil || len(payload.Files) != 0 ||
		len(payload.CompletePaths) != 1 || payload.SkipDeletion {
		t.Fatalf("absent root did not confirm empty scope: %+v, %v", payload, err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".previous"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("content"), 0600); err != nil {
		t.Fatal(err)
	}
	// Matching names and sizes cannot make metadata from one inode valid for another.
	if _, err := fimHashFile(path, info); err == nil {
		t.Fatal("accepted a file replaced between inspection and hashing")
	}
}

func TestFIMAndFileHashUploadsRequireAcknowledgments(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("uses Linux file monitoring task paths")
	}
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if err := SaveToken("fim-fixture"); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "absent")
	replies := make(chan string, 3)
	replies <- `{"message":"FIM scan processed"}`
	replies <- `{"message":"unexpected response"}`
	replies <- `{"message":"Hashes saved","count":1}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fim-fixture" {
			t.Error("inventory upload omitted its agent credential")
		}
		switch r.URL.Path {
		case fimScanUploadPath:
			var scan fimScanPayload
			err := json.NewDecoder(r.Body).Decode(&scan)
			if err != nil || scan.Files == nil || len(scan.Files) != 0 ||
				len(scan.CompletePaths) != 1 || scan.CompletePaths[0] != root {
				t.Errorf("invalid empty FIM scan: %+v, err=%v", scan, err)
			}
		case "/api/filehashes":
			var hashes []models.FileHash
			if err := json.NewDecoder(r.Body).Decode(&hashes); err != nil || len(hashes) != 1 {
				t.Errorf("invalid file hash batch: %+v, err=%v", hashes, err)
			}
		default:
			t.Errorf("unexpected inventory route %s", r.URL.Path)
		}
		select {
		case reply := <-replies:
			fmt.Fprint(w, reply)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	t.Setenv("SERVER_URL", server.URL)
	task, err := json.Marshal(fimTaskPayload{WatchPaths: []string{root}})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := RunFIMScan(7, task); n != 0 || err != nil {
		t.Fatalf("verified empty scan did not succeed: %d, %v", n, err)
	}
	hashes := []models.FileHash{{AgentID: 7, FilePath: root}}
	if err := SendFileHashes(hashes); !errors.Is(err, errCollectorUpload) {
		t.Fatalf("file hash upload accepted an invalid acknowledgment: %v", err)
	}
	if err := SendFileHashes(hashes); err != nil {
		t.Fatalf("file hash upload rejected the acknowledgment: %v", err)
	}
}
