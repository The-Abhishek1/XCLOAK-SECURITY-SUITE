package agent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"xcloak-agent-desktop/config"
	"xcloak-agent-desktop/models"
)

// ── Shared firewall input validators (cross-platform) ───────────────────────

func TestSharedFirewallValidators(t *testing.T) {
	if _, err := validateFirewallAddress("10.0.0.1\nCOMMIT"); err == nil {
		t.Fatal("expected newline-injected address to fail")
	}
	if _, err := validateFirewallAddress("10.0.0.0/24"); err != nil {
		t.Fatalf("expected valid CIDR to pass: %v", err)
	}
	if _, err := validateFirewallProtocol("tcp -j ACCEPT"); err == nil {
		t.Fatal("expected injected protocol to fail")
	}
	if _, err := validatePortSpec("8000-7000"); err == nil {
		t.Fatal("expected inverted port range to fail")
	}
	if got := sanitizeLogPrefix("bad\n\"quote\" space " + strings.Repeat("a", 40)); len(got) > maxLogPrefixBytes || strings.ContainsAny(got, "\n\" ") {
		t.Fatalf("unexpected sanitized log prefix: %q", got)
	}
}

// ── CRIT-06 & HIGH-08: Quarantine confinement, manifest, and restore checks ──

func TestQuarantineAndRestoreConfinement(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permissions and symlink test")
	}

	tmpBase := t.TempDir()
	stateDir := filepath.Join(tmpBase, "state")
	origDir := filepath.Join(tmpBase, "victim")
	if err := os.MkdirAll(origDir, 0755); err != nil {
		t.Fatal(err)
	}

	prevResolver := resolveAgentStateDir
	resolveAgentStateDir = func() (string, error) { return stateDir, nil }
	defer func() { resolveAgentStateDir = prevResolver }()

	// Create a sample file to quarantine.
	origFile := filepath.Join(origDir, "suspect.bin")
	payloadBytes := []byte("malicious-test-artifact")
	if err := os.WriteFile(origFile, payloadBytes, 0755); err != nil {
		t.Fatal(err)
	}

	qPayload, _ := json.Marshal(QuarantineFilePayload{Path: origFile, Reason: "test"})
	if err := QuarantineFile(models.AgentTask{AgentID: 1, Payload: qPayload}); err != nil {
		t.Fatalf("QuarantineFile failed: %v", err)
	}

	// Verify quarantine directory has 0700 permissions and manifest was written.
	qDir := filepath.Join(stateDir, "quarantine")
	qDirStat, err := os.Stat(qDir)
	if err != nil {
		t.Fatalf("quarantine dir missing: %v", err)
	}
	if qDirStat.Mode().Perm() != 0700 {
		t.Fatalf("expected quarantine dir perm 0700, got %04o", qDirStat.Mode().Perm())
	}

	entries, err := os.ReadDir(qDir)
	if err != nil {
		t.Fatal(err)
	}
	var quarantinedPath string
	for _, e := range entries {
		if e.Name() != quarantineManifestName {
			quarantinedPath = filepath.Join(qDir, e.Name())
		}
	}
	if quarantinedPath == "" {
		t.Fatalf("expected quarantined file inside %s", qDir)
	}
	if st, err := os.Stat(quarantinedPath); err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("expected quarantined file mode 0600, got err=%v mode=%o", err, st.Mode().Perm())
	}

	// 1. Refuse restoring to an arbitrary path that does not match manifest original_path.
	evilDest := filepath.Join(tmpBase, "evil_target.txt")
	badRestorePayload, _ := json.Marshal(RestorePayload{
		QuarantinePath: quarantinedPath,
		RestorePath:    evilDest,
	})
	if _, err := restoreQuarantinedFile(models.AgentTask{Payload: badRestorePayload}); err == nil {
		t.Fatal("expected arbitrary restore_path mismatch to be rejected")
	}

	// 2. Refuse restoring from outside quarantine directory (path traversal).
	outsideFile := filepath.Join(tmpBase, "outside.txt")
	if err := os.WriteFile(outsideFile, []byte("outside"), 0600); err != nil {
		t.Fatal(err)
	}
	traversalPayload, _ := json.Marshal(RestorePayload{
		QuarantinePath: filepath.Join(qDir, "..", "outside.txt"),
		RestorePath:    origFile,
	})
	if _, err := restoreQuarantinedFile(models.AgentTask{Payload: traversalPayload}); err == nil {
		t.Fatal("expected path traversal outside quarantine dir to be rejected")
	}

	// 3. Refuse symlink inside quarantine directory.
	symlinkInQ := filepath.Join(qDir, "evil-link")
	if err := os.Symlink(outsideFile, symlinkInQ); err != nil {
		t.Fatal(err)
	}
	symlinkPayload, _ := json.Marshal(RestorePayload{
		QuarantinePath: symlinkInQ,
		RestorePath:    origFile,
	})
	if _, err := restoreQuarantinedFile(models.AgentTask{Payload: symlinkPayload}); err == nil {
		t.Fatal("expected symlink quarantine source to be rejected")
	}
	_ = os.Remove(symlinkInQ)

	// 4. Refuse quarantining a symlink or protected OS path.
	symlinkTarget := filepath.Join(origDir, "link.bin")
	if err := os.Symlink(outsideFile, symlinkTarget); err != nil {
		t.Fatal(err)
	}
	qSymPayload, _ := json.Marshal(QuarantineFilePayload{Path: symlinkTarget})
	if err := QuarantineFile(models.AgentTask{AgentID: 1, Payload: qSymPayload}); err == nil {
		t.Fatal("expected QuarantineFile to reject symlink")
	}
	qEtcPayload, _ := json.Marshal(QuarantineFilePayload{Path: "/etc/passwd"})
	if err := QuarantineFile(models.AgentTask{AgentID: 1, Payload: qEtcPayload}); err == nil {
		t.Fatal("expected QuarantineFile to reject /etc/passwd")
	}

	// 5. Valid restore back to recorded original_path succeeds.
	goodRestorePayload, _ := json.Marshal(RestorePayload{
		QuarantinePath: quarantinedPath,
		RestorePath:    origFile,
	})
	if _, err := restoreQuarantinedFile(models.AgentTask{Payload: goodRestorePayload}); err != nil {
		t.Fatalf("expected valid restore to succeed, got: %v", err)
	}
	restoredBytes, err := os.ReadFile(origFile)
	if err != nil || !bytes.Equal(restoredBytes, payloadBytes) {
		t.Fatalf("restored file contents mismatch: err=%v", err)
	}
}

// ── HIGH-09: kill_process PID validation ────────────────────────────────────

func TestKillProcessRejectsProtectedAndSelfPIDs(t *testing.T) {
	for _, pid := range []int{-5, -1, 0, 1, os.Getpid()} {
		payload, _ := json.Marshal(KillProcessPayload{PID: pid})
		err := KillProcess(models.AgentTask{Payload: payload})
		if err == nil {
			t.Fatalf("expected KillProcess to reject PID %d", pid)
		}
	}
}

// ── HIGH-10: self_update semver downgrade & DownloadURL validation ───────────

func TestSelfUpdateMonotonicityAndDownloadURLValidation(t *testing.T) {
	// Semver comparisons.
	if cmp, err := compareSemver("v1.2.1", "v1.2.0"); err != nil || cmp <= 0 {
		t.Fatalf("expected 1.2.1 > 1.2.0, got cmp=%d err=%v", cmp, err)
	}
	if cmp, err := compareSemver("1.1.9", "1.2.0"); err != nil || cmp >= 0 {
		t.Fatalf("expected 1.1.9 < 1.2.0, got cmp=%d err=%v", cmp, err)
	}
	if cmp, err := compareSemver("1.2.0", "v1.2.0"); err != nil || cmp != 0 {
		t.Fatalf("expected 1.2.0 == v1.2.0, got cmp=%d err=%v", cmp, err)
	}

	// applyUpdate must reject downgrade even with a valid key/signature.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	prevKey := AgentReleasePublicKey
	prevVer := CurrentVersion
	AgentReleasePublicKey = base64.RawURLEncoding.EncodeToString(pub)
	CurrentVersion = "2.0.0"
	defer func() {
		AgentReleasePublicKey = prevKey
		CurrentVersion = prevVer
	}()

	digest := sha256.Sum256([]byte("binary"))
	sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, digest[:]))

	downgradeRel := agentRelease{
		Version:     "1.9.9",
		SHA256:      hex.EncodeToString(digest[:]),
		Signature:   sig,
		DownloadURL: "https://github.com/org/repo/releases/download/v1.9.9/agent",
	}
	if err := applyUpdate(downgradeRel); err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Fatalf("expected downgrade to be rejected, got: %v", err)
	}

	// DownloadURL host and HTTPS enforcement.
	t.Setenv("SERVER_URL", "https://xcloak.corp.internal:8443")
	if err := validateUpdateDownloadURL("http://xcloak.corp.internal:8443/agent"); err == nil {
		t.Fatal("expected non-loopback http:// download URL to be rejected")
	}
	if err := validateUpdateDownloadURL("https://evil.attacker.tld/agent"); err == nil {
		t.Fatal("expected untrusted host download URL to be rejected")
	}
	if err := validateUpdateDownloadURL("https://xcloak.corp.internal:8443/api/agent-releases/linux_amd64/download"); err != nil {
		t.Fatalf("expected configured ServerURL https host to be allowed: %v", err)
	}
	if err := validateUpdateDownloadURL("https://objects.githubusercontent.com/release/agent"); err != nil {
		t.Fatalf("expected objects.githubusercontent.com https host to be allowed: %v", err)
	}
	if err := validateUpdateDownloadURL("https://github.com/org/xcloak/releases/download/v2.1.0/agent"); err != nil {
		t.Fatalf("expected github.com https host to be allowed: %v", err)
	}
}

// ── HIGH-11: YARA pure-Go oversized/symlink, YARA CLI args, collect_file ────

func TestYaraPureGoRejectsOversizedAndSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix sparse file and symlink test")
	}

	dir := t.TempDir()
	ruleFile := filepath.Join(dir, "rule.yar")
	ruleSrc := `
rule DetectMarker {
  strings:
    $m = "XCLOAK_MARKER_12345"
  condition:
    $m
}
`
	if err := os.WriteFile(ruleFile, []byte(ruleSrc), 0600); err != nil {
		t.Fatal(err)
	}

	// Real matching file.
	realFile := filepath.Join(dir, "real.txt")
	if err := os.WriteFile(realFile, []byte("hello XCLOAK_MARKER_12345 world"), 0600); err != nil {
		t.Fatal(err)
	}

	// Symlink pointing to matching file MUST NOT be scanned.
	symFile := filepath.Join(dir, "link.txt")
	if err := os.Symlink(realFile, symFile); err != nil {
		t.Fatal(err)
	}
	if matches := runYaraPureGo(1, []string{ruleFile}, symFile, false); len(matches) != 0 {
		t.Fatalf("expected symlink target to be skipped, got %d matches", len(matches))
	}

	// Sparse oversized file (> MaxFileSize) MUST be rejected before reading.
	oversized := filepath.Join(dir, "huge.bin")
	f, err := os.Create(oversized)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("XCLOAK_MARKER_12345"); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Truncate(int64(MaxFileSize) + 4096); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()

	if matches := runYaraPureGo(1, []string{ruleFile}, oversized, false); len(matches) != 0 {
		t.Fatalf("expected oversized file to be rejected, got %d matches", len(matches))
	}

	// Verify YARA CLI args include `--` option terminator and omit inverted `-z`.
	args := buildYaraCLIArgs([]string{ruleFile}, "-injected-flag", true)
	for _, a := range args {
		if a == "-z" {
			t.Fatalf("YARA CLI args must not include inverted -z flag: %v", args)
		}
	}
	foundSep := false
	for i, a := range args {
		if a == "--" && i < len(args)-1 {
			foundSep = true
			break
		}
	}
	if !foundSep {
		t.Fatalf("YARA CLI args must include `--` before positional arguments: %v", args)
	}

	// collect_file must reject pseudo-fs and symlinks.
	if _, err := readCollectFileSafely("/proc/self/environ"); err == nil {
		t.Fatal("expected collect_file to reject /proc path")
	}
	if _, err := readCollectFileSafely(symFile); err == nil {
		t.Fatal("expected collect_file to reject symlink")
	}
}

// ── MED-10: execute_script bounded output cap ───────────────────────────────

func TestExecuteScriptOutputCap(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix shell output cap test")
	}

	// Emit ~64 KiB of data with a 4 KiB cap; verify bounded output and truncation marker.
	payload, _ := json.Marshal(ExecuteScriptPayload{
		Shell:  "sh",
		Script: "i=0; while [ $i -lt 512 ]; do printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'; i=$((i+1)); done",
	})
	out, err := executeScriptWithLimits(models.AgentTask{Payload: payload}, 10*time.Second, 4096)
	if err != nil {
		t.Fatalf("unexpected error running capped script: %v", err)
	}
	if !strings.Contains(out, "[OUTPUT TRUNCATED]") {
		t.Fatalf("expected truncation marker in output (len=%d)", len(out))
	}
	if len(out) > 4096+64 {
		t.Fatalf("output exceeded cap: got %d bytes", len(out))
	}
}

// ── MED-08 & HIGH-12: HTTP client TLS 1.2+, fail-closed CA, redirect & URL ──

func TestHTTPClientFailClosedCAAndTLS12AndRedirects(t *testing.T) {
	// 1. Missing CA cert file MUST fail closed.
	t.Setenv("XCLOAK_CA_CERT_PATH", filepath.Join(t.TempDir(), "nonexistent.pem"))
	if _, err := buildHTTPClient(); err == nil {
		t.Fatal("expected unreadable XCLOAK_CA_CERT_PATH to fail closed")
	}

	// 2. Invalid PEM content MUST fail closed.
	badPEM := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(badPEM, []byte("not a valid certificate"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XCLOAK_CA_CERT_PATH", badPEM)
	if _, err := buildHTTPClient(); err == nil {
		t.Fatal("expected invalid PEM in XCLOAK_CA_CERT_PATH to fail closed")
	}

	// 3. Default client enforces TLS 1.2+ and non-zero timeout.
	t.Setenv("XCLOAK_CA_CERT_PATH", "")
	c, err := buildHTTPClient()
	if err != nil {
		t.Fatalf("buildHTTPClient failed with default config: %v", err)
	}
	if c.Timeout <= 0 {
		t.Fatalf("expected default HTTP client timeout > 0, got %v", c.Timeout)
	}
	vrt, ok := c.Transport.(*validatingRoundTripper)
	if !ok {
		t.Fatalf("expected validatingRoundTripper, got %T", c.Transport)
	}
	tr, ok := vrt.base.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("expected TLS MinVersion TLS 1.2, got %+v", tr)
	}

	// 4. CheckRedirect rejects HTTPS -> HTTP downgrade and cross-origin redirect.
	origURL, _ := url.Parse("https://xcloak.example.com/api/tasks")
	downgradeURL, _ := url.Parse("http://xcloak.example.com/api/tasks")
	crossOriginURL, _ := url.Parse("https://evil.example.net/api/tasks")
	sameOriginURL, _ := url.Parse("https://xcloak.example.com/api/tasks/v2")

	if err := checkSafeRedirect(&http.Request{URL: downgradeURL}, []*http.Request{{URL: origURL}}); err == nil {
		t.Fatal("expected HTTPS->HTTP redirect downgrade to be rejected")
	}
	if err := checkSafeRedirect(&http.Request{URL: crossOriginURL}, []*http.Request{{URL: origURL}}); err == nil {
		t.Fatal("expected cross-origin redirect to be rejected")
	}
	if err := checkSafeRedirect(&http.Request{URL: sameOriginURL}, []*http.Request{{URL: origURL}}); err != nil {
		t.Fatalf("expected same-origin HTTPS redirect to succeed, got: %v", err)
	}

	// 5. config.ValidateServerURL rejects non-loopback http:// unless explicitly opted in.
	t.Setenv("XCLOAK_ALLOW_INSECURE_HTTP", "")
	if err := config.ValidateServerURL("http://192.168.1.50:8080"); err == nil {
		t.Fatal("expected non-loopback http:// SERVER_URL to be rejected by default")
	}
	if err := config.ValidateServerURL("http://127.0.0.1:8080"); err != nil {
		t.Fatalf("expected loopback http:// to be allowed: %v", err)
	}
	if err := config.ValidateServerURL("https://xcloak.example.com"); err != nil {
		t.Fatalf("expected https:// SERVER_URL to be allowed: %v", err)
	}
	t.Setenv("XCLOAK_ALLOW_INSECURE_HTTP", "true")
	if err := config.ValidateServerURL("http://192.168.1.50:8080"); err != nil {
		t.Fatalf("expected explicit XCLOAK_ALLOW_INSECURE_HTTP=true to allow http://: %v", err)
	}
}
