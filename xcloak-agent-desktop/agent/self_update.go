package agent

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"xcloak-agent-desktop/config"
)

// AgentReleasePublicKey is the ed25519 public key (base64url, no padding)
// used to verify agent release signatures. Set at build time via:
//
//	go build -ldflags "-X xcloak-agent-desktop/agent.AgentReleasePublicKey=<pubkey>"
//
// Builds without a trusted public key use manual updates.
var AgentReleasePublicKey string

const (
	selfUpdateCheckInterval = 6 * time.Hour
	maxUpdateDownloadBytes  = 150 * 1024 * 1024 // 150 MiB hard cap
)

var allowedUpdateHosts = map[string]bool{
	"github.com":                        true,
	"objects.githubusercontent.com":     true,
	"release-assets.githubusercontent.com": true,
}

type agentRelease struct {
	Version     string `json:"version"`
	SHA256      string `json:"sha256"`
	Signature   string `json:"signature"` // base64url ed25519 over SHA-256 of binary
	DownloadURL string `json:"download_url"`
}

// StartSelfUpdateChecker periodically checks the server for a newer agent
// release for this platform and applies it. Disabled entirely via
// XCLOAK_DISABLE_SELF_UPDATE=true.
func StartSelfUpdateChecker() {
	if config.DisableSelfUpdate() {
		fmt.Println("[self-update] disabled via XCLOAK_DISABLE_SELF_UPDATE")
		return
	}
	if AgentReleasePublicKey == "" {
		fmt.Println("[self-update] disabled: build has no trusted release key")
		return
	}
	go runCollector("self-update", selfUpdateCheckInterval, maxJitter, checkForUpdate)
}

// platformKey uses runtime.GOOS/GOARCH directly rather than the existing
// detectOS() (register.go) — that function only ever parses
// /etc/os-release and falls back to the literal string "Linux" on every
// other platform, so it would misreport Windows/macOS hosts as Linux here.
func platformKey() string {
	return runtime.GOOS + "_" + runtime.GOARCH
}

type semverParts struct {
	major int
	minor int
	patch int
	pre   string
}

func parseSemver(raw string) (semverParts, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	var pre string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre = s[idx+1:]
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return semverParts{}, fmt.Errorf("invalid semver %q", raw)
	}
	maj, err1 := strconv.Atoi(parts[0])
	minV, err2 := strconv.Atoi(parts[1])
	pat, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || maj < 0 || minV < 0 || pat < 0 {
		return semverParts{}, fmt.Errorf("invalid semver %q", raw)
	}
	return semverParts{major: maj, minor: minV, patch: pat, pre: pre}, nil
}

// compareSemver compares two semantic versions (e.g. "v1.2.3" vs "1.2.2").
// Returns >0 if a > b, 0 if a == b, <0 if a < b.
func compareSemver(a, b string) (int, error) {
	va, err := parseSemver(a)
	if err != nil {
		return 0, err
	}
	vb, err := parseSemver(b)
	if err != nil {
		return 0, err
	}
	if va.major != vb.major {
		if va.major > vb.major {
			return 1, nil
		}
		return -1, nil
	}
	if va.minor != vb.minor {
		if va.minor > vb.minor {
			return 1, nil
		}
		return -1, nil
	}
	if va.patch != vb.patch {
		if va.patch > vb.patch {
			return 1, nil
		}
		return -1, nil
	}
	if va.pre == vb.pre {
		return 0, nil
	}
	// Stable release is newer than a pre-release of the same version.
	if va.pre == "" {
		return 1, nil
	}
	if vb.pre == "" {
		return -1, nil
	}
	if va.pre > vb.pre {
		return 1, nil
	}
	return -1, nil
}

// validateUpdateDownloadURL enforces HTTPS (loopback HTTP allowed for tests)
// and restricts download origins to the configured ServerURL host or the
// GitHub release host allowlist.
func validateUpdateDownloadURL(rawURL string) error {
	if strings.TrimSpace(rawURL) == "" {
		return fmt.Errorf("empty download URL")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid download URL: %w", err)
	}
	if u.User != nil {
		return fmt.Errorf("download URL must not contain credentials")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return fmt.Errorf("download URL missing host")
	}

	isLoopback := host == "localhost"
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		isLoopback = true
	}

	switch strings.ToLower(u.Scheme) {
	case "https":
		// always allowed if host is trusted
	case "http":
		if !isLoopback {
			return fmt.Errorf("download URL must use https:// (got %q)", u.Scheme)
		}
	default:
		return fmt.Errorf("unsupported download URL scheme %q", u.Scheme)
	}

	// Host must match config.ServerURL() origin or the GitHub allowlist.
	if allowedUpdateHosts[host] {
		return nil
	}
	if serverU, err := url.Parse(config.ServerURL()); err == nil && serverU.Hostname() != "" {
		if strings.EqualFold(u.Host, serverU.Host) || strings.EqualFold(host, serverU.Hostname()) {
			return nil
		}
	}
	return fmt.Errorf("download URL host %q is not in the trusted release host allowlist", host)
}

func checkForUpdate() {
	resp, err := authGet("/api/agent-releases/" + platformKey())
	if err != nil {
		fmt.Println("[self-update] check failed:", err)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return // nothing published for this platform yet
	}
	if resp.StatusCode != http.StatusOK {
		fmt.Println("[self-update] check returned status", resp.StatusCode)
		return
	}

	var rel agentRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1*1024*1024)).Decode(&rel); err != nil {
		fmt.Println("[self-update] could not parse release info:", err)
		return
	}

	if rel.Version == "" {
		return
	}
	cmp, err := compareSemver(rel.Version, CurrentVersion)
	if err != nil {
		fmt.Printf("[self-update] skipping non-semver version check (release=%q current=%q): %v\n", rel.Version, CurrentVersion, err)
		return
	}
	if cmp <= 0 {
		return // already current or release is older (prevent rollback/downgrade)
	}

	fmt.Printf("[self-update] new version available: %s (current: %s)\n", rel.Version, CurrentVersion)
	if err := applyUpdate(rel); err != nil {
		fmt.Println("[self-update] failed:", err)
	}
}

func applyUpdate(rel agentRelease) error {
	if AgentReleasePublicKey == "" || rel.Signature == "" {
		return fmt.Errorf("self-update requires a trusted release key and a signature")
	}

	// Enforce strict semver monotonicity to block downgrade attacks.
	cmp, err := compareSemver(rel.Version, CurrentVersion)
	if err != nil {
		return fmt.Errorf("invalid release/current semver (release=%q, current=%q): %w", rel.Version, CurrentVersion, err)
	}
	if cmp <= 0 {
		return fmt.Errorf("refusing downgrade or same-version update: release %s <= current %s", rel.Version, CurrentVersion)
	}

	if err := validateUpdateDownloadURL(rel.DownloadURL); err != nil {
		return fmt.Errorf("invalid download URL: %w", err)
	}

	tmpPath, digest, err := downloadAndHashToStage(rel.DownloadURL)
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}
	keepTemp := false
	defer func() {
		if !keepTemp {
			_ = os.Remove(tmpPath)
		}
	}()

	// ── SHA-256 integrity check (computed via streaming hash) ─────────────
	sum := hex.EncodeToString(digest[:])
	if len(rel.SHA256) != 64 || !strings.EqualFold(sum, rel.SHA256) {
		return fmt.Errorf("checksum mismatch (got %s, expected %s) — refusing to apply", sum, rel.SHA256)
	}

	// ── ed25519 signature verification over streaming SHA-256 digest ──────
	if err := verifyReleaseSignatureDigest(digest[:], rel.Signature, AgentReleasePublicKey); err != nil {
		return fmt.Errorf("signature verification failed: %w", err)
	}
	fmt.Println("[self-update] signature verified OK")

	mode := os.FileMode(0700)
	if runtime.GOOS == "linux" {
		mode = 0755
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		return fmt.Errorf("chmod downloaded binary: %w", err)
	}

	keepTemp = runtime.GOOS != "linux"
	return replaceAndRestart(tmpPath, strings.TrimPrefix(rel.Version, "v"))
}

func sha256Hex(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func verifyReleaseSignature(content []byte, sigB64, pubKeyB64 string) error {
	digest := sha256.Sum256(content)
	return verifyReleaseSignatureDigest(digest[:], sigB64, pubKeyB64)
}

func verifyReleaseSignatureDigest(digest []byte, sigB64, pubKeyB64 string) error {
	pubKeyBytes, err := base64.RawURLEncoding.DecodeString(pubKeyB64)
	if err != nil {
		return fmt.Errorf("embedded public key: invalid base64url: %w", err)
	}
	if len(pubKeyBytes) != ed25519.PublicKeySize {
		return fmt.Errorf("embedded public key: expected 32 bytes, got %d", len(pubKeyBytes))
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return fmt.Errorf("release signature: invalid base64url: %w", err)
	}
	if !ed25519.Verify(pubKeyBytes, digest, sigBytes) {
		return fmt.Errorf("ed25519 signature does not match binary content")
	}
	return nil
}

// downloadAndHashToStage downloads the update binary into the agent's 0700
// state directory (never world-writable os.TempDir), enforces a 150 MiB cap,
// and computes its SHA-256 digest in a single streaming pass.
func downloadAndHashToStage(rawURL string) (string, [32]byte, error) {
	var zero [32]byte
	if err := validateUpdateDownloadURL(rawURL); err != nil {
		return "", zero, err
	}

	stageDir, err := ensureUpdateStageDir()
	if err != nil {
		return "", zero, fmt.Errorf("create update stage directory: %w", err)
	}

	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		return "", zero, err
	}

	// Use a client with a longer timeout for large binary transfers while
	// retaining all TLS and redirect security controls.
	client := *Client()
	client.Timeout = 5 * time.Minute
	resp, err := client.Do(req)
	if err != nil {
		return "", zero, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", zero, fmt.Errorf("download returned status %d", resp.StatusCode)
	}
	if resp.ContentLength > maxUpdateDownloadBytes {
		return "", zero, fmt.Errorf("download size %d exceeds maximum allowed %d bytes", resp.ContentLength, maxUpdateDownloadBytes)
	}

	tmp, err := os.CreateTemp(stageDir, "xcloak-agent-desktop-update-*")
	if err != nil {
		return "", zero, err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		_ = tmp.Close()
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0600); err != nil {
			return "", zero, err
		}
	}

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, maxUpdateDownloadBytes+1))
	if err != nil {
		return "", zero, err
	}
	if n > maxUpdateDownloadBytes {
		return "", zero, fmt.Errorf("download exceeded maximum allowed size (%d bytes)", maxUpdateDownloadBytes)
	}
	if err := tmp.Sync(); err != nil {
		return "", zero, err
	}

	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	cleanup = false
	return tmpPath, digest, nil
}

// copyExecutableFile is used by self_update_linux.go to keep a backup of
// the currently-running binary before replacing it.
func copyExecutableFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		return err
	}
	defer out.Close()

	_, err = io.Copy(out, io.LimitReader(in, maxUpdateDownloadBytes))
	return err
}
