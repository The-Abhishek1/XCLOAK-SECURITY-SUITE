package config

import (
	"bufio"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func init() {
	// Never auto-load .env from arbitrary current working directories (which can
	// be attacker-controlled when running as root/SYSTEM). Load only from an
	// explicit XCLOAK_ENV_FILE or the fixed privileged system config path.
	if envPath := strings.TrimSpace(os.Getenv("XCLOAK_ENV_FILE")); envPath != "" {
		loadDotEnv(envPath)
		return
	}
	loadDotEnv(defaultPrivilegedEnvPath())
}

func defaultPrivilegedEnvPath() string {
	if runtime.GOOS == "windows" {
		if pd := os.Getenv("PROGRAMDATA"); pd != "" {
			return filepath.Join(pd, "XCloak", "agent.env")
		}
		return ""
	}
	return "/etc/xcloak/agent.env"
}

// ServerURL is the backend base URL. Falls back to localhost:8080 if unset.
func ServerURL() string {
	if v := os.Getenv("SERVER_URL"); v != "" {
		return v
	}
	return "http://localhost:8080"
}

// AllowInsecureHTTP opts in to plaintext HTTP against non-loopback servers.
// Disabled by default so credentials and telemetry cannot leak over cleartext.
func AllowInsecureHTTP() bool {
	return os.Getenv("XCLOAK_ALLOW_INSECURE_HTTP") == "true"
}

// ValidateServerURL ensures the target URL uses HTTPS (or loopback HTTP),
// unless XCLOAK_ALLOW_INSECURE_HTTP=true is explicitly set.
func ValidateServerURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid SERVER_URL %q: %w", rawURL, err)
	}
	if u.User != nil {
		return fmt.Errorf("SERVER_URL must not contain embedded credentials")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return fmt.Errorf("SERVER_URL missing hostname")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		isLoopback := host == "localhost"
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			isLoopback = true
		}
		if isLoopback || AllowInsecureHTTP() {
			return nil
		}
		return fmt.Errorf("refusing insecure http:// SERVER_URL %q (use https:// or set XCLOAK_ALLOW_INSECURE_HTTP=true)", rawURL)
	default:
		return fmt.Errorf("unsupported SERVER_URL scheme %q", u.Scheme)
	}
}

// CACertPath optionally points at a PEM file for a private CA the backend's
// TLS cert chains to (e.g. a self-signed cert) — lets the agent verify it
// without disabling verification entirely.
func CACertPath() string {
	return os.Getenv("XCLOAK_CA_CERT_PATH")
}

// DisableSelfUpdate opts an agent out of the periodic self-update checker
// entirely — e.g. for a host where binary updates must go through a
// separate change-control process instead of being pulled automatically.
func DisableSelfUpdate() bool {
	return os.Getenv("XCLOAK_DISABLE_SELF_UPDATE") == "true"
}

// MonitorOnly keeps heartbeat and autonomous telemetry while disabling remote
// task polling and automatic binary replacement on this host.
func MonitorOnly() bool {
	return os.Getenv("XCLOAK_MONITOR_ONLY") == "true"
}

// InsecureSkipVerify disables TLS certificate verification. Off by default;
// named loudly so it isn't reached for casually — only for development
// against a self-signed cert with no CA bundle handy.
func InsecureSkipVerify() bool {
	return os.Getenv("XCLOAK_INSECURE_SKIP_VERIFY") == "true"
}

func loadDotEnv(path string) {
	if path == "" {
		return
	}
	linfo, err := os.Lstat(path)
	if err != nil {
		return // missing privileged env file is fine
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		fmt.Fprintf(os.Stderr, "[config] refusing non-regular or symlink env file: %s\n", path)
		return
	}
	// On Unix, refuse group-writable or world-writable env files.
	if runtime.GOOS != "windows" && linfo.Mode().Perm()&0022 != 0 {
		fmt.Fprintf(os.Stderr, "[config] refusing insecurely writable env file %s (mode %04o)\n", path, linfo.Mode().Perm())
		return
	}

	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	// Re-check fstat to mitigate TOCTOU between Lstat and Open.
	finfo, err := f.Stat()
	if err != nil || !os.SameFile(linfo, finfo) || !finfo.Mode().IsRegular() {
		return
	}
	if runtime.GOOS != "windows" && finfo.Mode().Perm()&0022 != 0 {
		return
	}

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])
		// Only set if not already set in environment
		if key != "" && os.Getenv(key) == "" {
			os.Setenv(key, val)
		}
	}
}

// InstallToken returns the one-time install token for first registration.
// Loaded from XCLOAK_INSTALL_TOKEN env var or privileged agent.env file.
func InstallToken() string {
	return os.Getenv("XCLOAK_INSTALL_TOKEN")
}
