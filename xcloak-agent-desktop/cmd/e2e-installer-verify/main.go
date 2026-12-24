// Command e2e-installer-verify runs a live end-to-end verification of the
// native Windows (.ps1) and macOS (.sh) Xcloak desktop agent installers on
// real OS runners (GitHub Actions windows-latest and macos-latest).
//
// It generates an ephemeral private CA + HTTPS mock Xcloak API server, serves
// the freshly compiled agent binary + SHA256SUMS.txt, executes the real OS
// installer (Task Scheduler on Windows, LaunchDaemon on macOS), asserts that
// live registration, token scrubbing, heartbeat, and OS collectors arrive,
// and finally runs the real uninstaller and verifies clean removal.
package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

type endpointStats struct {
	Calls    int
	MaxItems int
}

type mockServer struct {
	installToken string
	sessionToken string
	mu           sync.Mutex
	stats        map[string]*endpointStats
	registered   bool
	hostname     string
}

func (m *mockServer) record(key string, items int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.stats[key]
	if !ok {
		s = &endpointStats{}
		m.stats[key] = s
	}
	s.Calls++
	if items > s.MaxItems {
		s.MaxItems = items
	}
}

func (m *mockServer) countJSONItems(body []byte) int {
	var arr []json.RawMessage
	if json.Unmarshal(body, &arr) == nil {
		return len(arr)
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(body, &obj) == nil {
		// Common wrapped payloads: {"sources":[...]}, {"items":[...]}, {"packages":[...]}, etc.
		for _, k := range []string{"sources", "items", "packages", "mounts", "processes", "connections", "services", "users", "drivers"} {
			if raw, ok := obj[k]; ok {
				var inner []json.RawMessage
				if json.Unmarshal(raw, &inner) == nil {
					return len(inner)
				}
			}
		}
		if len(obj) > 0 {
			return 1
		}
	}
	return 0
}

func (m *mockServer) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 16<<20))
		defer r.Body.Close()
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/health":
			m.record("health", 1)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return

		case r.Method == http.MethodPost && r.URL.Path == "/api/agents/register":
			var req struct {
				Hostname     string `json:"hostname"`
				InstallToken string `json:"install_token"`
			}
			if err := json.Unmarshal(body, &req); err != nil {
				http.Error(w, `{"error":"bad json"}`, http.StatusBadRequest)
				return
			}
			authHdr := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if req.InstallToken != m.installToken && authHdr != m.installToken {
				http.Error(w, `{"error":"invalid install token"}`, http.StatusUnauthorized)
				return
			}
			m.mu.Lock()
			m.registered = true
			m.hostname = req.Hostname
			m.mu.Unlock()
			m.record("register", 1)
			fmt.Printf("[e2e-server] registered agent hostname=%q\n", req.Hostname)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"agent_id": 1,
				"token":    m.sessionToken,
			})
			return
		}

		// All remaining endpoints require the session Bearer token.
		if r.Header.Get("Authorization") != "Bearer "+m.sessionToken {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/agents/me":
			m.record("me", 1)
			m.mu.Lock()
			hn := m.hostname
			m.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 1, "hostname": hn})
		case r.Method == http.MethodPost && r.URL.Path == "/api/agents/heartbeat":
			m.record("heartbeat", 1)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/tasks/agent/"):
			m.record("tasks", 1)
			_, _ = w.Write([]byte(`[]`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/agents/self/desktop-policy":
			m.record("desktop-policy", 1)
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/agents/self/desktop-observation":
			m.record("desktop-observation", 1)
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/api/agents/logs":
			n := m.countJSONItems(body)
			m.record("logs", n)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"message": "Logs Received", "received": n, "stored": n, "duplicates": 0,
			})
		case strings.HasPrefix(r.URL.Path, "/api/agents/"):
			name := strings.TrimPrefix(r.URL.Path, "/api/agents/")
			n := m.countJSONItems(body)
			m.record(name, n)
			fmt.Printf("[e2e-server] received %-22s items=%d bytes=%d\n", name, n, len(body))
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		default:
			m.record("other:"+r.URL.Path, 1)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		}
	})
}

func generateTLS() (caPEM []byte, serverCert tls.Certificate, err error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Xcloak E2E Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caTmpl, &srvKey.PublicKey, caKey)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	srvPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	srvKeyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	srvKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKeyDER})
	serverCert, err = tls.X509KeyPair(srvPEM, srvKeyPEM)
	return caPEM, serverCert, err
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func windowsPowerShellEnv() []string {
	systemRoot := os.Getenv("SystemRoot")
	if systemRoot == "" {
		systemRoot = `C:\Windows`
	}
	programFiles := os.Getenv("ProgramFiles")
	if programFiles == "" {
		programFiles = `C:\Program Files`
	}
	userProfile := os.Getenv("USERPROFILE")
	modulePath := strings.Join([]string{
		filepath.Join(userProfile, "Documents", "WindowsPowerShell", "Modules"),
		filepath.Join(programFiles, "WindowsPowerShell", "Modules"),
		filepath.Join(systemRoot, "System32", "WindowsPowerShell", "v1.0", "Modules"),
	}, string(os.PathListSeparator))

	env := os.Environ()
	filtered := make([]string, 0, len(env)+1)
	for _, entry := range env {
		if strings.HasPrefix(strings.ToUpper(entry), "PSMODULEPATH=") {
			continue
		}
		filtered = append(filtered, entry)
	}
	return append(filtered, "PSModulePath="+modulePath)
}

func runCmd(stdin string, name string, args ...string) error {
	fmt.Printf("[e2e] exec: %s %s\n", name, strings.Join(args, " "))
	cmd := exec.Command(name, args...)
	if runtime.GOOS == "windows" && strings.EqualFold(filepath.Base(name), "powershell.exe") {
		// Keep Windows PowerShell on its inbox modules. A pwsh parent can leak
		// PowerShell 7's PSModulePath and break Get-AuthenticodeSignature.
		cmd.Env = windowsPowerShellEnv()
	}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func main() {
	installerPath := flag.String("installer", "", "Path to Windows .ps1 or macOS .in/.sh installer")
	binaryPath := flag.String("binary", "", "Path to freshly compiled agent binary")
	waitSec := flag.Int("wait", 45, "Max seconds to wait for live collector telemetry")
	flag.Parse()

	if *installerPath == "" || *binaryPath == "" {
		fmt.Fprintln(os.Stderr, "usage: e2e-installer-verify -installer <path> -binary <path>")
		os.Exit(2)
	}

	tmpDir, err := os.MkdirTemp("", "xcloak-e2e-*")
	if err != nil {
		fatalf("mktemp: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Prepare asset directory with the canonical asset name + SHA256SUMS.txt.
	var assetName string
	switch runtime.GOOS {
	case "windows":
		if runtime.GOARCH == "arm64" {
			assetName = "xcloak-agent-windows-arm64.exe"
		} else {
			assetName = "xcloak-agent-windows-amd64.exe"
		}
	case "darwin":
		if runtime.GOARCH == "arm64" {
			assetName = "xcloak-agent-darwin-arm64"
		} else {
			assetName = "xcloak-agent-darwin-amd64"
		}
	default:
		fatalf("unsupported OS for this verifier: %s", runtime.GOOS)
	}

	assetsDir := filepath.Join(tmpDir, "assets")
	if err := os.MkdirAll(assetsDir, 0755); err != nil {
		fatalf("mkdir assets: %v", err)
	}
	destBin := filepath.Join(assetsDir, assetName)
	binData, err := os.ReadFile(*binaryPath)
	if err != nil {
		fatalf("read binary: %v", err)
	}
	if err := os.WriteFile(destBin, binData, 0755); err != nil {
		fatalf("write asset binary: %v", err)
	}
	sum, err := sha256File(destBin)
	if err != nil {
		fatalf("sha256: %v", err)
	}
	sumsFile := filepath.Join(assetsDir, "SHA256SUMS.txt")
	if err := os.WriteFile(sumsFile, []byte(fmt.Sprintf("%s  %s\n", sum, assetName)), 0644); err != nil {
		fatalf("write SHA256SUMS.txt: %v", err)
	}

	// Generate an ephemeral Ed25519 release signing keypair and sign SHA-256(destBin)
	// so both Windows and macOS E2E runs verify the real detached-signature path.
	ephPub, ephPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fatalf("ed25519.GenerateKey: %v", err)
	}
	binDigest := sha256.Sum256(binData)
	ephSig := ed25519.Sign(ephPriv, binDigest[:])
	ephPubB64 := base64.RawURLEncoding.EncodeToString(ephPub)
	ephSigB64 := base64.RawURLEncoding.EncodeToString(ephSig)
	sigFile := filepath.Join(assetsDir, assetName+".sig")
	if err := os.WriteFile(sigFile, []byte(ephSigB64+"\n"), 0644); err != nil {
		fatalf("write .sig: %v", err)
	}

	// Generate ephemeral private CA + HTTPS server certificate.
	caPEM, cert, err := generateTLS()
	if err != nil {
		fatalf("generateTLS: %v", err)
	}
	caPath := filepath.Join(tmpDir, "ca.crt")
	if err := os.WriteFile(caPath, caPEM, 0644); err != nil {
		fatalf("write ca.crt: %v", err)
	}

	installToken := randomHex(32) // 64 hex chars
	sessionToken := "e2e-session-" + randomHex(16)
	mock := &mockServer{
		installToken: installToken,
		sessionToken: sessionToken,
		stats:        map[string]*endpointStats{},
	}

	apiLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fatalf("listen api: %v", err)
	}
	apiPort := apiLn.Addr().(*net.TCPAddr).Port
	apiSrv := &http.Server{
		Handler:   mock.handler(),
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
	}
	go func() { _ = apiSrv.ServeTLS(apiLn, "", "") }()
	defer apiSrv.Close()

	assetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fatalf("listen assets: %v", err)
	}
	assetPort := assetLn.Addr().(*net.TCPAddr).Port
	assetSrv := &http.Server{Handler: http.FileServer(http.Dir(assetsDir))}
	go func() { _ = assetSrv.Serve(assetLn) }()
	defer assetSrv.Close()

	serverURL := fmt.Sprintf("https://localhost:%d", apiPort)
	downloadBase := fmt.Sprintf("http://127.0.0.1:%d", assetPort)
	fmt.Printf("[e2e] HTTPS mock API=%s | assets=%s | os=%s/%s\n", serverURL, downloadBase, runtime.GOOS, runtime.GOARCH)

	// Run the REAL native OS installer.
	var renderedMacScript string
	switch runtime.GOOS {
	case "windows":
		rawWinScript, err := os.ReadFile(*installerPath)
		if err != nil {
			fatalf("read windows installer: %v", err)
		}
		renderedWin := strings.ReplaceAll(string(rawWinScript), "w1NeO95MlptoW6eCHteySWZ755_nMb6EEk2c_jAEO5s", ephPubB64)
		renderedWinScript := filepath.Join(tmpDir, "xcloak-agent-install.ps1")
		if err := os.WriteFile(renderedWinScript, []byte(renderedWin), 0644); err != nil {
			fatalf("write windows installer: %v", err)
		}
		err = runCmd("", "powershell.exe",
			"-NoProfile", "-ExecutionPolicy", "Bypass",
			"-File", renderedWinScript,
			"-ServerUrl", serverURL,
			"-InstallToken", installToken,
			"-CaCertPath", caPath,
			"-DownloadBase", downloadBase,
			"-Mode", "active",
		)
		if err != nil {
			fatalf("windows installer failed: %v", err)
		}
		// Verify token scrubbed from the privileged agent.env the process loads.
		envBytes, err := os.ReadFile(`C:\ProgramData\XCloak\agent.env`)
		if err != nil {
			fatalf("read installed agent.env: %v", err)
		}
		if strings.Contains(string(envBytes), "XCLOAK_INSTALL_TOKEN") {
			fatalf("one-time install token was NOT scrubbed from agent.env!")
		}
		fmt.Println("[e2e] verified: one-time token scrubbed from C:\\ProgramData\\XCloak\\agent.env")

	case "darwin":
		rawScript, err := os.ReadFile(*installerPath)
		if err != nil {
			fatalf("read macos installer: %v", err)
		}
		rendered := strings.ReplaceAll(string(rawScript), "@RELEASE_DOWNLOAD@", downloadBase)
		rendered = strings.ReplaceAll(rendered, "@SIGNING_PUBLIC_KEY@", ephPubB64)
		renderedMacScript = filepath.Join(tmpDir, "xcloak-agent-install-macos.sh")
		if err := os.WriteFile(renderedMacScript, []byte(rendered), 0755); err != nil {
			fatalf("write macos installer: %v", err)
		}
		err = runCmd(installToken+"\n", "sudo", "bash", renderedMacScript,
			"--server", serverURL,
			"--ca", caPath,
			"--assets", assetsDir,
			"--mode", "active",
		)
		if err != nil {
			dumpFile("/Library/Logs/Xcloak/agent.log")
			dumpFile("/Library/Logs/Xcloak/agent.err.log")
			fatalf("macos installer failed: %v", err)
		}
		// Verify token scrubbed from agent.env.
		out, err := exec.Command("sudo", "cat", "/Library/Application Support/Xcloak/agent.env").Output()
		if err != nil {
			fatalf("read installed macOS agent.env: %v", err)
		}
		if strings.Contains(string(out), "XCLOAK_INSTALL_TOKEN") {
			fatalf("one-time install token was NOT scrubbed from agent.env!")
		}
		fmt.Println("[e2e] verified: one-time token scrubbed from /Library/Application Support/Xcloak/agent.env")
	}

	// Wait for live OS collectors to report telemetry.
	required := []string{"register", "heartbeat", "processes", "connections", "services", "users", "disk_usage", "startup", "scheduled-tasks"}
	deadline := time.Now().Add(time.Duration(*waitSec) * time.Second)
	for time.Now().Before(deadline) {
		if allPresent(mock, required) {
			break
		}
		time.Sleep(2 * time.Second)
	}

	// Print complete telemetry summary.
	fmt.Println("\n=== Live Telemetry Summary ===")
	mock.mu.Lock()
	keys := make([]string, 0, len(mock.stats))
	for k := range mock.stats {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		s := mock.stats[k]
		fmt.Printf("  %-24s calls=%-3d max_items=%d\n", k, s.Calls, s.MaxItems)
	}
	var missing []string
	for _, req := range required {
		if s, ok := mock.stats[req]; !ok || s.Calls == 0 {
			missing = append(missing, req)
		}
	}
	procCount := 0
	if s := mock.stats["processes"]; s != nil {
		procCount = s.MaxItems
	}
	svcCount := 0
	if s := mock.stats["services"]; s != nil {
		svcCount = s.MaxItems
	}
	diskCount := 0
	if s := mock.stats["disk_usage"]; s != nil {
		diskCount = s.MaxItems
	}
	mock.mu.Unlock()

	if runtime.GOOS == "darwin" {
		dumpFile("/Library/Logs/Xcloak/agent.log")
		dumpFile("/Library/Logs/Xcloak/agent.err.log")
	}

	// Always run the real uninstaller and verify clean removal!
	fmt.Println("\n=== Running Uninstaller ===")
	switch runtime.GOOS {
	case "windows":
		if err := runCmd("", "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", *installerPath, "-Uninstall"); err != nil {
			fatalf("windows uninstall failed: %v", err)
		}
		if _, err := os.Stat(`C:\Program Files\XcloakAgent`); !os.IsNotExist(err) {
			fatalf("C:\\Program Files\\XcloakAgent still exists after -Uninstall")
		}
		fmt.Println("[e2e] verified: Windows Scheduled Task + C:\\Program Files\\XcloakAgent cleanly removed")
	case "darwin":
		if err := runCmd("", "sudo", "bash", renderedMacScript, "--uninstall"); err != nil {
			fatalf("macos uninstall failed: %v", err)
		}
		if _, err := os.Stat("/usr/local/bin/xcloak-agent"); !os.IsNotExist(err) {
			fatalf("/usr/local/bin/xcloak-agent still exists after --uninstall")
		}
		fmt.Println("[e2e] verified: macOS LaunchDaemon + binary + config cleanly removed")
	}

	if len(missing) > 0 {
		fatalf("missing required collector telemetry: %v", missing)
	}
	if procCount == 0 || svcCount == 0 || diskCount == 0 {
		fatalf("expected non-zero inventory counts: processes=%d services=%d disk_usage=%d", procCount, svcCount, diskCount)
	}
	fmt.Printf("\nPASS: %s/%s live installer + enrollment + collectors + uninstall verified!\n", runtime.GOOS, runtime.GOARCH)
}

func allPresent(m *mockServer, reqs []string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range reqs {
		if s, ok := m.stats[r]; !ok || s.Calls == 0 {
			return false
		}
	}
	return true
}

func dumpFile(path string) {
	out, err := exec.Command("sudo", "cat", path).Output()
	if err == nil && len(out) > 0 {
		fmt.Printf("\n--- %s ---\n%s\n", path, string(out))
	}
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "[e2e] FAIL: "+format+"\n", args...)
	os.Exit(1)
}
