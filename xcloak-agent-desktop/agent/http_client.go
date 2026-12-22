package agent

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"xcloak-agent-desktop/config"
)

const defaultHTTPTimeout = 30 * time.Second

// Client is the shared HTTP client every agent->server request goes
// through, built once with TLS 1.2+, fail-closed custom CA loading,
// safe redirect handling, and a bounded default timeout.
var (
	clientOnce   sync.Once
	sharedClient *http.Client
)

type failingRoundTripper struct {
	err error
}

func (f *failingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, f.err
}

type validatingRoundTripper struct {
	base http.RoundTripper
}

func (v *validatingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, fmt.Errorf("missing request URL")
	}
	if err := config.ValidateServerURL(req.URL.String()); err != nil {
		return nil, err
	}
	return v.base.RoundTrip(req)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	default:
		return ""
	}
}

// checkSafeRedirect rejects excessive redirects, HTTPS->HTTP downgrades, and
// cross-origin redirects so bearer tokens and TLS trust cannot leak across hosts.
func checkSafeRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return fmt.Errorf("stopped after 10 redirects")
	}
	if len(via) == 0 {
		return nil
	}
	prev := via[len(via)-1].URL
	orig := via[0].URL
	if strings.EqualFold(prev.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
		return fmt.Errorf("refusing HTTPS to %s redirect downgrade", req.URL.Scheme)
	}
	if !strings.EqualFold(orig.Scheme, req.URL.Scheme) ||
		!strings.EqualFold(orig.Hostname(), req.URL.Hostname()) ||
		effectivePort(orig) != effectivePort(req.URL) {
		return fmt.Errorf("refusing cross-origin redirect from %s to %s", orig.Host, req.URL.Host)
	}
	return nil
}

// buildHTTPClient constructs the hardened HTTP client. Fails closed if
// XCLOAK_CA_CERT_PATH is set but unreadable or contains invalid PEM.
func buildHTTPClient() (*http.Client, error) {
	tlsConfig := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: config.InsecureSkipVerify(),
	}

	if caPath := config.CACertPath(); caPath != "" {
		pemBytes, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read XCLOAK_CA_CERT_PATH (%s): %w", caPath, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("XCLOAK_CA_CERT_PATH (%s) did not contain a valid PEM certificate", caPath)
		}
		tlsConfig.RootCAs = pool
	}

	transport := &http.Transport{
		TLSClientConfig: tlsConfig,
	}

	return &http.Client{
		Timeout:       defaultHTTPTimeout,
		CheckRedirect: checkSafeRedirect,
		Transport:     &validatingRoundTripper{base: transport},
	}, nil
}

func Client() *http.Client {
	clientOnce.Do(func() {
		c, err := buildHTTPClient()
		if err != nil {
			// Fail closed: never silently fall back to system CAs.
			fmt.Printf("[agent] HTTP client configuration error (failing closed): %v\n", err)
			sharedClient = &http.Client{
				Timeout:       defaultHTTPTimeout,
				CheckRedirect: checkSafeRedirect,
				Transport:     &failingRoundTripper{err: err},
			}
			return
		}
		sharedClient = c
	})
	return sharedClient
}

// AuthClient is an HTTP client that attaches the agent's bearer token
// to every request. All agent senders should use this instead of http.Post.
type AuthClient struct {
	Token     string
	ServerURL string
}

// Post sends a JSON POST with Bearer auth.
func (c *AuthClient) Post(path string, payload any) (*http.Response, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal error: %w", err)
	}

	req, err := http.NewRequest("POST", c.ServerURL+path, bytes.NewBuffer(body))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.Token)

	return Client().Do(req)
}

// Get sends an authenticated GET request.
func (c *AuthClient) Get(path string) (*http.Response, error) {
	req, err := http.NewRequest("GET", c.ServerURL+path, nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Authorization", "Bearer "+c.Token)

	return Client().Do(req)
}
