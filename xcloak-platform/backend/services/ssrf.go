package services

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// blockedCIDRs is the set of IP ranges that must not be reached by
// user-supplied webhook/integration URLs.
//
//   - 127.0.0.0/8   — loopback IPv4
//   - ::1/128       — loopback IPv6
//   - 10.0.0.0/8    — RFC 1918 private
//   - 172.16.0.0/12 — RFC 1918 private
//   - 192.168.0.0/16 — RFC 1918 private
//   - 169.254.0.0/16 — link-local (covers AWS/GCP/Azure metadata 169.254.169.254)
//   - fc00::/7      — unique-local IPv6
//   - fe80::/10     — link-local IPv6
//   - 0.0.0.0/8     — "this" network
//   - 100.64.0.0/10 — RFC 6598 shared address (carrier-grade NAT)
//   - 64:ff9b::/96  — RFC 6052 NAT64 well-known prefix (IPv4-embedded IPv6)
//   - 64:ff9b:1::/48 — RFC 8215 local-use NAT64
//   - 2002::/16     — RFC 3056 6to4 (embeds arbitrary IPv4 addresses)
//   - 2001::/32     — RFC 4380 Teredo tunneling
var blockedCIDRs []*net.IPNet

func init() {
	prefixes := []string{
		"127.0.0.0/8",
		"::1/128",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"169.254.0.0/16",
		"fc00::/7",
		"fe80::/10",
		"0.0.0.0/8",
		"100.64.0.0/10",
		"64:ff9b::/96",
		"64:ff9b:1::/48",
		"2002::/16",
		"2001::/32",
	}
	for _, p := range prefixes {
		_, cidr, err := net.ParseCIDR(p)
		if err == nil {
			blockedCIDRs = append(blockedCIDRs, cidr)
		}
	}
}

// blockedHostnames are exact hostnames that resolve to cloud metadata services.
// DNS names are checked before IP resolution so a metadata IP masquerading as
// a legit hostname is still caught by the CIDR check below.
var blockedHostnames = []string{
	"metadata.google.internal",
	"metadata.goog",
	"instance-data",
	"169.254.169.254",
	"localhost",
}

// isBlockedIP reports whether ip falls into any non-public, tunnel, metadata,
// or explicitly denied CIDR range.
func isBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, cidr := range blockedCIDRs {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}

// CheckURL validates that rawURL is safe to use as an outbound HTTP target.
// It returns a non-nil error for:
//   - Non-HTTP/HTTPS schemes
//   - Hostnames that resolve to loopback, RFC1918, link-local, NAT64/6to4/Teredo, or metadata IPs
//   - Known cloud-metadata hostnames
//
// Use this before every outbound HTTP call driven by user-supplied URLs
// (integrations, playbook webhook actions, threat feed URLs, OIDC, etc.)
// together with NewSafeHTTPClient to prevent DNS-rebinding and redirect bypasses.
func CheckURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("ssrf: invalid URL: %w", err)
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("ssrf: scheme %q not allowed (only http/https)", u.Scheme)
	}

	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("ssrf: missing host")
	}

	_, err = resolveIntegrationHost(context.Background(), host)
	return err
}

// resolveIntegrationHost checks every DNS answer and returns the checked addresses
// so outbound clients can connect without a second DNS lookup.
func resolveIntegrationHost(ctx context.Context, host string) ([]net.IPAddr, error) {
	trimmed := strings.TrimSuffix(strings.TrimSpace(host), ".")
	if trimmed == "" {
		return nil, fmt.Errorf("ssrf: missing host")
	}
	for _, blocked := range blockedHostnames {
		if strings.EqualFold(trimmed, blocked) {
			return nil, fmt.Errorf("ssrf: host %q is a blocked metadata endpoint", host)
		}
	}
	// If host is already an IP literal, validate it directly without DNS.
	if literalIP := net.ParseIP(trimmed); literalIP != nil {
		if isBlockedIP(literalIP) {
			return nil, fmt.Errorf("ssrf: host %q is a blocked address", host)
		}
		return []net.IPAddr{{IP: literalIP}}, nil
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, trimmed)
	if err != nil || len(addresses) == 0 {
		return nil, fmt.Errorf("ssrf: cannot resolve host %q", host)
	}
	for _, address := range addresses {
		if isBlockedIP(address.IP) {
			return nil, fmt.Errorf("ssrf: host %q resolves to blocked address %s", host, address.IP)
		}
	}
	return addresses, nil
}

// NewSafeHTTPClient returns an *http.Client that enforces SSRF protections on
// every connection attempt and every HTTP redirect:
//  1. Transport.DialContext resolves DNS once, rejects any blocked/private/NAT64/
//     6to4/Teredo/metadata IP, and connects directly to the validated IP (defeating
//     DNS rebinding / TOCTOU).
//  2. CheckRedirect validates every redirect target URL via CheckURL and caps
//     redirect chains at 5 hops so an external endpoint cannot redirect into
//     loopback, RFC1918, or cloud metadata services.
func NewSafeHTTPClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	var transport *http.Transport
	if ok && base != nil {
		transport = base.Clone()
	} else {
		transport = &http.Transport{}
	}
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("ssrf: invalid dial address %q: %w", addr, err)
		}
		addresses, err := resolveIntegrationHost(ctx, host)
		if err != nil {
			return nil, err
		}
		var lastErr error
		for _, ipAddr := range addresses {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, errors.New("ssrf: no reachable permitted addresses")
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("ssrf: stopped after 5 redirects")
			}
			if err := CheckURL(req.URL.String()); err != nil {
				return fmt.Errorf("ssrf: redirect blocked: %w", err)
			}
			return nil
		},
	}
}
