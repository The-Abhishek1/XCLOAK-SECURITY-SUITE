package services

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
)

func TestLicensePrivateKeyRequiresDedicatedSigningKey(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 3)
	}
	encoded := base64.RawURLEncoding.EncodeToString(seed)

	t.Setenv("LICENSE_SIGNING_KEY", "")
	t.Setenv("AGENT_RELEASE_SIGNING_KEY", encoded)
	if _, err := licensePrivateKey(); err == nil {
		t.Fatal("expected missing LICENSE_SIGNING_KEY to disable signing even when AGENT_RELEASE_SIGNING_KEY is set")
	} else if !strings.Contains(err.Error(), "LICENSE_SIGNING_KEY not set") {
		t.Fatalf("unexpected error: %v", err)
	}
	if LicenseSigningEnabled() {
		t.Fatal("LicenseSigningEnabled should be false without LICENSE_SIGNING_KEY")
	}

	t.Setenv("LICENSE_SIGNING_KEY", encoded)
	got, err := licensePrivateKey()
	if err != nil {
		t.Fatalf("licensePrivateKey: %v", err)
	}
	if len(got) != ed25519.SeedSize {
		t.Fatalf("seed length %d", len(got))
	}
	if !LicenseSigningEnabled() {
		t.Fatal("LicenseSigningEnabled should be true with a valid LICENSE_SIGNING_KEY")
	}
}
