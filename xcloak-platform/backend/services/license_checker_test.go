package services

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"
	"time"
)

func TestLicenseCheckerCommunityVsCommercial(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)

	t.Setenv("LICENSE_SIGNING_KEY", base64.RawURLEncoding.EncodeToString(seed))
	t.Setenv("LICENSE_PUBLIC_KEY", base64.RawURLEncoding.EncodeToString(pub))
	t.Setenv("XCLOAK_ENFORCE_LICENSE", "true")
	t.Setenv("SAAS_MODE", "false")

	// 1. Fresh unlicensed install runs cleanly as Community Edition (no 30-day bypass).
	t.Setenv("XCLOAK_LICENSE_KEY", "")
	RefreshLocalLicense()
	snap := GetActiveLicenseSnapshot()
	if !snap.Enforcement || snap.Valid || snap.InGracePeriod || snap.GraceDaysLeft != 0 || snap.Tier != "community" {
		t.Fatalf("expected clean Community snapshot, got %+v", snap)
	}
	if !IsFeatureEnabled(1, "siem") || !IsFeatureEnabled(1, "edr") {
		t.Fatalf("expected core Community features siem/edr to be enabled")
	}
	if IsFeatureEnabled(1, "sso") || IsFeatureEnabled(1, "compliance") {
		t.Fatalf("expected commercial features sso/compliance to be gated on Community edition")
	}

	// 2. Valid signed Growth license unlocks Growth features immediately offline.
	growthKey, _, err := MintOfflineLicenseKey("Acme Corp", "growth", 0, 0, time.Now().UTC().Add(365*24*time.Hour))
	if err != nil {
		t.Fatalf("mint growth key: %v", err)
	}
	t.Setenv("XCLOAK_LICENSE_KEY", growthKey)
	RefreshLocalLicense()
	snap = GetActiveLicenseSnapshot()
	if !snap.Valid || snap.Tier != "growth" || snap.InGracePeriod {
		t.Fatalf("expected valid Growth snapshot, got %+v", snap)
	}
	if !IsFeatureEnabled(1, "compliance") || !IsFeatureEnabled(1, "soar") {
		t.Fatalf("expected Growth features compliance/soar to be enabled")
	}
	if IsFeatureEnabled(1, "sso") {
		t.Fatalf("expected Pro-only sso feature to remain gated on Growth tier")
	}

	// 3. Expired commercial key enters the 30-day renewal grace period rather than abruptly locking out.
	expiredKey, err := signLicenseClaim(LicenseClaim{
		KeyID:        "lic_expired_test",
		CustomerName: "Acme Corp",
		Tier:         "growth",
		AgentLimit:   100,
		UserLimit:    15,
		IssuedAt:     time.Now().UTC().Add(-400 * 24 * time.Hour),
		ExpiresAt:    time.Now().UTC().Add(-24 * time.Hour),
	})
	if err != nil {
		t.Fatalf("sign expired key: %v", err)
	}
	t.Setenv("XCLOAK_LICENSE_KEY", expiredKey)
	RefreshLocalLicense()
	snap = GetActiveLicenseSnapshot()
	if snap.Valid || !snap.InGracePeriod || snap.GraceDaysLeft <= 0 {
		t.Fatalf("expected expired commercial key to enter 30-day grace period, got %+v", snap)
	}
}
