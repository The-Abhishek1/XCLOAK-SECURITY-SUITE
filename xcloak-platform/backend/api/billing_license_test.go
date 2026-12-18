package api

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	"xcloak-platform/services"
)

func TestVerifyStripeSignature(t *testing.T) {
	secret := "whsec_test_secret_123"
	payload := []byte(`{"id":"evt_123","type":"checkout.session.completed"}`)
	ts := fmt.Sprintf("%d", time.Now().Unix())
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "."))
	mac.Write(payload)
	sig := hex.EncodeToString(mac.Sum(nil))
	header := fmt.Sprintf("t=%s,v1=%s", ts, sig)

	if !verifyStripeSignature(payload, header, secret) {
		t.Fatal("expected valid stripe signature to verify")
	}
	if verifyStripeSignature(payload, header, "wrong_secret") {
		t.Fatal("expected wrong secret to fail verification")
	}
	if verifyStripeSignature([]byte(`{"tampered":true}`), header, secret) {
		t.Fatal("expected tampered payload to fail verification")
	}
}

func TestVerifyPaddleSignature(t *testing.T) {
	secret := "pdl_ntfset_test_123"
	payload := []byte(`{"event_id":"evt_p1","event_type":"transaction.completed"}`)
	ts := fmt.Sprintf("%d", time.Now().Unix())
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + ":"))
	mac.Write(payload)
	h1 := hex.EncodeToString(mac.Sum(nil))
	header := fmt.Sprintf("ts=%s;h1=%s", ts, h1)

	if !verifyPaddleSignature(payload, header, secret) {
		t.Fatal("expected valid paddle signature to verify")
	}
	if verifyPaddleSignature(payload, header, "wrong") {
		t.Fatal("expected wrong paddle secret to fail verification")
	}
}

func TestCanonicalTierFeaturesAndDefaults(t *testing.T) {
	for _, tier := range []string{"starter", "growth", "pro", "enterprise"} {
		feats := services.FeaturesForTier(tier)
		if len(feats) < 5 {
			t.Fatalf("tier %s returned unexpectedly few features: %v", tier, feats)
		}
	}
	agents, users, days := services.TierDefaults("pro")
	if agents != 500 || users != 50 || days != 365 {
		t.Fatalf("unexpected pro defaults: agents=%d users=%d days=%d", agents, users, days)
	}
}

func TestVerifyReleaseSignatureDigest(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENT_RELEASE_PUBLIC_KEY", base64.RawURLEncoding.EncodeToString(pub))
	content := []byte("xcloak-release-binary-bytes")
	digest := sha256.Sum256(content)
	sig := ed25519.Sign(priv, digest[:])

	if err := services.VerifyReleaseSignatureDigest(hex.EncodeToString(digest[:]), base64.RawURLEncoding.EncodeToString(sig)); err != nil {
		t.Fatalf("expected valid digest signature to pass, got: %v", err)
	}
	if err := services.VerifyReleaseSignatureDigest(hex.EncodeToString(digest[:]), base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))); err == nil {
		t.Fatal("expected invalid signature to fail")
	}
}
