package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

func TestReleaseSignatureRejectsChangedBinary(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	binary := []byte("test release")
	digest := sha256.Sum256(binary)
	key := base64.RawURLEncoding.EncodeToString(publicKey)
	signature := base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, digest[:]))
	if err := verifyReleaseSignature(binary, signature, key); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	if err := verifyReleaseSignature([]byte("changed release"), signature, key); err == nil {
		t.Fatal("changed binary was accepted")
	}
}

func TestApplyUpdateRequiresSignature(t *testing.T) {
	err := applyUpdate(agentRelease{})
	if err == nil || !strings.Contains(err.Error(), "requires a trusted release key and a signature") {
		t.Fatalf("unsigned update should be rejected before downloading: %v", err)
	}
}
