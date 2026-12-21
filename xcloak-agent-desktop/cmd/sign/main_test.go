package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestSignAndVerifyRoundTrip(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 7)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)

	payload := []byte("xcloak release artifact payload")
	sig := signBytes(priv, payload)

	if err := verifyBytes(pub, payload, sig); err != nil {
		t.Fatalf("expected valid signature to verify, got: %v", err)
	}

	// Tampered payload must fail verification.
	tampered := append([]byte(nil), payload...)
	tampered[0] ^= 0xff
	if err := verifyBytes(pub, tampered, sig); err == nil {
		t.Fatal("expected tampered payload to fail verification")
	}

	// Wrong key must fail verification.
	otherSeed := make([]byte, ed25519.SeedSize)
	otherSeed[0] = 99
	otherPub := ed25519.NewKeyFromSeed(otherSeed).Public().(ed25519.PublicKey)
	if err := verifyBytes(otherPub, payload, sig); err == nil {
		t.Fatal("expected wrong public key to fail verification")
	}
}

func TestParsePublicKeyPEMAndRaw(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 42
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)

	// Raw base64url string.
	rawB64 := base64.RawURLEncoding.EncodeToString(pub)
	gotRaw, err := parsePublicKey(rawB64)
	if err != nil {
		t.Fatalf("parsePublicKey(raw): %v", err)
	}
	if !gotRaw.Equal(pub) {
		t.Fatal("parsed raw key does not match original")
	}

	// PEM file on disk.
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pemPath := filepath.Join(t.TempDir(), "release-signing.pub")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if err := os.WriteFile(pemPath, pemBytes, 0644); err != nil {
		t.Fatal(err)
	}

	gotPEM, err := parsePublicKey(pemPath)
	if err != nil {
		t.Fatalf("parsePublicKey(pem): %v", err)
	}
	if !gotPEM.Equal(pub) {
		t.Fatal("parsed PEM key does not match original")
	}
}

func TestCLIVerifyFlow(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(255 - i)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)

	dir := t.TempDir()
	artPath := filepath.Join(dir, "SHA256SUMS.txt")
	sigPath := artPath + ".sig"
	pubPath := filepath.Join(dir, "release-signing.pub")

	payload := []byte("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  empty.bin\n")
	if err := os.WriteFile(artPath, payload, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sigPath, []byte(signBytes(priv, payload)+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0644); err != nil {
		t.Fatal(err)
	}

	if err := run([]string{"--verify", artPath, sigPath, "--pub", pubPath}); err != nil {
		t.Fatalf("CLI --verify failed: %v", err)
	}
}

func TestRepositoryPublicKeyIsValidEd25519(t *testing.T) {
	repoPub := filepath.Join("..", "..", "..", "release-signing.pub")
	if _, err := os.Stat(repoPub); err != nil {
		t.Skipf("release-signing.pub not found at %s", repoPub)
	}
	pub, err := parsePublicKey(repoPub)
	if err != nil {
		t.Fatalf("release-signing.pub failed to parse: %v", err)
	}
	if len(pub) != ed25519.PublicKeySize {
		t.Fatalf("unexpected key length: %d", len(pub))
	}
}
