package repositories

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestClassifyCmdlineBenign(t *testing.T) {
	if got := classifyCmdline("ls -la /tmp", "ls"); got != "" {
		t.Fatalf("benign command tagged as %q", got)
	}
}

func TestDigestAgentToken(t *testing.T) {
	if digestAgentToken("") != nil {
		t.Fatal("empty token should not produce a digest")
	}
	got := digestAgentToken("agent-secret")
	sum := sha256.Sum256([]byte("agent-secret"))
	if hex.EncodeToString(got) != hex.EncodeToString(sum[:]) {
		t.Fatalf("digest mismatch: %x", got)
	}
}

func TestHashAPIKeyStable(t *testing.T) {
	a := HashAPIKey("xck_example")
	b := HashAPIKey("xck_example")
	if a == "" || a != b {
		t.Fatalf("HashAPIKey should be stable, got %q and %q", a, b)
	}
	if HashAPIKey("xck_other") == a {
		t.Fatal("different keys must not share a digest")
	}
}

func TestOrEmptySlice(t *testing.T) {
	if got := orEmptySlice(nil); got == nil || len(got) != 0 {
		t.Fatalf("nil slice should become empty, got %#v", got)
	}
	in := []string{"sigma"}
	if got := orEmptySlice(in); len(got) != 1 || got[0] != "sigma" {
		t.Fatalf("non-nil slice changed: %#v", got)
	}
}

func TestGenerateAPIKey(t *testing.T) {
	plain, hash, err := generateAPIKey()
	if err != nil {
		t.Fatalf("generateAPIKey: %v", err)
	}
	if len(plain) != 64 {
		t.Fatalf("plaintext length %d, want 64 hex chars", len(plain))
	}
	if hash != HashAPIKey(plain) {
		t.Fatal("generated hash does not match HashAPIKey")
	}
}
