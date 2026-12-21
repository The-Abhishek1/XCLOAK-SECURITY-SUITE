// sign is Xcloak's release-signing and verification helper.
//
// Signing (CI/CD):
//
//	Reads AGENT_SIGNING_KEY from the environment (base64url-encoded 32-byte
//	Ed25519 seed, no padding), computes SHA-256 of the artifact at argv[1], and
//	prints the base64url-encoded Ed25519 signature to stdout.
//
//	  SIG=$(AGENT_SIGNING_KEY="$SECRET" sign path/to/artifact)
//	  PUB=$(AGENT_SIGNING_KEY="$SECRET" sign --public-key)
//	  PEM=$(AGENT_SIGNING_KEY="$SECRET" sign --public-key-pem)
//
// Verification (operators & CI):
//
//	Verifies a detached base64url Ed25519 .sig file over SHA-256(artifact)
//	against either a PEM public key file (e.g., release-signing.pub) or a raw
//	base64url-encoded 32-byte Ed25519 public key:
//
//	  sign --verify <artifact> <artifact.sig> --pub release-signing.pub
//	  sign --verify <artifact> <artifact.sig> --pub w1NeO95MlptoW6eCHteySWZ755_nMb6EEk2c_jAEO5s
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: sign <file> | --public-key | --public-key-pem | --verify <file> <sig-file> --pub <pubkey-or-pem-path>")
	}

	if args[0] == "--verify" {
		return runVerify(args[1:])
	}

	if len(args) != 1 {
		return errors.New("usage: sign <file> | --public-key | --public-key-pem | --verify <file> <sig-file> --pub <pubkey-or-pem-path>")
	}

	privKey, err := loadPrivateKeyFromEnv()
	if err != nil {
		return err
	}
	pub := privKey.Public().(ed25519.PublicKey)

	switch args[0] {
	case "--public-key":
		fmt.Println(base64.RawURLEncoding.EncodeToString(pub))
		return nil
	case "--public-key-pem":
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return fmt.Errorf("marshal public key: %w", err)
		}
		block := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
		fmt.Print(string(block))
		return nil
	default:
		content, err := os.ReadFile(args[0])
		if err != nil {
			return fmt.Errorf("read artifact: %w", err)
		}
		fmt.Print(signBytes(privKey, content))
		return nil
	}
}

func runVerify(args []string) error {
	if len(args) != 4 || args[2] != "--pub" {
		return errors.New("usage: sign --verify <file> <sig-file> --pub <pubkey-or-pem-path>")
	}
	artifactPath, sigPath, pubSpec := args[0], args[1], args[3]

	pub, err := parsePublicKey(pubSpec)
	if err != nil {
		return fmt.Errorf("load public key: %w", err)
	}
	content, err := os.ReadFile(artifactPath)
	if err != nil {
		return fmt.Errorf("read artifact: %w", err)
	}
	sigRaw, err := os.ReadFile(sigPath)
	if err != nil {
		return fmt.Errorf("read signature: %w", err)
	}

	if err := verifyBytes(pub, content, strings.TrimSpace(string(sigRaw))); err != nil {
		return err
	}
	fmt.Printf("OK: %s (Ed25519 signature verified)\n", artifactPath)
	return nil
}

func loadPrivateKeyFromEnv() (ed25519.PrivateKey, error) {
	seedB64 := strings.TrimSpace(os.Getenv("AGENT_SIGNING_KEY"))
	if seedB64 == "" {
		return nil, errors.New("AGENT_SIGNING_KEY is not set")
	}
	seed, err := base64.RawURLEncoding.DecodeString(seedB64)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("AGENT_SIGNING_KEY must be a 32-byte ed25519 seed encoded as base64url (no padding)")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func signBytes(priv ed25519.PrivateKey, content []byte) string {
	digest := sha256.Sum256(content)
	sig := ed25519.Sign(priv, digest[:])
	return base64.RawURLEncoding.EncodeToString(sig)
}

func verifyBytes(pub ed25519.PublicKey, content []byte, sigB64 string) error {
	sig, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid signature encoding (expected 64-byte base64url without padding)")
	}
	digest := sha256.Sum256(content)
	if !ed25519.Verify(pub, digest[:], sig) {
		return errors.New("signature verification failed: digest or key mismatch")
	}
	return nil
}

func parsePublicKey(spec string) (ed25519.PublicKey, error) {
	if raw, err := os.ReadFile(spec); err == nil {
		spec = strings.TrimSpace(string(raw))
	}
	if strings.Contains(spec, "BEGIN PUBLIC KEY") {
		block, _ := pem.Decode([]byte(spec))
		if block == nil {
			return nil, errors.New("invalid PEM block")
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		pub, ok := parsed.(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("PEM key is not an Ed25519 public key")
		}
		return pub, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(spec))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("expected PEM file or 32-byte base64url Ed25519 public key")
	}
	return ed25519.PublicKey(raw), nil
}
