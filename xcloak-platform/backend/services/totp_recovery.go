package services

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// GenerateTOTPRecoveryCodes returns display values and their storage digests.
// Each code contains 128 random bits.
func GenerateTOTPRecoveryCodes() (codes, digests []string, err error) {
	const count = 8
	codes = make([]string, 0, count)
	digests = make([]string, 0, count)
	for range count {
		var secret [16]byte
		if _, err := rand.Read(secret[:]); err != nil {
			return nil, nil, err
		}
		raw := hex.EncodeToString(secret[:])
		codes = append(codes, strings.ToUpper(strings.Join([]string{raw[:8], raw[8:16], raw[16:24], raw[24:]}, "-")))
		digests = append(digests, totpRecoveryDigest(secret[:]))
	}
	return codes, digests, nil
}

func TOTPRecoveryDigest(code string) (string, bool) {
	code = strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(code))
	if len(code) != 32 {
		return "", false
	}
	secret, err := hex.DecodeString(code)
	if err != nil {
		return "", false
	}
	return totpRecoveryDigest(secret), true
}

func totpRecoveryDigest(secret []byte) string {
	digest := sha256.Sum256(secret)
	return hex.EncodeToString(digest[:])
}
