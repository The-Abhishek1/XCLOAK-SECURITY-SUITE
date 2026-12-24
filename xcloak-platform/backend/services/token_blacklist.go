package services

import (
	"context"
	"sync"
	"time"
)

const revokedKeyPrefix = "revoked_token:"
const revokedHashKeyPrefix = "revoked_session_hash:"

// In-process revocation fallback ensures single-replica revocations take
// effect immediately even during a transient Redis outage (or local tests
// without a Redis daemon). Entries expire naturally on read/write.
var (
	localRevokedMu     sync.RWMutex
	localRevokedTokens = map[string]time.Time{}
	localRevokedHashes = map[string]time.Time{}
)

func recordLocalRevocation(m map[string]time.Time, key string, expiry time.Time) {
	localRevokedMu.Lock()
	defer localRevokedMu.Unlock()
	now := time.Now()
	if len(m) > 4096 {
		for k, exp := range m {
			if !exp.After(now) {
				delete(m, k)
			}
		}
	}
	m[key] = expiry
}

func isLocallyRevoked(m map[string]time.Time, key string) bool {
	localRevokedMu.RLock()
	exp, ok := m[key]
	localRevokedMu.RUnlock()
	if !ok {
		return false
	}
	if !exp.After(time.Now()) {
		localRevokedMu.Lock()
		delete(m, key)
		localRevokedMu.Unlock()
		return false
	}
	return true
}

// RevokeToken blacklists a token in Redis until its natural JWT expiry,
// after which Redis drops the key itself — no manual cleanup needed.
func RevokeToken(token string, expiry time.Time) {
	ttl := time.Until(expiry)
	if ttl <= 0 {
		return
	}
	recordLocalRevocation(localRevokedTokens, token, expiry)
	if RDB != nil {
		RDB.Set(ctx, revokedKeyPrefix+token, "1", ttl)
	}
}

// IsRevoked returns true if the token has been blacklisted.
func IsRevoked(token string) bool {
	if isLocallyRevoked(localRevokedTokens, token) {
		return true
	}
	if RDB == nil {
		return false
	}
	n, err := RDB.Exists(ctx, revokedKeyPrefix+token).Result()
	if err != nil {
		return false
	}
	return n > 0
}

// RevokeTokenHash blacklists a session by its sha256 token hash (the same
// hash stored in sessions.token_hash) until the session's natural expiry.
// This is the enforcement side of admin-initiated revocation (Settings'
// "Revoke Session", force_logout), where only the hash — never the raw
// JWT — is available server-side.
func RevokeTokenHash(hash string, expiry time.Time) {
	ttl := time.Until(expiry)
	if ttl <= 0 {
		return
	}
	recordLocalRevocation(localRevokedHashes, hash, expiry)
	if RDB != nil {
		RDB.Set(ctx, revokedHashKeyPrefix+hash, "1", ttl)
	}
}

// IsHashRevoked returns true if the given token hash has been blacklisted.
func IsHashRevoked(hash string) bool {
	revoked, _ := CheckHashRevoked(ctx, hash) // #nosec G104 -- error is intentionally ignored at this call site
	return revoked
}

func CheckHashRevoked(ctx context.Context, hash string) (bool, error) {
	if isLocallyRevoked(localRevokedHashes, hash) {
		return true, nil
	}
	if RDB == nil {
		return false, nil
	}
	n, err := RDB.Exists(ctx, revokedHashKeyPrefix+hash).Result()
	return n > 0, err
}
