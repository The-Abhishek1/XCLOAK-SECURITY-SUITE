package auth

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"xcloak-platform/secrets"
)

// JwtSecret returns the JWT signing key — Vault KV at
// secret/data/xcloak/backend#jwt_secret when Vault is configured, else the
// JWT_SECRET env var. Panics if neither yields at least 32 chars: a
// predictable signing key is worse than refusing to start.
//
// Resolved lazily (sync.Once) rather than at package-var-init time: package
// vars initialize before main() runs godotenv.Load()/secrets.Init(), so an
// eager init here would always miss a .env-file-only JWT_SECRET and silently
// fall back to a hardcoded dev secret — which is exactly the bug this
// lazy-and-cached form fixes (the previous package-var-IIFE had this name
// and intent but ran too early to ever see the resolved value).
var (
	jwtSecretOnce  sync.Once
	jwtSecretValue []byte
)

func JwtSecret() []byte {
	jwtSecretOnce.Do(func() {
		s := secrets.Resolve("JWT_SECRET", "xcloak/backend", "jwt_secret")
		if len(s) < 32 {
			panic(fmt.Sprintf(
				"JWT secret missing or too short (%d chars, need >=32) — set JWT_SECRET "+
					"or a Vault secret/data/xcloak/backend#jwt_secret. Generate one with: openssl rand -hex 32",
				len(s)))
		}
		jwtSecretValue = []byte(s)
	})
	return jwtSecretValue
}

type UserClaims struct {
	UserID          int    `json:"user_id"`
	Username        string `json:"username"`
	Role            string `json:"role"`
	TenantID        int    `json:"tenant_id"`
	IsPlatformAdmin bool   `json:"is_platform_admin"`
	SessionVersion  int64  `json:"session_version"`
	MFAVerified     bool   `json:"mfa_verified,omitempty"`
	OIDC            bool   `json:"oidc,omitempty"`
	SessionKey      string `json:"sid,omitempty"`
	Type            string `json:"type,omitempty"`
	Demo            bool   `json:"demo,omitempty"`
	jwt.RegisteredClaims
}

func ParseUserToken(raw string) (UserClaims, error) {
	var claims UserClaims
	token, err := jwt.ParseWithClaims(raw, &claims, func(*jwt.Token) (any, error) {
		return JwtSecret(), nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), jwt.WithExpirationRequired())
	if err != nil || !token.Valid {
		return UserClaims{}, errors.New("invalid or expired token")
	}
	if claims.TenantID <= 0 || (!claims.Demo && claims.UserID <= 0) {
		return UserClaims{}, errors.New("invalid account identity")
	}
	return claims, nil
}

func GenerateJWT(userID int, username, role string, tenantID int, isPlatformAdmin bool, sessionVersion int64) (string, error) {
	return issueUserToken(UserClaims{
		UserID: userID, Username: username, Role: role, TenantID: tenantID,
		IsPlatformAdmin: isPlatformAdmin, SessionVersion: sessionVersion,
	}, 8*time.Hour)
}

func GenerateRefreshToken(userID int, username, role string, tenantID int, sessionVersion int64) (string, error) {
	return issueUserToken(UserClaims{
		UserID: userID, Username: username, Role: role, TenantID: tenantID,
		Type: "refresh", SessionVersion: sessionVersion,
	}, 7*24*time.Hour)
}

// IssueSessionTokens signs credentials for the same persisted sign-in.
// An access-only sign-in continues to expire after eight hours.
func IssueSessionTokens(claims UserClaims, allowRefresh bool) (access, refresh string, expiresAt time.Time, err error) {
	claims.Type = ""
	access, err = issueUserToken(claims, 8*time.Hour)
	if err != nil {
		return "", "", time.Time{}, err
	}
	if !allowRefresh {
		return access, "", time.Now().Add(8 * time.Hour), nil
	}
	claims.Type = "refresh"
	refresh, err = issueUserToken(claims, 7*24*time.Hour)
	return access, refresh, time.Now().Add(7 * 24 * time.Hour), err
}

func issueUserToken(claims UserClaims, lifetime time.Duration) (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	now := time.Now()
	claims.RegisteredClaims = jwt.RegisteredClaims{
		ID: hex.EncodeToString(id[:]), IssuedAt: jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(lifetime)),
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(JwtSecret())
}
