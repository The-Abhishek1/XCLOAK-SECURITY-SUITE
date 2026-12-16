package auth

import (
	"os"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// TestMain sets a JWT_SECRET before any test runs. JwtSecret() now panics
// (intentionally — see jwt.go) rather than silently falling back to a
// hardcoded dev secret, so tests must provide a real one, same as
// production. Resolved once via sync.Once for this whole test binary, so
// this must run before the first test, not inside one.
func TestMain(m *testing.M) {
	os.Setenv("JWT_SECRET", "test-jwt-secret-at-least-32-characters-long")
	os.Exit(m.Run())
}

func parse(t *testing.T, tokenStr string) jwt.MapClaims {
	t.Helper()
	token, err := jwt.Parse(tokenStr, func(*jwt.Token) (interface{}, error) {
		return JwtSecret(), nil
	})
	if err != nil {
		t.Fatalf("parsing token: %v", err)
	}
	if !token.Valid {
		t.Fatal("token reported invalid")
	}
	return token.Claims.(jwt.MapClaims)
}

func TestGenerateJWT(t *testing.T) {
	tokenStr, err := GenerateJWT(42, "alice", "admin", 7, false, 9)
	if err != nil {
		t.Fatalf("GenerateJWT: %v", err)
	}

	claims := parse(t, tokenStr)

	if got := claims["username"]; got != "alice" {
		t.Errorf("username = %v, want alice", got)
	}
	if got := claims["role"]; got != "admin" {
		t.Errorf("role = %v, want admin", got)
	}
	if got := int(claims["tenant_id"].(float64)); got != 7 {
		t.Errorf("tenant_id = %v, want 7", got)
	}
	if claims["type"] != nil {
		t.Errorf("access token should not have a type claim, got %v", claims["type"])
	}

	exp := time.Unix(int64(claims["exp"].(float64)), 0)
	if time.Until(exp) > 8*time.Hour || time.Until(exp) < 7*time.Hour {
		t.Errorf("access token expiry = %v, want ~8h from now", time.Until(exp))
	}
}

func TestGenerateRefreshToken(t *testing.T) {
	tokenStr, err := GenerateRefreshToken(42, "alice", "admin", 7, 9)
	if err != nil {
		t.Fatalf("GenerateRefreshToken: %v", err)
	}

	claims := parse(t, tokenStr)

	if claims["type"] != "refresh" {
		t.Errorf("type = %v, want refresh", claims["type"])
	}
	if got := int(claims["tenant_id"].(float64)); got != 7 {
		t.Errorf("tenant_id = %v, want 7", got)
	}

	exp := time.Unix(int64(claims["exp"].(float64)), 0)
	if time.Until(exp) < 6*24*time.Hour {
		t.Errorf("refresh token expiry = %v, want ~7d from now", time.Until(exp))
	}
}

func TestGenerateAgentJWT(t *testing.T) {
	tokenStr, err := GenerateAgentJWT(7)
	if err != nil {
		t.Fatalf("GenerateAgentJWT: %v", err)
	}

	claims := parse(t, tokenStr)

	if got := claims["role"]; got != "agent" {
		t.Errorf("role = %v, want agent", got)
	}
	if got := int(claims["agent_id"].(float64)); got != 7 {
		t.Errorf("agent_id = %v, want 7", got)
	}
}

func TestTempToken_RoundTrip(t *testing.T) {
	tokenStr, err := GenerateTempToken(1, "bob", "analyst", 7, 9)
	if err != nil {
		t.Fatalf("GenerateTempToken: %v", err)
	}

	claims, err := ValidateTempToken(tokenStr)
	if err != nil {
		t.Fatalf("ValidateTempToken: %v", err)
	}
	if claims.UserID != 1 || claims.Username != "bob" || claims.Role != "analyst" || claims.TenantID != 7 || claims.SessionVersion != 9 {
		t.Errorf("unexpected second-factor claims: %+v", claims)
	}
}

func TestValidateTempToken_RejectsNonTempToken(t *testing.T) {
	// A normal access token must not be usable as a temp 2FA token.
	tokenStr, _ := GenerateJWT(1, "bob", "analyst", 7, false, 9)

	if _, err := ValidateTempToken(tokenStr); err == nil {
		t.Error("expected error validating a non-temp token as temp, got nil")
	}
}

func TestValidateTempToken_RejectsGarbage(t *testing.T) {
	if _, err := ValidateTempToken("not-a-jwt"); err == nil {
		t.Error("expected error parsing garbage token, got nil")
	}
}

func TestMFARecoveryTokenPurposeAndExpiry(t *testing.T) {
	token, err := GenerateMFARecoveryToken(UserClaims{UserID: 4, TenantID: 2, SessionVersion: 9})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := ValidateMFARecoveryToken(token)
	if err != nil || claims.SessionVersion != 9 || claims.ExpiresAt == nil ||
		time.Until(claims.ExpiresAt.Time) > 10*time.Minute {
		t.Fatalf("unexpected recovery grant: %v", err)
	}
	if _, err := ValidateTempToken(token); err == nil {
		t.Fatal("a recovery grant must not act as a password sign-in challenge")
	}
	expired, err := issueUserToken(UserClaims{UserID: 4, TenantID: 2, Type: "mfa_recovery"}, -time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateMFARecoveryToken(expired); err == nil {
		t.Fatal("expired recovery grant was accepted")
	}
}
