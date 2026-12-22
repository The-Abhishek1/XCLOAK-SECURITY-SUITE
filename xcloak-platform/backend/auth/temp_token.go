package auth

import (
	"errors"
	"time"
)

// GenerateTempToken issues a five-minute credential for completing TOTP.
func GenerateTempToken(userID int, username, role string, tenantID int, sessionVersion int64) (string, error) {
	return issueUserToken(UserClaims{
		UserID: userID, Username: username, Role: role, TenantID: tenantID,
		Type: "temp", SessionVersion: sessionVersion,
	}, 5*time.Minute)
}

func ValidateTempToken(raw string) (UserClaims, error) {
	claims, err := ParseUserToken(raw)
	if err != nil || claims.Type != "temp" || claims.Demo {
		return UserClaims{}, errors.New("invalid second-factor credential")
	}
	return claims, nil
}

// GenerateOIDCExchangeToken is an internal result for the one-time SSO exchange.
func GenerateOIDCExchangeToken(userID int, username, role string, tenantID int, sessionVersion int64) (string, error) {
	return GenerateOIDCExchangeTokenWithMFA(userID, username, role, tenantID, sessionVersion, false)
}

// GenerateOIDCExchangeTokenWithMFA records whether the identity provider
// explicitly attested multi-factor authentication via its amr claim.
func GenerateOIDCExchangeTokenWithMFA(userID int, username, role string, tenantID int, sessionVersion int64, mfaVerified bool) (string, error) {
	return issueUserToken(UserClaims{
		UserID: userID, Username: username, Role: role, TenantID: tenantID,
		Type: "oidc_exchange", OIDC: true, MFAVerified: mfaVerified, SessionVersion: sessionVersion,
	}, time.Minute)
}

func GenerateOIDCChallenge(claims UserClaims) (string, error) {
	claims.Type = "temp"
	return issueUserToken(claims, 5*time.Minute)
}

// GenerateMFARecoveryToken grants only temporary access to authenticator replacement.
func GenerateMFARecoveryToken(claims UserClaims) (string, error) {
	claims.Type = "mfa_recovery"
	claims.SessionKey = ""
	return issueUserToken(claims, 10*time.Minute)
}

func ValidateMFARecoveryToken(raw string) (UserClaims, error) {
	claims, err := ParseUserToken(raw)
	if err != nil || claims.Type != "mfa_recovery" || claims.Demo {
		return UserClaims{}, errors.New("invalid MFA recovery credential")
	}
	return claims, nil
}
