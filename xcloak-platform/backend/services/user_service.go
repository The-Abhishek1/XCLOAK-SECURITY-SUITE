package services

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"xcloak-platform/auth"
	"xcloak-platform/database"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
)

// ValidatePasswordComplexity returns an error when a password fails a
// tenant's configured requirements (Settings' Authentication page —
// min_password_length/require_special_chars/require_numbers). Uppercase and
// lowercase are always required regardless of policy; length, digit, and
// special-character requirements are tenant-configurable.
func ValidatePasswordComplexity(password string, policy models.TenantSecurityPolicy) error {
	minLen := policy.MinPasswordLength
	if minLen < 8 {
		minLen = 8
	}
	if len(password) < minLen {
		return fmt.Errorf("password must be at least %d characters", minLen)
	}
	var hasUpper, hasLower, hasDigit, hasSpecial bool
	for _, ch := range password {
		switch {
		case ch >= 'A' && ch <= 'Z':
			hasUpper = true
		case ch >= 'a' && ch <= 'z':
			hasLower = true
		case ch >= '0' && ch <= '9':
			hasDigit = true
		default:
			hasSpecial = true
		}
	}
	if !hasUpper || !hasLower {
		return errors.New("password must contain at least one uppercase letter and one lowercase letter")
	}
	if policy.RequireNumbers && !hasDigit {
		return errors.New("password must contain at least one digit")
	}
	if policy.RequireSpecialChars && !hasSpecial {
		return errors.New("password must contain at least one special character")
	}
	return nil
}

// RegisterUser creates a new user.
// Only the FIRST user ever registered gets admin role.
// All subsequent registrations are forced to "analyst" regardless of what the client sends.
func RegisterUser(user models.User) error {
	// Count existing users
	var count int
	database.DB.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&count)

	if count == 0 {
		// First user — allow admin
		user.Role = "admin"
	} else {
		// All subsequent users are analysts — never trust client-provided role
		user.Role = "analyst"
	}

	hash, err := auth.HashPassword(user.Password)
	if err != nil {
		return err
	}
	user.PasswordHash = hash
	return repositories.CreateUser(user)
}

// LoginUser validates credentials and returns a JWT.
// Returns needs_2fa=true signal if the user has TOTP enabled.
func LoginUser(username, password string) (string, bool, error) {
	user, err := repositories.GetUserByUsernameOrEmail(username)
	if err != nil {
		return "", false, errors.New("invalid credentials")
	}

	if !auth.VerifyPassword(password, user.PasswordHash) {
		return "", false, errors.New("invalid credentials")
	}

	if !user.IsActive {
		return "", false, errors.New("account is disabled")
	}

	var tenantActive, totpEnabled bool
	var tenantErr, totpErr error
	txErr := database.WithTenantTx(context.Background(), user.TenantID, func(tx *sql.Tx) error {
		tenantErr = tx.QueryRow(
			`SELECT is_active FROM tenants WHERE id=$1`, user.TenantID,
		).Scan(&tenantActive)

		// Check if 2FA is enabled. A failed/errored query must NOT be treated
		// as "2FA disabled" — that would silently issue a real working JWT
		// and bypass the TOTP requirement on a transient DB hiccup.
		totpErr = tx.QueryRow(
			`SELECT COALESCE(totp_enabled, FALSE) FROM users WHERE id=$1`, user.ID,
		).Scan(&totpEnabled)

		if totpErr == nil && !totpEnabled {
			tx.Exec(`UPDATE users SET last_login=NOW() WHERE id=$1`, user.ID)
		}
		return nil
	})

	if txErr != nil || tenantErr != nil || !tenantActive {
		return "", false, errors.New("this tenant has been suspended")
	}

	if totpErr != nil {
		return "", false, errors.New("login temporarily unavailable — please try again")
	}

	if totpEnabled {
		// Return empty token — caller must complete TOTP flow
		return "", true, nil
	}

	token, err := auth.GenerateJWT(user.ID, user.Username, user.Role, user.TenantID, user.IsPlatformAdmin)
	if err != nil {
		return "", false, err
	}

	LogEvent("LOGIN", "User logged in", user.Username)
	return token, false, nil
}

// ChangePassword updates a user's password after verifying the current one.
func ChangePassword(userID int, currentPassword, newPassword string) error {
	var hash string
	var tenantID int
	err := database.DB.QueryRow(
		`SELECT password_hash, tenant_id FROM users WHERE id=$1`, userID,
	).Scan(&hash, &tenantID)
	if err != nil {
		return errors.New("user not found")
	}

	if !auth.VerifyPassword(currentPassword, hash) {
		return errors.New("current password is incorrect")
	}

	policy, _ := repositories.GetSecurityPolicy(tenantID)
	if err := ValidatePasswordComplexity(newPassword, policy); err != nil {
		return err
	}

	newHash, err := auth.HashPassword(newPassword)
	if err != nil {
		return err
	}

	err = database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		_, err := tx.Exec(
			`UPDATE users SET password_hash=$1, password_changed_at=NOW() WHERE id=$2`, newHash, userID,
		)
		return err
	})
	LogEvent("PASSWORD_CHANGE", "User changed password", fmt.Sprintf("user_id:%d", userID))
	return err
}

// InviteUser creates a new user scoped to tenantID and emails them a
// set-password link (reuses the same password_reset_token/email plumbing as
// RequestPasswordReset — there's no functional difference between "set your
// password for the first time" and "reset your password" once a token
// exists). The account gets an unusable random password hash until the
// invitee follows the link, so it can't be logged into in the meantime.
func InviteUser(username, email, role string, tenantID int) error {
	if !IsValidRole(role, tenantID) {
		return errors.New("invalid role — must be admin, analyst, viewer, or an existing custom role")
	}

	var exists bool
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		return tx.QueryRow(
			`SELECT EXISTS(SELECT 1 FROM users WHERE username=$1 OR email=$2)`, username, email,
		).Scan(&exists)
	})
	if err != nil {
		return err
	}
	if exists {
		return errors.New("a user with that username or email already exists")
	}

	// Check SMTP before creating the row — an invited user with no email
	// sent and no API to retrieve their token would be a permanently
	// orphaned, unusable account.
	cfg := loadSMTPConfig()
	if cfg == nil {
		return fmt.Errorf("SMTP not configured — cannot send invite email")
	}

	placeholder := make([]byte, 32)
	rand.Read(placeholder)
	hash, err := auth.HashPassword(hex.EncodeToString(placeholder))
	if err != nil {
		return err
	}

	var userID int
	b := make([]byte, 32)
	rand.Read(b)
	token := hex.EncodeToString(b)
	expiry := time.Now().Add(24 * time.Hour)

	err = database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		if err := tx.QueryRow(`
			INSERT INTO users (username, email, password_hash, role, tenant_id, is_active)
			VALUES ($1, $2, $3, $4, $5, TRUE)
			RETURNING id
		`, username, email, hash, role, tenantID).Scan(&userID); err != nil {
			return err
		}
		tx.Exec(`
			UPDATE users
			SET password_reset_token=$1, password_reset_expiry=$2
			WHERE id=$3
		`, token, expiry, userID)
		return nil
	})
	if err != nil {
		return err
	}

	if err := SendInviteEmail(cfg, email, username, role, token); err != nil {
		// Don't leave a password-less account stranded with no way to claim
		// it — roll back so the admin can safely retry the invite.
		database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
			_, err := tx.Exec(`DELETE FROM users WHERE id=$1`, userID)
			return err
		})
		return fmt.Errorf("failed to send invite email: %w", err)
	}

	LogEvent("INVITE_USER", "Invited "+username+" ("+role+")", fmt.Sprintf("tenant_id:%d", tenantID))
	return nil
}

// InviteUserGetLink creates the user account and returns a set-password link
// without sending an email — used as a fallback when SMTP is not configured.
// The caller is responsible for sharing the link with the new user.
func InviteUserGetLink(username, email, role string, tenantID int) (string, error) {
	if !IsValidRole(role, tenantID) {
		return "", errors.New("invalid role — must be admin, analyst, viewer, or an existing custom role")
	}

	var exists bool
	database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		tx.QueryRow(
			`SELECT EXISTS(SELECT 1 FROM users WHERE username=$1 OR email=$2)`, username, email,
		).Scan(&exists)
		return nil
	})
	if exists {
		return "", errors.New("a user with that username or email already exists")
	}

	placeholder := make([]byte, 32)
	rand.Read(placeholder)
	hash, err := auth.HashPassword(hex.EncodeToString(placeholder))
	if err != nil {
		return "", err
	}

	var userID int
	b := make([]byte, 32)
	rand.Read(b)
	token := hex.EncodeToString(b)
	expiry := time.Now().Add(7 * 24 * time.Hour) // 7 days for manual sharing

	err = database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		if err := tx.QueryRow(`
			INSERT INTO users (username, email, password_hash, role, tenant_id, is_active)
			VALUES ($1, $2, $3, $4, $5, TRUE)
			RETURNING id
		`, username, email, hash, role, tenantID).Scan(&userID); err != nil {
			return err
		}
		tx.Exec(`
			UPDATE users
			SET password_reset_token=$1, password_reset_expiry=$2
			WHERE id=$3
		`, token, expiry, userID)
		return nil
	})
	if err != nil {
		return "", err
	}

	link := appURL() + "/reset-password?token=" + token
	LogEvent("INVITE_USER", "Invited "+username+" ("+role+") — link generated (no SMTP)", fmt.Sprintf("tenant_id:%d", tenantID))
	return link, nil
}

// InviteUserDirectly creates a user account without sending an email — used
// by OIDC JIT provisioning where the user authenticates via IdP and doesn't
// need a password-reset link to claim their account.
func InviteUserDirectly(username, email, role string, tenantID int) error {
	placeholder := make([]byte, 32)
	rand.Read(placeholder)
	hash, err := auth.HashPassword(hex.EncodeToString(placeholder))
	if err != nil {
		return err
	}
	err = database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		_, err := tx.Exec(`
			INSERT INTO users (username, email, password_hash, role, tenant_id, is_active)
			VALUES ($1, $2, $3, $4, $5, TRUE)
			ON CONFLICT (username) DO UPDATE SET username = EXCLUDED.username || '_' || floor(random()*9000+1000)::text
		`, username, email, hash, role, tenantID)
		return err
	})
	if err != nil {
		return err
	}
	LogEvent("JIT_PROVISION", "JIT provisioned "+email+" as "+role, fmt.Sprintf("tenant_id:%d", tenantID))
	return nil
}

// RequestPasswordReset generates a reset token and sends an email.
// Always returns success message even if email not found (prevents user enumeration).
func RequestPasswordReset(email string) error {
	var userID int
	var username string
	err := database.DB.QueryRow(
		`SELECT id, username FROM users WHERE email=$1 AND is_active=TRUE`, email,
	).Scan(&userID, &username)

	if err != nil {
		// Don't reveal if email exists
		return nil
	}

	// Generate secure random token
	b := make([]byte, 32)
	rand.Read(b)
	token := hex.EncodeToString(b)
	expiry := time.Now().Add(1 * time.Hour)

	database.DB.Exec(`
		UPDATE users
		SET password_reset_token=$1, password_reset_expiry=$2
		WHERE id=$3
	`, token, expiry, userID)

	// Send reset email
	cfg := loadSMTPConfig()
	if cfg == nil {
		return fmt.Errorf("SMTP not configured — cannot send reset email")
	}

	return SendPasswordResetEmail(cfg, email, username, token)
}

// ResetPassword validates the reset token and sets the new password. The
// token is looked up first so the tenant's own password policy (not a
// fixed global one) governs complexity — password_reset_token doesn't
// reveal which tenant issued it without this lookup.
func ResetPassword(token, newPassword string) error {
	var userID, tenantID int
	var expiry time.Time
	err := database.DB.QueryRow(`
		SELECT id, tenant_id, password_reset_expiry
		FROM users
		WHERE password_reset_token=$1
	`, token).Scan(&userID, &tenantID, &expiry)

	if err != nil {
		return errors.New("invalid or expired reset token")
	}

	if time.Now().After(expiry) {
		return errors.New("reset token has expired — please request a new one")
	}

	policy, _ := repositories.GetSecurityPolicy(tenantID)
	if err := ValidatePasswordComplexity(newPassword, policy); err != nil {
		return err
	}

	newHash, err := auth.HashPassword(newPassword)
	if err != nil {
		return err
	}

	database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		tx.Exec(`
			UPDATE users
			SET password_hash=$1, password_reset_token=NULL, password_reset_expiry=NULL, password_changed_at=NOW()
			WHERE id=$2
		`, newHash, userID)
		return nil
	})

	LogEvent("PASSWORD_RESET", "Password reset via email token", fmt.Sprintf("user_id:%d", userID))
	return nil
}

// GetUserProfile returns profile info for the current user including their
// tenant name and slug — the frontend needs both to show the org context in
// the sidebar and to build the SSO test-login URL.
func GetUserProfile(userID int) (map[string]interface{}, error) {
	var username, email, role string
	var isActive, isPlatformAdmin bool
	var lastLogin *time.Time
	var createdAt *time.Time
	var totpEnabled bool
	var tenantID int
	var tenantName, tenantSlug string

	err := database.DB.QueryRow(`
		SELECT u.username, COALESCE(u.email,''), u.role, u.is_active,
		       u.last_login, u.created_at,
		       COALESCE(u.totp_enabled, FALSE), u.is_platform_admin,
		       u.tenant_id, t.name, t.slug
		FROM users u
		JOIN tenants t ON t.id = u.tenant_id
		WHERE u.id=$1
	`, userID).Scan(
		&username, &email, &role, &isActive, &lastLogin, &createdAt,
		&totpEnabled, &isPlatformAdmin, &tenantID, &tenantName, &tenantSlug,
	)

	if err != nil {
		return nil, err
	}

	return map[string]interface{}{
		"id":                userID,
		"username":          username,
		"email":             email,
		"role":              role,
		"is_active":         isActive,
		"last_login":        lastLogin,
		"created_at":        createdAt,
		"totp_enabled":      totpEnabled,
		"is_platform_admin": isPlatformAdmin,
		"tenant_id":         tenantID,
		"tenant_name":       tenantName,
		"tenant_slug":       tenantSlug,
	}, nil
}

// RegisterUserFromAPI is called from the API handler with plain fields.
func RegisterUserFromAPI(username, email, password string) error {
	// Count existing users to determine role
	var count int
	database.DB.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&count)

	role := "analyst"
	if count == 0 {
		role = "admin"
	}

	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}

	_, err = database.DB.Exec(`
		INSERT INTO users (username, email, password_hash, role, is_active)
		VALUES ($1, $2, $3, $4, TRUE)
	`, username, email, hash, role)
	return err
}
