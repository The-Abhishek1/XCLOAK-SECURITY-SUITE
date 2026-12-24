package repositories

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"log/slog"
	"time"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

// HashToken is the single source of truth for how a raw JWT is turned into
// the value stored in sessions.token_hash — exported so callers that need
// to blacklist a session's real token in Redis (which only ever stores the
// hash, never the raw JWT) can compute the same hash independently.
func HashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return fmt.Sprintf("%x", h)
}

func CreateSession(s models.Session) error {
	return database.WithTenantTx(context.Background(), s.TenantID, func(tx *sql.Tx) error {
		_, err := tx.Exec(`
			INSERT INTO sessions (tenant_id, user_id, username, ip_address, user_agent, token_hash, expires_at, account_version)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
			ON CONFLICT (token_hash) DO NOTHING`,
			s.TenantID, s.UserID, s.Username, s.IPAddress, s.UserAgent,
			HashToken(s.TokenHash), s.ExpiresAt, s.AccountVersion)
		return err
	})
}

// RegisterSession persists a sign-in before either credential is sent.
func RegisterSession(ctx context.Context, s models.Session, refreshToken string, maxSessions int) ([]RevokedSession, error) {
	var revoked []RevokedSession
	err := database.WithTenantTx(ctx, s.TenantID, func(tx *sql.Tx) error {
		var accountID int
		err := tx.QueryRowContext(ctx, `
			SELECT u.id FROM users u JOIN tenants t ON t.id=u.tenant_id
			WHERE u.id=$1 AND u.tenant_id=$2 AND u.session_version=$3 AND u.is_active AND t.is_active
			FOR NO KEY UPDATE OF u
		`, s.UserID, s.TenantID, s.AccountVersion).Scan(&accountID)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET last_login=NOW() WHERE id=$1`, accountID); err != nil {
			return err
		}
		var refreshHash any
		if refreshToken != "" {
			refreshHash = HashToken(refreshToken)
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO sessions
				(tenant_id, user_id, username, ip_address, user_agent, token_hash, expires_at, account_version, session_key, refresh_token_hash)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		`, s.TenantID, accountID, s.Username, s.IPAddress, s.UserAgent, HashToken(s.TokenHash),
			s.ExpiresAt, s.AccountVersion, s.SessionKey, refreshHash)
		if err != nil || maxSessions <= 0 {
			return err
		}
		revoked, err = enforceConcurrentSessionLimit(ctx, tx, s.TenantID, accountID, maxSessions)
		return err
	})
	return revoked, err
}

// RotateSession replaces the currently accepted refresh credential once.
// The update guards against replay and shares the row lock with revocation.
func RotateSession(ctx context.Context, userID, tenantID int, version int64, sessionKey, oldRefresh, access, newRefresh string, expiresAt time.Time) error {
	var id int
	return database.DB.QueryRowContext(ctx, `
		UPDATE sessions
		SET token_hash=$1, refresh_token_hash=$2, expires_at=$3, last_active_at=NOW()
		WHERE session_key=$4 AND user_id=$5 AND tenant_id=$6 AND account_version=$7
		  AND refresh_token_hash=$8 AND NOT revoked AND expires_at > NOW()
		  AND `+sessionAccountIsCurrent+`
		RETURNING id
	`, HashToken(access), HashToken(newRefresh), expiresAt, sessionKey, userID, tenantID, version, HashToken(oldRefresh)).Scan(&id)
}

func RevokeSessionByKey(ctx context.Context, sessionKey string, userID, tenantID int, refreshToken string) error {
	var refreshHash string
	if refreshToken != "" {
		refreshHash = HashToken(refreshToken)
	}
	_, err := database.DB.ExecContext(ctx, `
		UPDATE sessions SET revoked=true, refresh_token_hash=NULL
		WHERE session_key=$1 AND user_id=$2 AND tenant_id=$3
		  AND ($4='' OR refresh_token_hash=$4)
	`, sessionKey, userID, tenantID, refreshHash)
	return err
}

func SessionCanRefresh(ctx context.Context, sessionKey string, userID, tenantID int) (bool, error) {
	if sessionKey == "" {
		return false, nil
	}
	var refreshable bool
	err := database.DB.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM sessions
			WHERE session_key=$1 AND user_id=$2 AND tenant_id=$3
			  AND refresh_token_hash IS NOT NULL AND NOT revoked AND expires_at > NOW()
		)
	`, sessionKey, userID, tenantID).Scan(&refreshable)
	return refreshable, err
}

func TouchSession(tokenRaw string) {
	if _, err := database.DB.Exec(
		`UPDATE sessions SET last_active_at=NOW() WHERE token_hash=$1 AND NOT revoked`,
		HashToken(tokenRaw)); err != nil {
		slog.Warn("failed to touch session activity", "err", err)
	}
}

// RevokeSessionByHash marks the sessions row for this raw token as revoked
// and returns its hash/expiry so the caller can also blacklist it in Redis
// (the actual per-request enforcement point) — a DB-only revoke.true would
// leave the session's own JWT valid until it naturally expires.
func RevokeSessionByHash(tokenRaw string) (hash string, expiresAt time.Time) {
	hash = HashToken(tokenRaw)
	if err := database.DB.QueryRow(
		`UPDATE sessions SET revoked=true WHERE token_hash=$1 RETURNING expires_at`, hash).Scan(&expiresAt); err != nil {
		slog.Warn("failed to revoke session", "err", err)
	}
	return hash, expiresAt
}

// RevokeSessionByID marks a single session revoked by its DB id and returns
// its hash/expiry for the same reason as RevokeSessionByHash.
func RevokeSessionByID(id, tenantID int) (hash string, expiresAt time.Time, err error) {
	err = database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		scanErr := tx.QueryRow(
			`UPDATE sessions SET revoked=true, refresh_token_hash=NULL WHERE id=$1 AND tenant_id=$2 RETURNING token_hash, expires_at`,
			id, tenantID).Scan(&hash, &expiresAt)
		return scanErr
	})
	return hash, expiresAt, err
}

// RevokedSession is a revoked session's hash/expiry, returned by the bulk
// revoke functions below so callers can blacklist each one in Redis too —
// the DB row alone doesn't stop the session's live JWT from working.
type RevokedSession struct {
	Hash      string
	ExpiresAt time.Time
}

func scanRevokedSessions(rows *sql.Rows, err error) ([]RevokedSession, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RevokedSession
	for rows.Next() {
		var s RevokedSession
		if err := rows.Scan(&s.Hash, &s.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// RevokeSessionsByUsername revokes every active session for a user (used by
// UEBA/Insider Threat's force_logout) and returns each revoked session's
// hash/expiry so the caller can blacklist all of them in Redis too.
func RevokeSessionsByUsername(tenantID int, username string) ([]RevokedSession, error) {
	var out []RevokedSession
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		var scanErr error
		out, scanErr = scanRevokedSessions(tx.Query(
			`UPDATE sessions SET revoked=true, refresh_token_hash=NULL WHERE tenant_id=$1 AND username=$2 AND NOT revoked
			 RETURNING token_hash, expires_at`, tenantID, username))
		return scanErr
	})
	return out, err
}

const sessionAccountIsCurrent = `EXISTS (
	SELECT 1 FROM users u JOIN tenants t ON t.id=u.tenant_id
	WHERE u.id=sessions.user_id AND u.tenant_id=sessions.tenant_id
	  AND u.session_version=sessions.account_version AND u.is_active AND t.is_active
)`

func GetActiveSessions(tenantID, userID int) ([]models.Session, error) {
	var out []models.Session
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT id, tenant_id, user_id, username, COALESCE(ip_address,''), COALESCE(user_agent,''),
			       created_at, last_active_at, expires_at, revoked
			FROM sessions
			WHERE tenant_id=$1 AND user_id=$2 AND NOT revoked AND expires_at > NOW()
			  AND `+sessionAccountIsCurrent+`
			ORDER BY last_active_at DESC`, tenantID, userID)
		if err != nil {
			return err
		}
		defer rows.Close()

		out = []models.Session{}
		for rows.Next() {
			var s models.Session
			var uid sql.NullInt64
			rows.Scan(&s.ID, &s.TenantID, &uid, &s.Username, &s.IPAddress, &s.UserAgent, // #nosec G104 -- error is intentionally ignored at this call site
				&s.CreatedAt, &s.LastActiveAt, &s.ExpiresAt, &s.Revoked)
			if uid.Valid {
				id := int(uid.Int64)
				s.UserID = &id
			}
			out = append(out, s)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func GetAllActiveSessions(tenantID int) ([]models.Session, error) {
	var out []models.Session
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT id, tenant_id, user_id, username, COALESCE(ip_address,''), COALESCE(user_agent,''),
			       created_at, last_active_at, expires_at, revoked
			FROM sessions
			WHERE tenant_id=$1 AND NOT revoked AND expires_at > NOW()
			  AND `+sessionAccountIsCurrent+`
			ORDER BY last_active_at DESC
			LIMIT 200`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()

		out = []models.Session{}
		for rows.Next() {
			var s models.Session
			var uid sql.NullInt64
			rows.Scan(&s.ID, &s.TenantID, &uid, &s.Username, &s.IPAddress, &s.UserAgent, // #nosec G104 -- error is intentionally ignored at this call site
				&s.CreatedAt, &s.LastActiveAt, &s.ExpiresAt, &s.Revoked)
			if uid.Valid {
				id := int(uid.Int64)
				s.UserID = &id
			}
			out = append(out, s)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func PurgeExpiredSessions() {
	database.DB.Exec(`DELETE FROM sessions WHERE expires_at < NOW() - INTERVAL '7 days'`) // #nosec G104 -- error is intentionally ignored at this call site
}

func enforceConcurrentSessionLimit(ctx context.Context, tx *sql.Tx, tenantID, userID, maxSessions int) ([]RevokedSession, error) {
	return scanRevokedSessions(tx.QueryContext(ctx, `
			UPDATE sessions SET revoked=true, refresh_token_hash=NULL
			WHERE id IN (
				SELECT id FROM sessions
				WHERE tenant_id=$1 AND user_id=$2 AND NOT revoked AND expires_at > NOW()
				  AND `+sessionAccountIsCurrent+`
				ORDER BY last_active_at DESC, id DESC
				OFFSET $3
			)
			RETURNING token_hash, expires_at`, tenantID, userID, maxSessions))
}

func GetSecurityPolicy(tenantID int) (models.TenantSecurityPolicy, error) {
	var p models.TenantSecurityPolicy
	noRows := false
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		scanErr := tx.QueryRow(`
			SELECT tenant_id, session_timeout_mins, max_concurrent_sessions, mfa_required,
			       min_password_length, require_special_chars, require_numbers, password_expiry_days,
			       max_failed_logins, lockout_duration_mins, ip_allowlist, updated_at
			FROM tenant_security_policy WHERE tenant_id=$1`, tenantID).Scan(
			&p.TenantID, &p.SessionTimeoutMins, &p.MaxConcurrentSessions, &p.MFARequired,
			&p.MinPasswordLength, &p.RequireSpecialChars, &p.RequireNumbers, &p.PasswordExpiryDays,
			&p.MaxFailedLogins, &p.LockoutDurationMins, &p.IPAllowlist, &p.UpdatedAt)
		if scanErr == sql.ErrNoRows {
			noRows = true
			return nil
		}
		return scanErr
	})
	if noRows {
		// Default policy — matches tenant_security_policy's own column
		// DEFAULTs, so a tenant with no row yet behaves identically to one
		// that has an explicit row at the defaults.
		p = models.TenantSecurityPolicy{
			TenantID:              tenantID,
			SessionTimeoutMins:    480,
			MaxConcurrentSessions: 10,
			MFARequired:           false,
			MinPasswordLength:     8,
			RequireSpecialChars:   true,
			RequireNumbers:        true,
			PasswordExpiryDays:    0,
			MaxFailedLogins:       5,
			LockoutDurationMins:   30,
			IPAllowlist:           "",
			UpdatedAt:             time.Now(),
		}
		return p, nil
	}
	return p, err
}

func UpsertSecurityPolicy(p models.TenantSecurityPolicy) error {
	return database.WithTenantTx(context.Background(), p.TenantID, func(tx *sql.Tx) error {
		_, err := tx.Exec(`
			INSERT INTO tenant_security_policy (tenant_id, session_timeout_mins, max_concurrent_sessions, mfa_required,
				min_password_length, require_special_chars, require_numbers, password_expiry_days,
				max_failed_logins, lockout_duration_mins, ip_allowlist, updated_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,NOW())
			ON CONFLICT (tenant_id) DO UPDATE SET
				session_timeout_mins    = EXCLUDED.session_timeout_mins,
				max_concurrent_sessions = EXCLUDED.max_concurrent_sessions,
				mfa_required            = EXCLUDED.mfa_required,
				min_password_length     = EXCLUDED.min_password_length,
				require_special_chars   = EXCLUDED.require_special_chars,
				require_numbers        = EXCLUDED.require_numbers,
				password_expiry_days    = EXCLUDED.password_expiry_days,
				max_failed_logins       = EXCLUDED.max_failed_logins,
				lockout_duration_mins   = EXCLUDED.lockout_duration_mins,
				ip_allowlist            = EXCLUDED.ip_allowlist,
				updated_at              = NOW()`,
			p.TenantID, p.SessionTimeoutMins, p.MaxConcurrentSessions, p.MFARequired,
			p.MinPasswordLength, p.RequireSpecialChars, p.RequireNumbers, p.PasswordExpiryDays,
			p.MaxFailedLogins, p.LockoutDurationMins, p.IPAllowlist)
		return err
	})
}
