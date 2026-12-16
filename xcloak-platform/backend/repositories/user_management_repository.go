package repositories

import (
	"context"
	"database/sql"
	"errors"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

// ErrUserNotFound is returned by the tenant-scoped mutations below when no
// row matches id+tenantID — covers both a nonexistent id and a real id
// belonging to another tenant, so callers can't distinguish the two.
var ErrUserNotFound = errors.New("user not found")
var ErrLastAdministrator = errors.New("keep at least one active administrator who has accepted their invitation")
var ErrAdministratorChangeDenied = errors.New("only administrators can change an administrator's account")

// GetAllUsers returns all users belonging to tenantID (passwords excluded).
func GetAllUsers(tenantID int) ([]models.User, error) {

	rows, err := database.DB.Query(`
		SELECT id, username, email, role, tenant_id,
		       COALESCE(is_active, true), invitation_pending,
		       COALESCE(last_login, created_at),
		       COALESCE(created_at, now())
		FROM users
		WHERE tenant_id = $1
		ORDER BY id ASC
	`, tenantID)

	if err != nil {
		return nil, err
	}
	defer rows.Close()

	users := []models.User{}
	for rows.Next() {
		var u models.User
		if err := rows.Scan(&u.ID, &u.Username, &u.Email, &u.Role, &u.TenantID, &u.IsActive, &u.InvitationPending, &u.LastLogin, &u.CreatedAt); err != nil {
			return nil, err
		}
		users = append(users, u)
	}

	return users, rows.Err()
}

func UpdateUserRole(ctx context.Context, id int, role string, tenantID int) error {
	return changeTenantUser(ctx, id, tenantID, true, role != "admin", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE users SET role=$1 WHERE id=$2 AND tenant_id=$3`, role, id, tenantID)
		return err
	})
}

func SetUserActive(ctx context.Context, id int, active bool, tenantID int, canManageAdministrators bool) error {
	return changeTenantUser(ctx, id, tenantID, canManageAdministrators, !active, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE users SET is_active=$1 WHERE id=$2 AND tenant_id=$3`, active, id, tenantID)
		return err
	})
}

func SetUserActiveByUsername(ctx context.Context, username string, active bool, tenantID int, canManageAdministrators bool) error {
	var id int
	err := database.DB.QueryRowContext(ctx, `SELECT id FROM users WHERE tenant_id=$1 AND username=$2`, tenantID, username).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrUserNotFound
	}
	if err != nil {
		return err
	}
	return SetUserActive(ctx, id, active, tenantID, canManageAdministrators)
}

func DeleteUser(ctx context.Context, id int, tenantID int, canManageAdministrators bool) error {
	return changeTenantUser(ctx, id, tenantID, canManageAdministrators, true, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id=$1 AND tenant_id=$2`, id, tenantID)
		return err
	})
}

func changeTenantUser(ctx context.Context, id, tenantID int, canManageAdministrators, removesAdministrator bool, change func(*sql.Tx) error) error {
	return database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		// Serialize membership changes so concurrent actions cannot both remove
		// the other administrator they each counted as a replacement.
		var tenant int
		if err := tx.QueryRowContext(ctx, `SELECT id FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, tenantID).Scan(&tenant); err != nil {
			return err
		}
		var role string
		var active bool
		err := tx.QueryRowContext(ctx, `
			SELECT COALESCE(role, ''), COALESCE(is_active, false)
			FROM users WHERE id=$1 AND tenant_id=$2
		`, id, tenantID).Scan(&role, &active)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrUserNotFound
		}
		if err != nil {
			return err
		}
		if role == "admin" {
			if !canManageAdministrators {
				return ErrAdministratorChangeDenied
			}
			if active && removesAdministrator {
				var replacement bool
				// Older invitations share the password-reset columns. An account
				// with an outstanding link and no sign-in history cannot be
				// relied on as the replacement.
				err = tx.QueryRowContext(ctx, `
					SELECT EXISTS (
						SELECT 1 FROM users
						WHERE tenant_id=$1 AND id<>$2 AND role='admin'
						  AND is_active AND NOT invitation_pending
						  AND (last_login IS NOT NULL OR password_reset_token IS NULL)
					)
				`, tenantID, id).Scan(&replacement)
				if err != nil {
					return err
				}
				if !replacement {
					return ErrLastAdministrator
				}
			}
		}
		return change(tx)
	})
}
