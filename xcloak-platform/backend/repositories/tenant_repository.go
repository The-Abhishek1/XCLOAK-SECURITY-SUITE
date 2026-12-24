package repositories

import (
	"context"
	"database/sql"
	"errors"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

// ErrTenantNotFound is returned when a tenant id doesn't exist.
var ErrTenantNotFound = errors.New("tenant not found")

// CreateTenant inserts a new tenant. Relies on the existing UNIQUE(slug)
// constraint for duplicate rejection.
func CreateTenant(name, slug string) (*models.Tenant, error) {

	var t models.Tenant
	t.Name = name
	t.Slug = slug

	err := database.DB.QueryRow(`
		INSERT INTO tenants (name, slug)
		VALUES ($1, $2)
		RETURNING id, is_active, created_at
	`, name, slug).Scan(&t.ID, &t.IsActive, &t.CreatedAt)

	if err != nil {
		return nil, err
	}

	return &t, nil
}

// GetTenants returns every tenant — this IS the platform-level resource, so
// unlike every other GetX(tenantID)/GetAllX() pair in this codebase, there's
// no tenant-scoped variant: only a platform admin can reach this at all.
// Includes a user_count per tenant for the admin view.
func GetTenants() ([]models.Tenant, error) {

	rows, err := database.DB.Query(`
		SELECT t.id, t.workspace_id, t.name, t.slug, t.is_active, t.created_at,
		       (SELECT COUNT(*) FROM users u WHERE u.tenant_id = t.id) AS user_count
		FROM tenants t
		ORDER BY t.created_at DESC
	`)

	if err != nil {
		return nil, err
	}
	defer rows.Close()

	tenants := []models.Tenant{}
	for rows.Next() {
		var t models.Tenant
		if err := rows.Scan(&t.ID, &t.WorkspaceID, &t.Name, &t.Slug, &t.IsActive, &t.CreatedAt, &t.UserCount); err == nil {
			tenants = append(tenants, t)
		}
	}

	return tenants, nil
}

// GetTenantBySlug resolves a tenant from the slug a user types into the SSO
// login form — needed before we know the tenant_id, to look up its OIDC config.
func GetTenantBySlug(slug string) (*models.Tenant, error) {

	var t models.Tenant

	err := database.DB.QueryRow(`
		SELECT id, workspace_id, name, slug, is_active, created_at
		FROM tenants WHERE slug = $1
	`, slug).Scan(&t.ID, &t.WorkspaceID, &t.Name, &t.Slug, &t.IsActive, &t.CreatedAt)

	if err != nil {
		return nil, err
	}

	return &t, nil
}

// DeleteTenant removes a tenant row outright — only used to roll back a
// just-created tenant whose first-admin invite failed to send (see
// services.CreateTenant). Relies on the tenant having zero users/agents/etc.
// at this point (it was created moments ago in the same request), so there's
// nothing else referencing it yet.
func DeleteTenant(id int) error {
	_, err := database.DB.Exec(`DELETE FROM tenants WHERE id=$1`, id)
	return err
}

// SetTenantActive suspends/reactivates a tenant. Suspension is enforced at
// login (services.LoginUser) — already-issued JWTs for that tenant remain
// valid until they expire, same caveat as user deactivation.
func SetTenantActive(id int, active bool) error {
	tag, err := database.DB.Exec(`UPDATE tenants SET is_active=$1 WHERE id=$2`, active, id)
	if err != nil {
		return err
	}
	if n, _ := tag.RowsAffected(); n == 0 { // #nosec G104 -- error is intentionally ignored at this call site
		return ErrTenantNotFound
	}
	return nil
}

// GetTenantByID returns a single tenant by primary key.
func GetTenantByID(id int) (*models.Tenant, error) {
	var t models.Tenant
	err := database.DB.QueryRow(`
		SELECT id, workspace_id, name, slug, is_active, created_at FROM tenants WHERE id=$1
	`, id).Scan(&t.ID, &t.WorkspaceID, &t.Name, &t.Slug, &t.IsActive, &t.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// ── Tenant SMTP config ───────────────────────────────────────────────────────

// HasTenantSMTPRelay checks for a tenant relay without loading its credentials.
func HasTenantSMTPRelay(ctx context.Context, tenantID int) (bool, error) {
	var configured bool
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `
			SELECT COALESCE(c.host <> '', false)
			FROM tenants t LEFT JOIN tenant_smtp_configs c ON c.tenant_id=t.id
			WHERE t.id=$1 AND t.is_active
		`, tenantID).Scan(&configured)
	})
	return configured, err
}

func GetTenantSMTPConfig(ctx context.Context, tenantID int) (*models.TenantSMTPConfig, error) {
	var c models.TenantSMTPConfig
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `
			SELECT t.id, COALESCE(c.host,''), COALESCE(c.port,'587'), COALESCE(c.username,''),
			       COALESCE(c.password,''), COALESCE(c.from_addr,''), COALESCE(c.tls,true)
			FROM tenants t LEFT JOIN tenant_smtp_configs c ON c.tenant_id=t.id
			WHERE t.id=$1 AND t.is_active
		`, tenantID).Scan(&c.TenantID, &c.Host, &c.Port, &c.Username, &c.Password, &c.FromAddr, &c.TLS)
	})
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func UpsertTenantSMTPConfig(ctx context.Context, c models.TenantSMTPConfig) error {
	return database.WithTenantTx(ctx, c.TenantID, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO tenant_smtp_configs (tenant_id, host, port, username, password, from_addr, tls, updated_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,NOW())
			ON CONFLICT (tenant_id) DO UPDATE SET
				host=EXCLUDED.host, port=EXCLUDED.port,
				username=EXCLUDED.username,
				password=COALESCE(NULLIF(EXCLUDED.password,''),tenant_smtp_configs.password),
				from_addr=EXCLUDED.from_addr, tls=EXCLUDED.tls,
				updated_at=NOW()
		`, c.TenantID, c.Host, c.Port, c.Username, c.Password, c.FromAddr, c.TLS)
		return err
	})
}

// ── Tenant domain management ─────────────────────────────────────────────────

type TenantDomain struct {
	ID        int    `json:"id"`
	TenantID  int    `json:"tenant_id"`
	Domain    string `json:"domain"`
	CreatedAt string `json:"created_at"`
}

func GetTenantDomains(tenantID int) ([]TenantDomain, error) {
	out := []TenantDomain{}
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		rows, err := tx.Query(
			`SELECT id, tenant_id, domain, created_at FROM tenant_domains WHERE tenant_id=$1 ORDER BY domain`,
			tenantID,
		)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d TenantDomain
			if rows.Scan(&d.ID, &d.TenantID, &d.Domain, &d.CreatedAt) == nil {
				out = append(out, d)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func AddTenantDomain(tenantID int, domain string) error {
	return database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		_, err := tx.Exec(
			`INSERT INTO tenant_domains (tenant_id, domain) VALUES ($1, $2)`,
			tenantID, domain,
		)
		return err
	})
}

func DeleteTenantDomain(domainID, tenantID int) error {
	return database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		_, err := tx.Exec(
			`DELETE FROM tenant_domains WHERE id=$1 AND tenant_id=$2`,
			domainID, tenantID,
		)
		return err
	})
}

// GetTenantByDomain resolves a tenant from an email domain — used by the
// SSO discovery endpoint so users can enter their email instead of the slug.
func GetTenantByDomain(domain string) (*models.Tenant, error) {
	var t models.Tenant
	err := database.DB.QueryRow(`
		SELECT t.id, t.name, t.slug, t.is_active, t.created_at
		FROM tenants t
		JOIN tenant_domains td ON td.tenant_id = t.id
		WHERE td.domain = $1
	`, domain).Scan(&t.ID, &t.Name, &t.Slug, &t.IsActive, &t.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &t, nil
}
