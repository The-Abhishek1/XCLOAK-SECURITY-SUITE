package repositories

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

type IOCPage struct {
	Data  []models.IOC `json:"data"`
	Total int          `json:"total"`
	Page  int          `json:"page"`
	Limit int          `json:"limit"`
}

const iocSelectCols = `id, indicator, type, severity, description, enabled, tenant_id, created_at,
	COALESCE(hit_count,0), last_seen, expires_at`

func GetIOCsPaged(tenantID, page, limit int, search, iocType string) (IOCPage, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if page < 1 {
		page = 1
	}
	offset := (page - 1) * limit

	where := "WHERE tenant_id = $1"
	args := []interface{}{tenantID}
	i := 2

	if iocType != "" && iocType != "all" {
		where += fmt.Sprintf(" AND type = $%d", i)
		args = append(args, iocType)
		i++
	}
	if search != "" {
		where += fmt.Sprintf(" AND (indicator ILIKE $%d OR description ILIKE $%d)", i, i)
		args = append(args, "%"+strings.TrimSpace(search)+"%")
		i++
	}

	var total int
	var rows []models.IOC
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		if err := tx.QueryRow(`SELECT COUNT(*) FROM iocs `+where, args...).Scan(&total); err != nil {
			return err
		}
		r, err := queryIOCsTx(tx, fmt.Sprintf(`
			SELECT %s FROM iocs %s
			ORDER BY hit_count DESC, id DESC
			LIMIT $%d OFFSET $%d
		`, iocSelectCols, where, i, i+1), append(args, limit, offset)...)
		rows = r
		return err
	})
	if err != nil {
		return IOCPage{}, err
	}

	return IOCPage{Data: rows, Total: total, Page: page, Limit: limit}, nil
}

// ErrIOCNotFound is returned by tenant-scoped mutations below when no row
// matches id+tenantID — covers both a nonexistent id and a real id
// belonging to another tenant.
var ErrIOCNotFound = errors.New("ioc not found")

func CreateIOC(
	ioc models.IOC,
	tenantID int,
) error {

	if IOCExists(
		ioc.Indicator,
		ioc.Type,
		tenantID,
	) {

		return nil
	}

	return database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		_, err := tx.Exec(`
			INSERT INTO iocs
			(indicator, type, severity, description, enabled, tenant_id, expires_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7)
		`,
			ioc.Indicator,
			ioc.Type,
			ioc.Severity,
			ioc.Description,
			ioc.Enabled,
			tenantID,
			ioc.ExpiresAt,
		)
		return err
	})
}

// GetIOCs returns IOCs belonging to tenantID only. Use this from
// user-facing API paths that have a real tenant context from the request.
func GetIOCs(tenantID int) ([]models.IOC, error) {
	return queryIOCs(tenantID, fmt.Sprintf(`
		SELECT %s FROM iocs
		WHERE tenant_id = $1
		ORDER BY hit_count DESC, id DESC
	`, iocSelectCols), tenantID)
}

// GetAllIOCs returns every IOC across every tenant. For internal background
// jobs (compliance summary/scoring) with no per-request tenant context —
// not for user-facing API responses, which must use GetIOCs(tenantID).
// Iterates tenants explicitly (RLS rejects a genuinely unscoped read).
func GetAllIOCs() ([]models.IOC, error) {
	tenantIDs, err := database.AllActiveTenantIDs()
	if err != nil {
		return nil, err
	}
	var all []models.IOC
	for _, tid := range tenantIDs {
		iocs, err := queryIOCs(tid, fmt.Sprintf(`
			SELECT %s FROM iocs WHERE tenant_id = $1 ORDER BY id DESC
		`, iocSelectCols), tid)
		if err != nil {
			continue
		}
		all = append(all, iocs...)
	}
	return all, nil
}

// GetEnabledIOCsForAgent returns enabled IOCs for the tenant that owns
// agentID — used by the connection/file-hash matching engines, which only
// have an agent_id to work from (no per-request tenant context).
func GetEnabledIOCsForAgent(agentID int) ([]models.IOC, error) {
	var tenantID int
	if err := database.DB.QueryRow(`SELECT resolve_agent_tenant($1)`, agentID).Scan(&tenantID); err != nil {
		return nil, err
	}
	return queryIOCs(tenantID, fmt.Sprintf(`
		SELECT %s FROM iocs
		WHERE enabled = true AND tenant_id = $1
	`, iocSelectCols), tenantID)
}

func queryIOCs(tenantID int, query string, args ...interface{}) ([]models.IOC, error) {
	var iocs []models.IOC
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		r, err := queryIOCsTx(tx, query, args...)
		iocs = r
		return err
	})
	return iocs, err
}

func queryIOCsTx(tx *sql.Tx, query string, args ...interface{}) ([]models.IOC, error) {
	rows, err := tx.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	iocs := []models.IOC{}
	for rows.Next() {
		var ioc models.IOC
		if err := rows.Scan(
			&ioc.ID,
			&ioc.Indicator,
			&ioc.Type,
			&ioc.Severity,
			&ioc.Description,
			&ioc.Enabled,
			&ioc.TenantID,
			&ioc.CreatedAt,
			&ioc.HitCount,
			&ioc.LastSeen,
			&ioc.ExpiresAt,
		); err != nil {
			continue
		}
		iocs = append(iocs, ioc)
	}
	return iocs, nil
}

// RecordIOCHit increments hit_count and stamps last_seen for an IOC.
// Called by the match engines on every confirmed hit. Fire-and-forget safe —
// a failed update does not suppress the alert that triggered it. Resolves
// the IOC's own tenant via resolve_ioc_tenant() since callers only have the
// IOC's id at this point, not its tenant.
func RecordIOCHit(iocID int) {
	var tid int
	if err := database.DB.QueryRow(`SELECT resolve_ioc_tenant($1)`, iocID).Scan(&tid); err != nil {
		return
	}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		_, err := tx.Exec(`
			UPDATE iocs
			SET hit_count = hit_count + 1,
			    last_seen  = NOW()
			WHERE id = $1
		`, iocID)
		return err
	})
}

// ExpireStaleIOCs auto-disables IOCs that have exceeded their expiry date OR
// have never fired and are older than staleDays. Returns the count disabled.
// Iterates tenants explicitly (background job, no per-request tenant).
func ExpireStaleIOCs(staleDays int) (int64, error) {
	if staleDays <= 0 {
		staleDays = 90
	}
	tenantIDs, err := database.AllActiveTenantIDs()
	if err != nil {
		return 0, err
	}
	var total int64
	for _, tid := range tenantIDs {
		database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
			tag, err := tx.Exec(`
				UPDATE iocs SET enabled = false
				WHERE enabled = true AND tenant_id = $2
				  AND (
				    (expires_at IS NOT NULL AND expires_at <= NOW())
				    OR
				    (hit_count = 0 AND created_at < NOW() - ($1 || ' days')::INTERVAL)
				  )
			`, staleDays, tid)
			if err != nil {
				return err
			}
			n, _ := tag.RowsAffected() // #nosec G104 -- error is intentionally ignored at this call site
			total += n
			return nil
		})
	}
	return total, nil
}

// GetIOCByID fetches a single IOC, scoped to tenantID — a request for
// another tenant's IOC gets the same "not found" as a nonexistent one.
func GetIOCByID(
	id string,
	tenantID int,
) (*models.IOC, error) {

	var ioc models.IOC

	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		return tx.QueryRow(fmt.Sprintf(`
			SELECT %s FROM iocs WHERE id = $1 AND tenant_id = $2
		`, iocSelectCols), id, tenantID,
		).Scan(
			&ioc.ID,
			&ioc.Indicator,
			&ioc.Type,
			&ioc.Severity,
			&ioc.Description,
			&ioc.Enabled,
			&ioc.TenantID,
			&ioc.CreatedAt,
			&ioc.HitCount,
			&ioc.LastSeen,
			&ioc.ExpiresAt,
		)
	})

	if err != nil {
		return nil, err
	}

	return &ioc, nil
}

func UpdateIOC(
	id string,
	ioc models.IOC,
	tenantID int,
) error {

	return database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		tag, err := tx.Exec(`
			UPDATE iocs
			SET
				indicator = $1,
				type = $2,
				severity = $3,
				description = $4,
				enabled = $5,
				expires_at = $6
			WHERE id = $7 AND tenant_id = $8
		`,
			ioc.Indicator,
			ioc.Type,
			ioc.Severity,
			ioc.Description,
			ioc.Enabled,
			ioc.ExpiresAt,
			id,
			tenantID,
		)
		if err != nil {
			return err
		}
		if n, _ := tag.RowsAffected(); n == 0 { // #nosec G104 -- error is intentionally ignored at this call site
			return ErrIOCNotFound
		}
		return nil
	})
}

func DeleteIOC(
	id string,
	tenantID int,
) error {

	return database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		tag, err := tx.Exec(`
			DELETE FROM iocs
			WHERE id = $1 AND tenant_id = $2
		`,
			id,
			tenantID,
		)
		if err != nil {
			return err
		}
		if n, _ := tag.RowsAffected(); n == 0 { // #nosec G104 -- error is intentionally ignored at this call site
			return ErrIOCNotFound
		}
		return nil
	})
}

func EnableIOC(
	id string,
	tenantID int,
) error {

	return database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		tag, err := tx.Exec(`
			UPDATE iocs
			SET enabled = true
			WHERE id = $1 AND tenant_id = $2
		`,
			id,
			tenantID,
		)
		if err != nil {
			return err
		}
		if n, _ := tag.RowsAffected(); n == 0 { // #nosec G104 -- error is intentionally ignored at this call site
			return ErrIOCNotFound
		}
		return nil
	})
}

func DisableIOC(
	id string,
	tenantID int,
) error {

	return database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		tag, err := tx.Exec(`
			UPDATE iocs
			SET enabled = false
			WHERE id = $1 AND tenant_id = $2
		`,
			id,
			tenantID,
		)
		if err != nil {
			return err
		}
		if n, _ := tag.RowsAffected(); n == 0 { // #nosec G104 -- error is intentionally ignored at this call site
			return ErrIOCNotFound
		}
		return nil
	})
}

// IOCExists checks for a duplicate within tenantID only — the same
// indicator can exist independently in multiple tenants.
func IOCExists(
	indicator string,
	iocType string,
	tenantID int,
) bool {

	var count int

	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			SELECT COUNT(*)
			FROM iocs
			WHERE
				indicator = $1
				AND type = $2
				AND tenant_id = $3
		`,
			indicator,
			iocType,
			tenantID,
		).Scan(&count)
	})

	if err != nil {
		return false
	}

	return count > 0
}
