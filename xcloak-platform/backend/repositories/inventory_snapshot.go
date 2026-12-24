package repositories

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

var ErrInventorySnapshotChanged = errors.New("inventory snapshot changed")

type InventorySnapshotQuery struct {
	Search       string
	Page         int
	Limit        int
	Snapshot     string
	MetadataOnly bool
}

// These SQL fragments are fixed repository constants, never request parameters.
type inventorySnapshotSource struct {
	table   string
	columns string
	search  string
	receipt string
	details string
}

// A single database statement returns the receipt, full counts, and one page.
// A token identifies the row set so replacements invalidate subsequent pages.
func readInventorySnapshot[T any](ctx context.Context, agentID, tenantID int, query InventorySnapshotQuery, source inventorySnapshotSource) (models.InventorySnapshotPage, []T, error) {
	page := models.InventorySnapshotPage{Page: query.Page, Limit: query.Limit}
	if source.details == "" {
		source.details = "NULL::jsonb"
	}
	var rows []T
	offset := int64(query.Page-1) * int64(query.Limit)
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var raw, details []byte
		// #nosec G202 -- SQL concatenation uses internal clause builders; user values stay parameterized
		err := tx.QueryRowContext(ctx, `
			WITH receipt AS (
			    SELECT a.id, `+source.receipt+` AS received_at, `+source.details+` AS source_details,
			           summary.total, summary.matched, summary.last_id
			    FROM agents a
			    CROSS JOIN LATERAL (
			        SELECT COUNT(*) AS total, COUNT(*) FILTER (WHERE `+source.search+`) AS matched,
			               MAX(collected_at) AT TIME ZONE 'UTC' AS last_row, MAX(id) AS last_id
			        FROM `+source.table+` WHERE agent_id=a.id AND tenant_id=a.tenant_id
			    ) summary
			    WHERE a.id=$1 AND a.tenant_id=$2
			), identified AS (
			    SELECT *, concat($8::text, ':', id, ':', $7::boolean, ':',
			                     COALESCE((EXTRACT(EPOCH FROM received_at)*1000000)::bigint, 0),
			                     ':', COALESCE(last_id, 0), ':', total) AS snapshot
			    FROM receipt
			)
			SELECT received_at, total, matched, snapshot, source_details,
			       CASE WHEN $6::text = '' OR snapshot = $6 THEN
			           COALESCE((SELECT jsonb_agg(to_jsonb(listed) ORDER BY listed.id DESC, listed.collected_at DESC) FROM (
			               SELECT `+source.columns+`
			               FROM `+source.table+` WHERE agent_id=$1 AND tenant_id=$2 AND `+source.search+`
			               ORDER BY id DESC, collected_at DESC LIMIT $4 OFFSET $5
			           ) listed), '[]'::jsonb)
			       END
			FROM identified
		`, agentID, tenantID, query.Search, query.Limit, offset, query.Snapshot, query.MetadataOnly, source.table).
			Scan(&page.ReceivedAt, &page.Total, &page.Matched, &page.Snapshot, &details, &raw)
		if err != nil {
			return err
		}
		if query.Snapshot != "" && page.Snapshot != query.Snapshot {
			return ErrInventorySnapshotChanged
		}
		page.SourceDetails = details
		return json.Unmarshal(raw, &rows)
	})
	return page, rows, err
}
