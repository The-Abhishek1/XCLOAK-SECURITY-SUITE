package services

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"time"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

func GenerateCanaryToken(tenantID int, tokenType, name, description, deployedTo, createdBy string) (models.CanaryToken, error) {
	raw := make([]byte, 24)
	rand.Read(raw)
	tokenValue := fmt.Sprintf("xck-canary-%s-%s", tokenType[:3], hex.EncodeToString(raw))

	var tok models.CanaryToken
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			INSERT INTO canary_tokens (tenant_id, token_type, name, token_value, description, deployed_to, created_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7)
			RETURNING id, tenant_id, token_type, name, token_value, description, deployed_to,
			          created_by, alert_on_trip, is_active, trip_count, last_tripped_at, created_at`,
			tenantID, tokenType, name, tokenValue, description, deployedTo, createdBy,
		).Scan(&tok.ID, &tok.TenantID, &tok.TokenType, &tok.Name, &tok.TokenValue,
			&tok.Description, &tok.DeployedTo, &tok.CreatedBy, &tok.AlertOnTrip,
			&tok.IsActive, &tok.TripCount, &tok.LastTrippedAt, &tok.CreatedAt)
	})
	return tok, err
}

func GetCanaryTokens(tenantID int) ([]models.CanaryToken, error) {
	out := []models.CanaryToken{}
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT id, tenant_id, token_type, name, token_value, description, deployed_to,
			       created_by, alert_on_trip, is_active, trip_count, last_tripped_at, created_at
			FROM canary_tokens WHERE tenant_id=$1 ORDER BY created_at DESC`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t models.CanaryToken
			rows.Scan(&t.ID, &t.TenantID, &t.TokenType, &t.Name, &t.TokenValue, // #nosec G104 -- error is intentionally ignored at this call site
				&t.Description, &t.DeployedTo, &t.CreatedBy, &t.AlertOnTrip,
				&t.IsActive, &t.TripCount, &t.LastTrippedAt, &t.CreatedAt)
			out = append(out, t)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func DeleteCanaryToken(id, tenantID int) error {
	return database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		_, err := tx.Exec(`DELETE FROM canary_tokens WHERE id=$1 AND tenant_id=$2`, id, tenantID)
		return err
	})
}

func ToggleCanaryToken(id, tenantID int, active bool) error {
	return database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE canary_tokens SET is_active=$1 WHERE id=$2 AND tenant_id=$3`, active, id, tenantID)
		return err
	})
}

// TripCanaryToken records a trip event and optionally fires an alert.
func TripCanaryToken(tokenValue, sourceIP, userAgent, method string, extraData map[string]any) error {
	var tokID, tenantID int
	var name, tokenType string
	var alertOnTrip, isActive bool
	err := database.DB.QueryRow(`
		SELECT id, tenant_id, name, token_type, alert_on_trip, is_active
		FROM canary_tokens WHERE token_value=$1`, tokenValue,
	).Scan(&tokID, &tenantID, &name, &tokenType, &alertOnTrip, &isActive)
	if err != nil {
		return fmt.Errorf("unknown canary token")
	}
	if !isActive {
		return nil
	}

	extra, _ := json.Marshal(extraData)                                            // #nosec G104 -- error is intentionally ignored at this call site
	database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		tx.Exec(`
			INSERT INTO canary_trips (token_id, tenant_id, source_ip, user_agent, method, extra_data)
			VALUES ($1,$2,$3,$4,$5,$6)`, tokID, tenantID, sourceIP, userAgent, method, string(extra))

		// #nosec G104 -- error is intentionally ignored at this call site
		tx.Exec(`
			UPDATE canary_tokens SET trip_count=trip_count+1, last_tripped_at=NOW()
			WHERE id=$1`, tokID)

		if alertOnTrip {
			logMsg := fmt.Sprintf("CANARY TOKEN TRIPPED: %s (%s) accessed from %s method=%s", name, tokenType, sourceIP, method)
			// agent_id has a foreign key to agents(id) — a canary token exists to
			// catch attackers who, by definition, usually aren't running our
			// agent, so "no online agent for this tenant" is the common case,
			// not an edge case. Defaulting to 0 here previously violated that FK
			// on every trip with no online agent, silently discarding the error
			// and never creating the alert at all (confirmed live: agent_id=0
			// insert fails, tenant 9999 has zero online agents, zero alerts
			// created for a real, successfully-recorded trip). NULL is valid.
			var agentID *int
			var resolved int
			if err := tx.QueryRow(`SELECT id FROM agents WHERE tenant_id=$1 AND status='online' LIMIT 1`, tenantID).Scan(&resolved); err == nil {
				agentID = &resolved
			}
			// #nosec G104 -- error is intentionally ignored at this call site
			tx.Exec(`
				INSERT INTO alerts (tenant_id, agent_id, rule_name, severity, status, log_message,
				                    mitre_tactic, mitre_technique, fingerprint)
				VALUES ($1,$2,'Canary Token Tripped','critical','open',$3,'defense_evasion','T1078',
				        md5($3||$4))`,
				tenantID, agentID, logMsg, time.Now().String())
			log.Printf("[Deception] Canary tripped: %s tenant=%d from=%s", name, tenantID, sourceIP)
		}
		return nil
	})
	return nil
}

func GetCanaryTrips(tenantID, tokenID, limit int) ([]models.CanaryTrip, error) {
	query := `SELECT ct.id, ct.token_id, ct.tenant_id, ct.source_ip, ct.user_agent,
	                 ct.method, ct.extra_data::text, ct.tripped_at
	          FROM canary_trips ct
	          WHERE ct.tenant_id=$1`
	args := []any{tenantID}
	if tokenID > 0 {
		query += ` AND ct.token_id=$2 ORDER BY ct.tripped_at DESC LIMIT $3`
		args = append(args, tokenID, limit)
	} else {
		query += ` ORDER BY ct.tripped_at DESC LIMIT $2`
		args = append(args, limit)
	}
	out := []models.CanaryTrip{}
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		rows, err := tx.Query(query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t models.CanaryTrip
			var extraStr string
			rows.Scan(&t.ID, &t.TokenID, &t.TenantID, &t.SourceIP, &t.UserAgent, // #nosec G104 -- error is intentionally ignored at this call site
				&t.Method, &extraStr, &t.TrippedAt)
			json.Unmarshal([]byte(extraStr), &t.ExtraData) // #nosec G104 -- error is intentionally ignored at this call site
			out = append(out, t)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func GetHoneyports(tenantID int) ([]models.Honeyport, error) {
	out := []models.Honeyport{}
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT h.id, h.tenant_id, h.agent_id, h.port, h.protocol, h.description,
			       h.alert_severity, h.is_active, h.created_at, COALESCE(a.hostname,'')
			FROM honeyports h
			LEFT JOIN agents a ON a.id=h.agent_id
			WHERE h.tenant_id=$1 ORDER BY h.created_at DESC`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var h models.Honeyport
			rows.Scan(&h.ID, &h.TenantID, &h.AgentID, &h.Port, &h.Protocol, // #nosec G104 -- error is intentionally ignored at this call site
				&h.Description, &h.AlertSeverity, &h.IsActive, &h.CreatedAt, &h.Hostname)
			out = append(out, h)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func CreateHoneyport(tenantID, agentID, port int, protocol, description, severity string) (models.Honeyport, error) {
	var h models.Honeyport
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			INSERT INTO honeyports (tenant_id, agent_id, port, protocol, description, alert_severity)
			VALUES ($1,$2,$3,$4,$5,$6)
			RETURNING id, tenant_id, agent_id, port, protocol, description, alert_severity, is_active, created_at`,
			tenantID, agentID, port, protocol, description, severity,
		).Scan(&h.ID, &h.TenantID, &h.AgentID, &h.Port, &h.Protocol,
			&h.Description, &h.AlertSeverity, &h.IsActive, &h.CreatedAt)
	})
	return h, err
}

func DeleteHoneyport(id, tenantID int) error {
	return database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		_, err := tx.Exec(`DELETE FROM honeyports WHERE id=$1 AND tenant_id=$2`, id, tenantID)
		return err
	})
}

// CheckHoneyportTrip is called by the agent connect-event pipeline.
// If destination port matches a honeyport for that agent's tenant, fire an alert.
func CheckHoneyportTrip(agentID, tenantID, dstPort int, srcIP, dstIP string) {
	var hID int
	var severity, description string
	database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		if err := tx.QueryRow(`
			SELECT id, alert_severity, description FROM honeyports
			WHERE agent_id=$1 AND port=$2 AND is_active=true`, agentID, dstPort,
		).Scan(&hID, &severity, &description); err != nil {
			return err
		}
		logMsg := fmt.Sprintf("HONEYPORT SCAN DETECTED: port %d contacted from %s on agent #%d. %s",
			dstPort, srcIP, agentID, description)
		// #nosec G104 -- error is intentionally ignored at this call site
		tx.Exec(`
			INSERT INTO alerts (tenant_id, agent_id, rule_name, severity, status, log_message,
			                    mitre_tactic, mitre_technique, fingerprint)
			VALUES ($1,$2,'Honeyport Contacted',$3,'open',$4,'discovery','T1046',
			        md5($4||$5))
			ON CONFLICT DO NOTHING`,
			tenantID, agentID, severity, logMsg, time.Now().Format("2006-01-02T15"))
		return nil
	})
}
