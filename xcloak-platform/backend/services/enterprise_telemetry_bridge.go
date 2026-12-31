package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"xcloak-platform/database"
)

// Enterprise Telemetry Bridge
//
// Populates the 8 specialized enterprise module tables directly from Xcloak's
// real-time background detectors and enrolled agent telemetry so production
// deployments receive live detections without relying on demo seed data.

func lookupAgentHostname(tx *sql.Tx, tenantID, agentID int) string {
	if agentID <= 0 {
		return ""
	}
	var hostname string
	_ = tx.QueryRow(`SELECT COALESCE(hostname,'') FROM agents WHERE id=$1 AND tenant_id=$2`, agentID, tenantID).Scan(&hostname)
	return hostname
}

func RecordADAttackEvent(tenantID, agentID int, severity, attackType, technique, mitre, sourceUser, sourceIP, detail string) {
	_ = database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		host := lookupAgentHostname(tx, tenantID, agentID)
		_, _ = tx.Exec(`INSERT INTO ad_attacks (tenant_id, attack_type, severity, source_user, source_computer, source_ip, target, technique, description, mitre_technique, status)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'open')`,
			tenantID, attackType, severity, sourceUser, host, sourceIP, host, technique, detail, mitre)
		_, _ = tx.Exec(`INSERT INTO ad_events (tenant_id, event_type, severity, source_user, source_computer, source_ip, target, auth_type, description, event_id, status)
			VALUES ($1,$2,$3,$4,$5,$6,$7,'kerberos',$8,0,'open')`,
			tenantID, attackType, severity, sourceUser, host, sourceIP, host, detail)
		return nil
	})
}

func RecordDefenseEvasionEvent(tenantID, agentID int, severity, category, technique, mitre, userName, cmdline, detail string) {
	_ = database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		host := lookupAgentHostname(tx, tenantID, agentID)
		if host == "" {
			host = fmt.Sprintf("agent-%d", agentID)
		}
		_, _ = tx.Exec(`INSERT INTO de_events (tenant_id, hostname, category, technique, mitre_id, severity, status, description, process_name, cmdline, user_name)
			VALUES ($1,$2,$3,$4,$5,$6,'open',$7,'',$8,$9)`,
			tenantID, host, category, technique, mitre, severity, detail, cmdline, userName)
		if category == "control_tampering" || category == "log_evasion" {
			_, _ = tx.Exec(`INSERT INTO de_tamper (tenant_id, hostname, target, action, actor_pid, actor_name, severity, mitre_id, status)
				VALUES ($1,$2,$3,'tampered',0,$4,$5,$6,'open')`,
				tenantID, host, technique, userName, severity, mitre)
		}
		return nil
	})
}

// SyncDefenseControlsFromPosture reads real enrolled desktop agent posture
// (agents.desktop_posture JSONB) and syncs real control health into de_controls.
func SyncDefenseControlsFromPosture(tenantID int) {
	_ = database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT id, COALESCE(hostname,''), COALESCE(desktop_posture,'{}'::jsonb), COALESCE(desktop_posture_at, last_seen, NOW())
			FROM agents WHERE tenant_id=$1 AND desktop_posture IS NOT NULL AND desktop_posture <> '{}'::jsonb`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		type rowRec struct {
			id       int
			hostname string
			raw      []byte
			ts       time.Time
		}
		var recs []rowRec
		for rows.Next() {
			var r rowRec
			if rows.Scan(&r.id, &r.hostname, &r.raw, &r.ts) == nil {
				recs = append(recs, r)
			}
		}
		for _, r := range recs {
			var p map[string]any
			if json.Unmarshal(r.raw, &p) != nil {
				continue
			}
			upsertControl := func(ctrlName, ctrlType, status string, tampered bool) {
				res, err := tx.Exec(`UPDATE de_controls SET status=$4, tampered=$5, last_check=$6
					WHERE tenant_id=$1 AND hostname=$2 AND control_name=$3`,
					tenantID, r.hostname, ctrlName, status, tampered, r.ts)
				if err == nil {
					if n, _ := res.RowsAffected(); n > 0 {
						return
					}
				}
				_, _ = tx.Exec(`INSERT INTO de_controls (tenant_id, hostname, control_name, control_type, status, last_check, version, tampered)
					VALUES ($1,$2,$3,$4,$5,$6,'', $7)`,
					tenantID, r.hostname, ctrlName, ctrlType, status, r.ts, tampered)
			}
			if v, ok := p["firewall_enabled"].(bool); ok {
				st := "active"
				if !v {
					st = "disabled"
				}
				upsertControl("Host Firewall", "firewall", st, !v)
			}
			if v, ok := p["antivirus_running"].(bool); ok {
				st := "active"
				if !v {
					st = "disabled"
				}
				upsertControl("Endpoint Antivirus / EDR", "edr", st, !v)
			}
			if v, ok := p["disk_encrypted"].(bool); ok {
				st := "active"
				if !v {
					st = "disabled"
				}
				upsertControl("Disk Encryption", "encryption", st, false)
			}
			if v, ok := p["secure_boot"].(bool); ok {
				st := "active"
				if !v {
					st = "disabled"
				}
				upsertControl("Secure Boot", "boot_integrity", st, false)
			}
		}
		return nil
	})
}

func RecordProcessInjectionEvent(tenantID, agentID int, severity, rule, detail, mitre string) {
	_ = database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		host := lookupAgentHostname(tx, tenantID, agentID)
		if host == "" {
			host = fmt.Sprintf("agent-%d", agentID)
		}
		var injID int
		err := tx.QueryRow(`INSERT INTO pi_injections (tenant_id, src_pid, src_name, dst_pid, dst_name, technique, api_call, hostname, sha256, severity, status, mitre_technique)
			VALUES ($1,0,'detector',0,'', $2, '', $3, '', $4, 'open', $5) RETURNING id`,
			tenantID, rule, host, severity, mitre).Scan(&injID)
		if err == nil {
			_, _ = tx.Exec(`INSERT INTO pi_alerts (tenant_id, injection_id, title, description, technique, severity, mitre_technique, hostname, status)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'open')`,
				tenantID, injID, rule, detail, rule, severity, mitre, host)
		}
		return nil
	})
}

func RecordCloudThreatEvent(tenantID int, provider, threatType, resourceID, srcIP, srcUser, severity, mitre, detail string) {
	_ = database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		prov := strings.ToLower(strings.TrimSpace(provider))
		if prov == "" {
			prov = "aws"
		}
		_, _ = tx.Exec(`INSERT INTO cloud_threats (tenant_id, threat_type, provider, region, source_ip, source_user, resource_id, resource_type, severity, details, status, mitre_technique)
			VALUES ($1,$2,$3,'',$4,$5,$6,'cloud_api',$7,$8,'open',$9)`,
			tenantID, threatType, prov, srcIP, srcUser, resourceID, severity, detail, mitre)
		return nil
	})
}

func RecordEmailThreatEvent(tenantID int, severity, threatType, rule, detail string) {
	_ = database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		score := 65
		if severity == "critical" {
			score = 95
		} else if severity == "high" {
			score = 85
		}
		msgID := fmt.Sprintf("<det-%d@xcloak>", time.Now().UnixNano())
		_, _ = tx.Exec(`INSERT INTO email_messages
			(tenant_id, message_id, sender, recipient, subject, timestamp, status, has_attachment, attachment_count, url_count, threat_score, delivery_status, threat_type, direction, size_bytes, spf_result, dkim_result, dmarc_result, dmarc_policy)
			VALUES ($1,$2,'detected-log','tenant-mailbox',$3,NOW(),'quarantined',FALSE,0,0,$4,'quarantined',$5,'inbound',0,'none','none','none','none')`,
			tenantID, msgID, truncateLog(rule+": "+detail, 240), score, threatType)
		return nil
	})
}

func RecordContainerAlertEvent(tenantID int, alertType, severity, actor, srcIP, mitre, detail string) {
	_ = database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		_, _ = tx.Exec(`INSERT INTO k8s_runtime_alerts
			(tenant_id, cluster_id, namespace, pod_name, container_name, alert_type, severity, description, process, command, source_ip, mitre_technique, status)
			VALUES ($1,0,'default',$2,'',$3,$4,$5,$2,'',$6,$7,'open')`,
			tenantID, actor, alertType, severity, detail, srcIP, mitre)
		return nil
	})
}

func RecordSupplyChainEvent(tenantID int, secretType, filePath, severity, detail string) {
	_ = database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		_, _ = tx.Exec(`INSERT INTO sc_secrets (tenant_id, repo_id, secret_type, file_path, commit_hash, severity, status)
			VALUES ($1,0,$2,$3,'',$4,'open')`,
			tenantID, secretType, truncateLog(filePath+": "+detail, 240), severity)
		return nil
	})
}

func RecordOTAlertEvent(tenantID int, alertType, title, protocol, srcIP, severity, detail string) {
	_ = database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		_, _ = tx.Exec(`INSERT INTO ot_alerts (tenant_id, asset_id, alert_type, title, description, severity, protocol, src_ip, status)
			VALUES ($1,0,$2,$3,$4,$5,$6,$7,'open')`,
			tenantID, alertType, title, detail, severity, protocol, srcIP)
		return nil
	})
}
