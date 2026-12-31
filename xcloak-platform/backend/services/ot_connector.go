package services

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"xcloak-platform/database"
)

// OTSensorConfig holds read-only OT/ICS device probe settings.
// Encrypted with AES-256-GCM before storage in ot_sensors.credentials_enc.
type OTSensorConfig struct {
	TargetHost string `json:"target_host,omitempty"`
	TargetPort int    `json:"target_port,omitempty"`
	UnitID     byte   `json:"unit_id,omitempty"`
	TimeoutSec int    `json:"timeout_sec,omitempty"`
}

// OTProbeResult summarizes a safe read-only OT/ICS connectivity / identification probe.
type OTProbeResult struct {
	Connected bool   `json:"connected"`
	Protocol  string `json:"protocol"`
	Target    string `json:"target"`
	LatencyMS int64  `json:"latency_ms"`
	Vendor    string `json:"vendor,omitempty"`
	Product   string `json:"product,omitempty"`
	Firmware  string `json:"firmware,omitempty"`
	Message   string `json:"message"`
}

// OTSyncSummary summarizes a live read-only OT/ICS sensor sync.
type OTSyncSummary struct {
	SensorID         int    `json:"sensor_id"`
	Protocol         string `json:"protocol"`
	AssetsUpdated    int    `json:"assets_updated"`
	TrafficLogged    int    `json:"traffic_logged"`
	BaselinesLearned int    `json:"baselines_learned"`
	LatencyMS        int64  `json:"latency_ms"`
	Message          string `json:"message"`
	SyncedAt         string `json:"synced_at"`
}

// ── AES-256-GCM Encryption & Push Token Helpers ───────────────────────────────

func otCredKey() []byte {
	secret := os.Getenv("ENCRYPTION_KEY")
	if secret == "" {
		secret = os.Getenv("JWT_SECRET")
	}
	if secret == "" {
		secret = "xcloak-ot-cred-dev-fallback-key"
	}
	h := sha256.Sum256([]byte("xcloak:ot_creds:v1:" + secret))
	return h[:]
}

// EncryptOTConfig encrypts OT sensor probe configuration using AES-256-GCM.
func EncryptOTConfig(cfg OTSensorConfig) (string, error) {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(otCredKey())
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nonce, nonce, raw, nil)
	return "v1:" + base64.StdEncoding.EncodeToString(ct), nil
}

// DecryptOTConfig decrypts AES-256-GCM encrypted OT sensor probe configuration.
func DecryptOTConfig(enc string) (OTSensorConfig, error) {
	var cfg OTSensorConfig
	if strings.TrimSpace(enc) == "" {
		return cfg, nil
	}
	b64 := strings.TrimPrefix(strings.TrimSpace(enc), "v1:")
	data, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return cfg, err
	}
	block, err := aes.NewCipher(otCredKey())
	if err != nil {
		return cfg, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return cfg, err
	}
	if len(data) < gcm.NonceSize() {
		return cfg, fmt.Errorf("ciphertext too short")
	}
	pt, err := gcm.Open(nil, data[:gcm.NonceSize()], data[gcm.NonceSize():], nil)
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(pt, &cfg); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// GenerateOTIngestToken generates a cryptographically random per-sensor X-OT-Token.
func GenerateOTIngestToken() (token, hash, prefix string, err error) {
	b := make([]byte, 24)
	if _, err = rand.Read(b); err != nil {
		return "", "", "", err
	}
	token = "xclk_ot_" + hex.EncodeToString(b)
	hash = HashOTIngestToken(token)
	prefix = token[:14]
	return token, hash, prefix, nil
}

// HashOTIngestToken hashes an X-OT-Token using SHA-256.
func HashOTIngestToken(token string) string {
	h := sha256.Sum256([]byte(strings.TrimSpace(token)))
	return hex.EncodeToString(h[:])
}

// DefaultOTPort returns the standard IANA port for an industrial protocol.
func DefaultOTPort(sensorType string) int {
	switch strings.ToLower(strings.TrimSpace(sensorType)) {
	case "modbus_tcp", "modbus":
		return 502
	case "opc_ua", "opcua":
		return 4840
	case "dnp3":
		return 20000
	case "s7", "s7comm":
		return 102
	case "bacnet":
		return 47808
	case "iec104":
		return 2404
	default:
		return 502
	}
}

// NormalizeOTProtocolLabel maps sensor_type or raw protocol strings to canonical UI names.
func NormalizeOTProtocolLabel(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "modbus_tcp", "modbus/tcp", "modbus tcp", "modbus":
		return "Modbus TCP"
	case "opc_ua", "opc-ua", "opc ua", "opcua":
		return "OPC UA"
	case "dnp3":
		return "DNP3"
	case "s7", "s7comm", "s7comm (siemens)":
		return "S7"
	case "bacnet":
		return "BACnet"
	case "iec104", "iec-104", "iec 60870-5-104":
		return "IEC 60870-5-104"
	case "ethernet/ip", "ethernet_ip":
		return "EtherNet/IP"
	default:
		if strings.TrimSpace(raw) == "" {
			return "Modbus TCP"
		}
		return strings.TrimSpace(raw)
	}
}

// IsPublicIP returns true only for routable public IP addresses (not RFC1918, loopback, link-local, or ULA).
func IsPublicIP(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	return true
}

// ── Safe Read-Only OT/ICS Device Probe (Zero Write Commands Ever) ─────────────

// ProbeOTSensor executes a strictly read-only connectivity and identification check.
// For Modbus TCP it issues FC 0x2B/0x0E (Read Device Identification — read-only diagnostic).
// For OPC UA, DNP3, S7, IEC-104, and BACnet it performs a non-intrusive TCP reachability check.
func ProbeOTSensor(ctx context.Context, sensorType string, cfg OTSensorConfig) (*OTProbeResult, error) {
	host := strings.TrimSpace(cfg.TargetHost)
	if host == "" {
		return nil, fmt.Errorf("target_host is required for active read-only probe")
	}
	port := cfg.TargetPort
	if port <= 0 || port > 65535 {
		port = DefaultOTPort(sensorType)
	}
	timeout := time.Duration(cfg.TimeoutSec) * time.Second
	if timeout <= 0 || timeout > 15*time.Second {
		timeout = 5 * time.Second
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	proto := NormalizeOTProtocolLabel(sensorType)

	start := time.Now()
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return &OTProbeResult{
			Connected: false, Protocol: proto, Target: addr,
			Message: fmt.Sprintf("Failed to reach %s (%s): %v", addr, proto, err),
		}, err
	}
	defer conn.Close()
	latency := time.Since(start).Milliseconds()

	res := &OTProbeResult{
		Connected: true,
		Protocol:  proto,
		Target:    addr,
		LatencyMS: latency,
		Message:   fmt.Sprintf("Read-only TCP probe to %s (%s) succeeded in %dms", addr, proto, latency),
	}

	if strings.EqualFold(proto, "Modbus TCP") {
		unitID := cfg.UnitID
		if unitID == 0 {
			unitID = 1
		}
		_ = conn.SetDeadline(time.Now().Add(timeout))
		vendor, product, firmware := probeModbusDeviceID(conn, unitID)
		if vendor != "" || product != "" || firmware != "" {
			res.Vendor = vendor
			res.Product = product
			res.Firmware = firmware
			res.Message = fmt.Sprintf("Modbus TCP Read Device Identification succeeded (%s %s %s, %dms)",
				strings.TrimSpace(vendor), strings.TrimSpace(product), strings.TrimSpace(firmware), latency)
		}
	}

	return res, nil
}

// probeModbusDeviceID sends a standard read-only Modbus FC 43 (0x2B) / MEI 0x0E
// Read Device Identification (Basic Device ID, Object 0x00) request and parses
// Object 0x00 (VendorName), 0x01 (ProductCode), and 0x02 (MajorMinorRevision).
func probeModbusDeviceID(conn net.Conn, unitID byte) (vendor, product, firmware string) {
	// MBAP Header (7 bytes): TxID=0x0001, ProtoID=0x0000, Length=5, UnitID
	// PDU (4 bytes): FC=0x2B, MEI=0x0E, ReadDevIDCode=0x01 (Basic), ObjectID=0x00
	req := []byte{0x00, 0x01, 0x00, 0x00, 0x00, 0x05, unitID, 0x2B, 0x0E, 0x01, 0x00}
	if _, err := conn.Write(req); err != nil {
		return "", "", ""
	}
	hdr := make([]byte, 7)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return "", "", ""
	}
	mbapLen := int(binary.BigEndian.Uint16(hdr[4:6]))
	if mbapLen < 2 || mbapLen > 256 {
		return "", "", ""
	}
	// mbapLen includes the 1-byte UnitID already read in hdr[6]
	pdu := make([]byte, mbapLen-1)
	if _, err := io.ReadFull(conn, pdu); err != nil {
		return "", "", ""
	}
	// Expect FC=0x2B, MEI=0x0E, ReadDevID, Conformity, MoreFollows, NextObj, NumObjects
	if len(pdu) < 7 || pdu[0] != 0x2B || pdu[1] != 0x0E {
		return "", "", ""
	}
	numObjects := int(pdu[6])
	pos := 7
	for i := 0; i < numObjects && pos+2 <= len(pdu); i++ {
		objID := pdu[pos]
		objLen := int(pdu[pos+1])
		pos += 2
		if pos+objLen > len(pdu) {
			break
		}
		val := strings.TrimSpace(string(pdu[pos : pos+objLen]))
		pos += objLen
		switch objID {
		case 0x00:
			vendor = val
		case 0x01:
			product = val
		case 0x02:
			firmware = val
		}
	}
	return vendor, product, firmware
}

// SyncOTSensor runs a live read-only probe against a configured OT sensor/device,
// updates ot_assets reachability/metadata, records a read-only telemetry entry in ot_traffic,
// and refreshes learned ot_baselines inside a tenant RLS transaction.
func SyncOTSensor(ctx context.Context, tid, sensorID int) (*OTSyncSummary, error) {
	var name, site, zone, sensorType, mode, targetHost, encCfg string
	var targetPort, purdueLevel int
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT name, site, zone, sensor_type, connection_mode, target_host, target_port, purdue_level, credentials_enc
			FROM ot_sensors WHERE tenant_id=$1 AND id=$2`, tid, sensorID).
			Scan(&name, &site, &zone, &sensorType, &mode, &targetHost, &targetPort, &purdueLevel, &encCfg)
	})
	if err != nil {
		return nil, fmt.Errorf("sensor not found: %w", err)
	}
	if mode != "probe" {
		return nil, fmt.Errorf("sensor %q is configured in passive push-ingest mode; send telemetry via POST /api/ot/ingest/push with X-OT-Token", name)
	}
	cfg, err := DecryptOTConfig(encCfg)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt sensor config: %w", err)
	}
	if cfg.TargetHost == "" {
		cfg.TargetHost = targetHost
	}
	if cfg.TargetPort <= 0 {
		cfg.TargetPort = targetPort
	}

	probe, err := ProbeOTSensor(ctx, sensorType, cfg)
	if err != nil {
		_ = database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
			_, _ = tx.Exec(`UPDATE ot_sensors SET status='error', last_error=$1 WHERE tenant_id=$2 AND id=$3`, err.Error(), tid, sensorID)
			_, _ = tx.Exec(`UPDATE ot_assets SET is_online=FALSE WHERE tenant_id=$1 AND sensor_id=$2`, tid, sensorID)
			return nil
		})
		return nil, err
	}

	summary := &OTSyncSummary{
		SensorID:  sensorID,
		Protocol:  probe.Protocol,
		LatencyMS: probe.LatencyMS,
		Message:   probe.Message,
		SyncedAt:  time.Now().UTC().Format(time.RFC3339),
	}

	err = database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE ot_sensors SET status='connected', last_sync=NOW(), last_error='' WHERE tenant_id=$1 AND id=$2`, tid, sensorID); err != nil {
			return err
		}

		// Upsert discovered PLC/RTU/gateway asset from read-only probe
		assetType := "plc"
		if strings.EqualFold(sensorType, "opc_ua") {
			assetType = "opc_server"
		} else if strings.EqualFold(sensorType, "dnp3") {
			assetType = "rtu"
		}
		exposed := IsPublicIP(cfg.TargetHost)
		risk := 20
		if exposed {
			risk = 85
		}
		var existingAssetID int
		qerr := tx.QueryRow(`SELECT id FROM ot_assets WHERE tenant_id=$1 AND (sensor_id=$2 OR ip=$3) LIMIT 1`, tid, sensorID, cfg.TargetHost).Scan(&existingAssetID)
		if qerr == nil && existingAssetID > 0 {
			if _, err := tx.Exec(`UPDATE ot_assets
				SET is_online=TRUE, last_seen=NOW(), sensor_id=$1, internet_exposed=$2,
					vendor=CASE WHEN $3<>'' THEN $3 ELSE vendor END,
					model=CASE WHEN $4<>'' THEN $4 ELSE model END,
					firmware=CASE WHEN $5<>'' THEN $5 ELSE firmware END
				WHERE tenant_id=$6 AND id=$7`,
				sensorID, exposed, probe.Vendor, probe.Product, probe.Firmware, tid, existingAssetID); err != nil {
				return err
			}
		} else {
			if _, err := tx.Exec(`INSERT INTO ot_assets
				(tenant_id, sensor_id, name, asset_type, vendor, model, firmware, ip, zone, site, purdue_level, criticality, risk_score, internet_exposed, is_online, uptime_hours, last_seen)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'high',$12,$13,TRUE,1,NOW())`,
				tid, sensorID, name, assetType, probe.Vendor, probe.Product, probe.Firmware,
				cfg.TargetHost, zone, site, purdueLevel, risk, exposed); err != nil {
				return err
			}
		}
		summary.AssetsUpdated = 1

		// Record authorized read-only diagnostic frame in ot_traffic
		fc := "TCP-PROBE"
		op := "Read Device Status"
		if probe.Protocol == "Modbus TCP" {
			fc = "FC43"
			op = "Read Device Identification"
		}
		if _, err := tx.Exec(`INSERT INTO ot_traffic
			(tenant_id, src_ip, dst_ip, protocol, function_code, operation, register_addr, value, is_authorized, severity)
			VALUES ($1,'xcloak-collector',$2,$3,$4,$5,'', $6, TRUE, 'info')`,
			tid, cfg.TargetHost, probe.Protocol, fc, op, fmt.Sprintf("latency=%dms", probe.LatencyMS)); err != nil {
			return err
		}
		summary.TrafficLogged = 1

		// Ensure zone exists if named
		if strings.TrimSpace(zone) != "" {
			var zID int
			if tx.QueryRow(`SELECT id FROM ot_zones WHERE tenant_id=$1 AND name=$2 LIMIT 1`, tid, zone).Scan(&zID) != nil {
				_, _ = tx.Exec(`INSERT INTO ot_zones (tenant_id, name, purdue_level, asset_count, allowed_protocols, firewall_policy, risk_score)
					VALUES ($1,$2,$3,1,$4,'strict',25)`, tid, zone, purdueLevel, probe.Protocol)
			}
		}

		learned, lerr := LearnOTBaselines(tx, tid)
		if lerr == nil {
			summary.BaselinesLearned = learned
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return summary, nil
}

// LearnOTBaselines derives and upserts real OT baseline records in ot_baselines
// from the tenant's actual ot_assets, authorized ot_traffic, and ot_zones.
func LearnOTBaselines(tx *sql.Tx, tid int) (int, error) {
	var assets, authPairs, protos, zones int
	_ = tx.QueryRow(`SELECT COUNT(*) FROM ot_assets WHERE tenant_id=$1`, tid).Scan(&assets)
	_ = tx.QueryRow(`SELECT COUNT(DISTINCT src_ip || '->' || dst_ip || ':' || protocol) FROM ot_traffic WHERE tenant_id=$1 AND is_authorized=TRUE`, tid).Scan(&authPairs)
	_ = tx.QueryRow(`SELECT COUNT(DISTINCT protocol) FROM ot_traffic WHERE tenant_id=$1`, tid).Scan(&protos)
	_ = tx.QueryRow(`SELECT COUNT(*) FROM ot_zones WHERE tenant_id=$1`, tid).Scan(&zones)

	upsert := func(btype, desc string, active bool) error {
		var existing int
		err := tx.QueryRow(`SELECT id FROM ot_baselines WHERE tenant_id=$1 AND baseline_type=$2 LIMIT 1`, tid, btype).Scan(&existing)
		if err == nil && existing > 0 {
			_, err = tx.Exec(`UPDATE ot_baselines SET description=$1, is_active=$2, learned_at=NOW() WHERE tenant_id=$3 AND id=$4`,
				desc, active, tid, existing)
			return err
		}
		_, err = tx.Exec(`INSERT INTO ot_baselines (tenant_id, baseline_type, description, learned_at, is_active) VALUES ($1,$2,$3,NOW(),$4)`,
			tid, btype, desc, active)
		return err
	}

	count := 0
	if assets > 0 {
		if err := upsert("asset_inventory", fmt.Sprintf("%d OT/ICS assets profiled across plant zones", assets), true); err == nil {
			count++
		}
	}
	if authPairs > 0 {
		if err := upsert("communication_matrix", fmt.Sprintf("%d authorized OT communication paths learned", authPairs), true); err == nil {
			count++
		}
	}
	if protos > 0 {
		if err := upsert("protocol_profile", fmt.Sprintf("%d industrial protocols baselined", protos), true); err == nil {
			count++
		}
	}
	if zones > 0 {
		if err := upsert("zone_segmentation", fmt.Sprintf("%d Purdue security zones modeled", zones), true); err == nil {
			count++
		}
	}
	return count, nil
}
