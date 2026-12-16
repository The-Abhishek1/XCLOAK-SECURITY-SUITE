package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/gin-gonic/gin"

	"xcloak-platform/database"
	"xcloak-platform/services"
)

const (
	monitorDisks   = "monitor"
	denyDiskWrites = "deny"
)

var (
	errPolicyRevision = errors.New("desktop policy changed")
	errPolicyPlatform = errors.New("policy is unavailable for this endpoint")
	usbDeviceKey      = regexp.MustCompile(`^[a-f0-9]{32}$`)
)

type desktopPolicy struct {
	Revision           int64      `json:"revision"`
	RemovableDiskWrite string     `json:"removable_disk_write"`
	UpdatedBy          string     `json:"updated_by,omitempty"`
	UpdatedAt          *time.Time `json:"updated_at,omitempty"`
}

type desktopObservation struct {
	Revision   int64      `json:"revision"`
	State      string     `json:"state"`
	ReportedAt time.Time  `json:"reported_at"`
	USBScanAt  *time.Time `json:"usb_scan_at,omitempty"`
}

type usbStorageDevice struct {
	Key  string `json:"key"`
	Name string `json:"name"`
}

func readDesktopPolicy(ctx context.Context, tx *sql.Tx, agentID any, tenantID int) (desktopPolicy, error) {
	policy := desktopPolicy{RemovableDiskWrite: monitorDisks}
	err := tx.QueryRowContext(ctx, `
		SELECT revision, removable_disk_write, updated_by, updated_at
		FROM desktop_agent_policies WHERE agent_id=$1 AND tenant_id=$2`, agentID, tenantID).
		Scan(&policy.Revision, &policy.RemovableDiskWrite, &policy.UpdatedBy, &policy.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return policy, err
}

func GetAgentPolicies(c *gin.Context) {
	id, tenantID := c.Param("id"), tenantIDFromContext(c)
	if !agentOwnedBy404(c, id) {
		return
	}

	ctx := c.Request.Context()
	var policy desktopPolicy
	var observation *desktopObservation
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var err error
		policy, err = readDesktopPolicy(ctx, tx, id, tenantID)
		if err != nil {
			return err
		}
		var row desktopObservation
		err = tx.QueryRowContext(ctx, `
			SELECT revision, policy_state, reported_at, usb_scan_at
			FROM desktop_agent_observations WHERE agent_id=$1 AND tenant_id=$2`, id, tenantID).
			Scan(&row.Revision, &row.State, &row.ReportedAt, &row.USBScanAt)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		observation = &row
		return err
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "unable to read desktop policy"})
		return
	}
	c.JSON(http.StatusOK, struct {
		desktopPolicy
		Observation *desktopObservation `json:"observation"`
	}{policy, observation})
}

func SetAgentDesktopPolicy(c *gin.Context) {
	id, tenantID := c.Param("id"), tenantIDFromContext(c)
	if !agentOwnedBy404(c, id) {
		return
	}
	var body struct {
		ExpectedRevision   *int64 `json:"expected_revision"`
		RemovableDiskWrite string `json:"removable_disk_write"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 2048)
	if c.ShouldBindJSON(&body) != nil || body.ExpectedRevision == nil || *body.ExpectedRevision < 0 ||
		(body.RemovableDiskWrite != monitorDisks && body.RemovableDiskWrite != denyDiskWrites) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid desktop policy request"})
		return
	}

	ctx := c.Request.Context()
	var policy desktopPolicy
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var os string
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(os,'') FROM agents WHERE id=$1 AND tenant_id=$2 FOR UPDATE`, id, tenantID).Scan(&os); err != nil {
			return err
		}
		platform := services.ClassifyOS(os)
		if (platform != "linux" && platform != "windows") || (body.RemovableDiskWrite == denyDiskWrites && platform != "windows") {
			return errPolicyPlatform
		}
		var err error
		policy, err = readDesktopPolicy(ctx, tx, id, tenantID)
		if err != nil {
			return err
		}
		if policy.Revision != *body.ExpectedRevision {
			return errPolicyRevision
		}
		if policy.Revision > 0 && policy.RemovableDiskWrite == body.RemovableDiskWrite {
			return nil
		}
		return tx.QueryRowContext(ctx, `
			INSERT INTO desktop_agent_policies (agent_id, tenant_id, revision, removable_disk_write, updated_by)
			VALUES ($1,$2,1,$3,$4)
			ON CONFLICT (agent_id) DO UPDATE SET revision=desktop_agent_policies.revision+1,
				removable_disk_write=excluded.removable_disk_write, updated_by=excluded.updated_by, updated_at=now()
			WHERE desktop_agent_policies.tenant_id=excluded.tenant_id
			RETURNING revision, removable_disk_write, updated_by, updated_at`,
			id, tenantID, body.RemovableDiskWrite, c.GetString("username")).
			Scan(&policy.Revision, &policy.RemovableDiskWrite, &policy.UpdatedBy, &policy.UpdatedAt)
	})
	switch {
	case errors.Is(err, errPolicyRevision):
		c.JSON(http.StatusConflict, gin.H{"error": "policy changed. Reload before saving."})
	case errors.Is(err, errPolicyPlatform):
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "this policy requires a supported desktop platform"})
	case err != nil:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "unable to save desktop policy"})
	default:
		c.JSON(http.StatusOK, policy)
	}
}

func GetSelfDesktopPolicy(c *gin.Context) {
	agent, ok := selfAgent(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	var policy desktopPolicy
	err := database.WithTenantTx(ctx, agent.TenantID, func(tx *sql.Tx) error {
		var err error
		policy, err = readDesktopPolicy(ctx, tx, agent.ID, agent.TenantID)
		return err
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "unable to read desktop policy"})
		return
	}
	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, gin.H{"revision": policy.Revision, "removable_disk_write": policy.RemovableDiskWrite})
}

func SubmitSelfDesktopObservation(c *gin.Context) {
	agent, ok := selfAgent(c)
	if !ok {
		return
	}
	var report struct {
		Revision   *int64              `json:"revision"`
		State      string              `json:"state"`
		USBDevices *[]usbStorageDevice `json:"usb_devices"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 32*1024)
	if c.ShouldBindJSON(&report) != nil || report.Revision == nil || *report.Revision < 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid desktop policy receipt"})
		return
	}
	switch report.State {
	case "monitoring", "configured", "externally_configured", "local_opt_in_required", "secure_transport_required", "conflict", "error", "unsupported":
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid desktop policy state"})
		return
	}
	if report.USBDevices != nil && !validUSBSnapshot(*report.USBDevices) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid USB inventory"})
		return
	}

	platform := services.ClassifyOS(agent.OS)
	if (platform != "linux" && platform != "windows") ||
		(platform != "windows" && (report.State == "configured" || report.State == "externally_configured")) {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "desktop report does not match the endpoint platform"})
		return
	}

	ctx := c.Request.Context()
	err := database.WithTenantTx(ctx, agent.TenantID, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT id FROM agents WHERE id=$1 AND tenant_id=$2 FOR UPDATE`, agent.ID, agent.TenantID); err != nil {
			return err
		}
		policy, err := readDesktopPolicy(ctx, tx, agent.ID, agent.TenantID)
		if err != nil {
			return err
		}
		if policy.Revision != *report.Revision {
			return errPolicyRevision
		}
		if report.State == "configured" && policy.RemovableDiskWrite != denyDiskWrites {
			return errPolicyPlatform
		}
		if report.USBDevices != nil {
			if err := saveUSBChanges(ctx, tx, agent.ID, agent.TenantID, *report.USBDevices); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO desktop_agent_observations (agent_id, tenant_id, revision, policy_state)
			VALUES ($1,$2,$3,$4)
			ON CONFLICT (agent_id) DO UPDATE SET revision=excluded.revision, policy_state=excluded.policy_state, reported_at=now()
			WHERE desktop_agent_observations.tenant_id=excluded.tenant_id`,
			agent.ID, agent.TenantID, *report.Revision, report.State)
		return err
	})
	if errors.Is(err, errPolicyRevision) {
		c.JSON(http.StatusConflict, gin.H{"error": "fetch the current desktop policy"})
		return
	}
	if errors.Is(err, errPolicyPlatform) {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "receipt does not match the requested policy"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "unable to record desktop policy receipt"})
		return
	}
	c.Status(http.StatusNoContent)
}

func validUSBSnapshot(devices []usbStorageDevice) bool {
	if len(devices) > 64 {
		return false
	}
	seen := make(map[string]bool, len(devices))
	for _, device := range devices {
		if !usbDeviceKey.MatchString(device.Key) || strings.TrimSpace(device.Name) == "" ||
			len(device.Name) > 160 || strings.IndexFunc(device.Name, unicode.IsControl) >= 0 || seen[device.Key] {
			return false
		}
		seen[device.Key] = true
	}
	return true
}

func saveUSBChanges(ctx context.Context, tx *sql.Tx, id, tenantID int, devices []usbStorageDevice) error {
	var before []byte
	err := tx.QueryRowContext(ctx, `
		SELECT usb_devices FROM desktop_agent_observations WHERE agent_id=$1 AND tenant_id=$2`, id, tenantID).Scan(&before)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var previous []usbStorageDevice
	if len(before) > 0 {
		if err := json.Unmarshal(before, &previous); err != nil {
			return err
		}
	}
	old, current := make(map[string]bool, len(previous)), make(map[string]bool, len(devices))
	for _, device := range previous {
		old[device.Key] = true
	}
	insert := func(device usbStorageDevice, event string) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO desktop_agent_usb_events (agent_id, tenant_id, device_name, event)
			VALUES ($1,$2,$3,$4)`, id, tenantID, device.Name, event)
		return err
	}
	changed := false
	for _, device := range devices {
		current[device.Key] = true
		if !old[device.Key] {
			if err := insert(device, "connected"); err != nil {
				return err
			}
			changed = true
		}
	}
	for _, device := range previous {
		if !current[device.Key] {
			if err := insert(device, "disconnected"); err != nil {
				return err
			}
			changed = true
		}
	}
	if changed {
		if _, err := tx.ExecContext(ctx, `DELETE FROM desktop_agent_usb_events WHERE tenant_id=$1 AND agent_id=$2
			AND id < (SELECT id FROM desktop_agent_usb_events WHERE tenant_id=$1 AND agent_id=$2 ORDER BY id DESC OFFSET 499 LIMIT 1)`,
			tenantID, id); err != nil {
			return err
		}
	}
	payload, err := json.Marshal(devices)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO desktop_agent_observations (agent_id, tenant_id, policy_state, usb_devices, usb_scan_at)
		VALUES ($1,$2,'monitoring',$3::jsonb,now())
		ON CONFLICT (agent_id) DO UPDATE SET usb_devices=excluded.usb_devices, usb_scan_at=excluded.usb_scan_at
		WHERE desktop_agent_observations.tenant_id=excluded.tenant_id`, id, tenantID, string(payload))
	return err
}

func GetAgentUsbHistory(c *gin.Context) {
	id, tenantID := c.Param("id"), tenantIDFromContext(c)
	if !agentOwnedBy404(c, id) {
		return
	}
	type usbEvent struct {
		ID         int64     `json:"id"`
		Name       string    `json:"device_name"`
		Event      string    `json:"event"`
		ObservedAt time.Time `json:"observed_at"`
	}
	events := []usbEvent{}
	ctx := c.Request.Context()
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id, device_name, event, observed_at
			FROM desktop_agent_usb_events WHERE agent_id=$1 AND tenant_id=$2 ORDER BY id DESC LIMIT 100`, id, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var event usbEvent
			if err := rows.Scan(&event.ID, &event.Name, &event.Event, &event.ObservedAt); err != nil {
				return err
			}
			events = append(events, event)
		}
		return rows.Err()
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "unable to read USB storage history"})
		return
	}
	c.JSON(http.StatusOK, events)
}
