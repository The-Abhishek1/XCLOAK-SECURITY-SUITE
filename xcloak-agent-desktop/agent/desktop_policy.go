package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode"

	"xcloak-agent-desktop/config"
)

const desktopPolicyPollInterval = time.Minute

type desktopPolicy struct {
	Revision           int64  `json:"revision"`
	RemovableDiskWrite string `json:"removable_disk_write"`
}

type desktopUSBDevice struct {
	Key  string `json:"key"`
	Name string `json:"name"`
}

type removableDiskPolicyStore interface {
	read() (uint64, bool, error)
	owned() (bool, error)
	setOwned(bool) error
	deny() error
	clear() error
}

// StartDesktopPolicyMonitor checks the assigned setting and reports USB disk snapshots.
func StartDesktopPolicyMonitor() {
	go func() {
		ticker := time.NewTicker(desktopPolicyPollInterval)
		defer ticker.Stop()
		for {
			if err := syncDesktopPolicy(); err != nil {
				slog.Warn("desktop policy receipt unavailable", "error", err)
			}
			<-ticker.C
		}
	}()
}

func syncDesktopPolicy() error {
	response, err := authGet("/api/agents/self/desktop-policy")
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return fmt.Errorf("desktop policy returned HTTP %d", response.StatusCode)
	}
	var policy desktopPolicy
	if err := json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&policy); err != nil {
		return fmt.Errorf("read desktop policy: %w", err)
	}
	if policy.Revision < 0 || (policy.RemovableDiskWrite != "monitor" && policy.RemovableDiskWrite != "deny") {
		return fmt.Errorf("unsupported desktop policy")
	}
	server, err := url.Parse(config.ServerURL())
	secure := err == nil && server.Scheme == "https" &&
		response.Request != nil && response.Request.URL.Scheme == "https" &&
		strings.EqualFold(response.Request.URL.Host, server.Host) &&
		response.TLS != nil && len(response.TLS.VerifiedChains) > 0
	optedIn := !config.MonitorOnly() && os.Getenv("XCLOAK_MANAGE_REMOVABLE_DISKS") == "true"
	state, err := applyDesktopPolicy(policy.RemovableDiskWrite, optedIn, secure)
	if err != nil {
		slog.Warn("desktop policy could not be verified", "revision", policy.Revision, "error", err)
		state = "error"
	}

	var snapshot *[]desktopUSBDevice
	devices, err := readDesktopUSBDevices()
	if err != nil {
		slog.Debug("USB disk scan incomplete", "error", err)
	} else if len(devices) <= 64 {
		if devices == nil {
			devices = []desktopUSBDevice{}
		}
		snapshot = &devices
	}

	return uploadInventory("/api/agents/self/desktop-observation", struct {
		Revision   int64               `json:"revision"`
		State      string              `json:"state"`
		USBDevices *[]desktopUSBDevice `json:"usb_devices,omitempty"`
	}{policy.Revision, state, snapshot})
}

func desktopUSBEntry(identity, label string) desktopUSBDevice {
	fingerprint := sha256.Sum256([]byte(identity))
	label = strings.Join(strings.FieldsFunc(label, func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r)
	}), " ")
	runes := []rune(label)
	if len(runes) > 40 {
		label = string(runes[:40])
	}
	if label == "" {
		label = "USB storage"
	}
	return desktopUSBDevice{Key: hex.EncodeToString(fingerprint[:16]), Name: label}
}

// reconcileRemovableDiskPolicy changes only a value owned by this agent, or
// applies a deny setting when there is no preexisting local policy.
func reconcileRemovableDiskPolicy(mode string, optedIn, secure bool, store removableDiskPolicyStore) (string, error) {
	value, present, err := store.read()
	if err != nil {
		return "", err
	}
	owned, err := store.owned()
	if err != nil {
		return "", err
	}
	if !owned && present {
		if value == 1 {
			return "externally_configured", nil
		}
		if mode == "deny" {
			return "conflict", nil
		}
		return "monitoring", nil
	}
	if mode == "monitor" && !owned {
		return "monitoring", nil
	}
	if !optedIn {
		return "local_opt_in_required", nil
	}
	if !secure {
		return "secure_transport_required", nil
	}

	if mode == "monitor" {
		if present && value == 1 {
			if err := store.clear(); err != nil {
				return "", err
			}
		}
		if err := store.setOwned(false); err != nil {
			return "", err
		}
		return "monitoring", nil
	}
	if owned && present && value != 1 {
		return "conflict", nil
	}
	if !owned {
		if err := store.setOwned(true); err != nil {
			return "", err
		}
	}
	if !present {
		if err := store.deny(); err != nil {
			return "", err
		}
	}
	confirmed, present, err := store.read()
	if err != nil {
		return "", err
	}
	if !present || confirmed != 1 {
		return "conflict", nil
	}
	return "configured", nil
}
