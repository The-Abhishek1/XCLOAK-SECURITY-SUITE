package services

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"xcloak-platform/database"
)

var ErrSplunkDisabled = errors.New("enable and configure Splunk before testing delivery")
var ErrSplunkConfig = errors.New("Splunk requires an HTTPS HEC URL and token")
var errSplunkDestination = errors.New("HEC destination is not permitted")

type SplunkDelivery struct {
	Success    bool   `json:"success"`
	StatusCode int    `json:"status_code"`
	Message    string `json:"message"`
}

type splunkTarget struct {
	url   string
	token string
	index string
}

func splunkEventURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return "", ErrSplunkConfig
	}
	path := strings.TrimRight(u.Path, "/")
	const eventPath = "/services/collector/event"
	if !strings.HasSuffix(path, eventPath) {
		path += eventPath
	}
	u.Path, u.RawPath = path, ""
	return u.String(), nil
}

func splunkConfig(cfg map[string]any) (splunkTarget, error) {
	raw, _ := cfg["url"].(string)
	token, _ := cfg["token"].(string)
	index, _ := cfg["index"].(string)
	endpoint, err := splunkEventURL(raw)
	token = strings.TrimSpace(token)
	if err != nil || token == "" || strings.ContainsAny(token, " \t\r\n") {
		return splunkTarget{}, ErrSplunkConfig
	}
	return splunkTarget{url: endpoint, token: token, index: strings.TrimSpace(index)}, nil
}

const SplunkTokenMask = "••••••••" // #nosec G101 -- UI redaction placeholder, not a credential

// prepareSplunkConfig keeps a stored token when the settings form leaves it blank.
func prepareSplunkConfig(tenantID int, enabled bool, cfg map[string]any) error {
	token, _ := cfg["token"].(string)
	if strings.TrimSpace(token) == "" || token == SplunkTokenMask {
		delete(cfg, "token")
		var raw []byte
		err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
			return tx.QueryRow(`SELECT config FROM integrations WHERE tenant_id=$1 AND name='splunk'`, tenantID).Scan(&raw)
		})
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err == nil {
			stored := map[string]any{}
			if err := json.Unmarshal(raw, &stored); err != nil {
				return err
			}
			if stored == nil {
				stored = map[string]any{}
			}
			mergeIntegrationSecrets(tenantID, "splunk", stored)
			if previous, ok := stored["token"].(string); ok && previous != "" {
				cfg["token"] = previous
			}
		}
	}
	if enabled {
		_, err := splunkConfig(cfg)
		return err
	}
	if base, _ := cfg["url"].(string); strings.TrimSpace(base) != "" {
		_, err := splunkEventURL(base)
		return err
	}
	return nil
}

func loadSplunkTarget(ctx context.Context, tenantID int) (splunkTarget, error) {
	if tenantID <= 0 {
		return splunkTarget{}, ErrSplunkDisabled
	}
	var raw []byte
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `
			SELECT i.config FROM integrations i
			JOIN tenants t ON t.id=i.tenant_id AND t.is_active
			WHERE i.name='splunk' AND i.tenant_id=$1 AND i.enabled
		`, tenantID).Scan(&raw)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return splunkTarget{}, ErrSplunkDisabled
	}
	if err != nil {
		return splunkTarget{}, err
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil || cfg == nil {
		return splunkTarget{}, ErrSplunkConfig
	}
	mergeIntegrationSecrets(tenantID, "splunk", cfg)
	return splunkConfig(cfg)
}

var splunkHTTPClient = &http.Client{
	Timeout: 10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
	Transport: &http.Transport{
		IdleConnTimeout: 30 * time.Second,
		DialContext: func(ctx context.Context, network, endpoint string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(endpoint)
			if err != nil {
				return nil, errSplunkDestination
			}
			addresses, err := resolveIntegrationHost(ctx, host)
			if err != nil {
				return nil, errSplunkDestination
			}
			dialer := net.Dialer{Timeout: 5 * time.Second}
			for _, addr := range addresses {
				var conn net.Conn
				conn, err = dialer.DialContext(ctx, network, net.JoinHostPort(addr.String(), port))
				if err == nil {
					return conn, nil
				}
			}
			return nil, err
		},
	},
}

func TestSplunkDelivery(ctx context.Context, tenantID int) (SplunkDelivery, error) {
	return deliverSplunkEvent(ctx, tenantID, "splunk_audit", "test.splunk", "xcloak:audit", time.Now().Unix(), map[string]any{
		"tenant_id": tenantID,
		"action":    "SPLUNK_CONNECTION_TEST",
		"message":   "XCloak HEC connection test",
	}, false)
}

func deliverSplunkEvent(ctx context.Context, tenantID int, integration, eventType, sourceType string, timestamp int64, event map[string]any, retry bool) (SplunkDelivery, error) {
	target, err := loadSplunkTarget(ctx, tenantID)
	if err != nil {
		return SplunkDelivery{}, err
	}
	payload := map[string]any{"time": timestamp, "source": "xcloak", "sourcetype": sourceType, "event": event}
	if target.index != "" {
		payload["index"] = target.index
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return SplunkDelivery{}, err
	}

	result, transient := sendSplunkRequest(ctx, splunkHTTPClient, target, body)
	for _, wait := range webhookRetryBackoffs {
		if !retry || !transient || ctx.Err() != nil {
			break
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			continue
		}
		current, err := loadSplunkTarget(ctx, tenantID)
		if err != nil || current != target {
			break
		}
		result, transient = sendSplunkRequest(ctx, splunkHTTPClient, target, body)
	}
	var failure string
	if !result.Success {
		failure = result.Message
	}
	logDelivery(integration, eventType, body, result.StatusCode, result.Success, failure, tenantID)
	return result, nil
}

func sendSplunkRequest(ctx context.Context, client *http.Client, target splunkTarget, body []byte) (SplunkDelivery, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.url, bytes.NewReader(body))
	if err != nil {
		return SplunkDelivery{Message: "Invalid HEC request"}, false
	}
	req.Header.Set("Authorization", "Splunk "+target.token)
	req.Header.Set("Content-Type", "application/json")
	response, err := client.Do(req)
	if errors.Is(err, errSplunkDestination) {
		return SplunkDelivery{Message: "HEC destination is not permitted"}, false
	}
	var certificateError *tls.CertificateVerificationError
	if errors.As(err, &certificateError) {
		return SplunkDelivery{Message: "Could not verify the HEC TLS certificate"}, false
	}
	if err != nil {
		var netError net.Error
		if errors.As(err, &netError) && netError.Timeout() {
			return SplunkDelivery{Message: "HEC connection timed out"}, ctx.Err() == nil
		}
		return SplunkDelivery{Message: "Could not connect to HEC"}, ctx.Err() == nil
	}
	defer response.Body.Close()

	result := SplunkDelivery{StatusCode: response.StatusCode}
	data, readErr := io.ReadAll(io.LimitReader(response.Body, 4096))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		result.Message = fmt.Sprintf("HEC returned HTTP %d", response.StatusCode)
		return result, response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500
	}
	var receipt struct {
		Code *int `json:"code"`
	}
	if readErr != nil || json.Unmarshal(data, &receipt) != nil || receipt.Code == nil {
		result.Message = "HEC did not return an acceptance code"
		return result, false
	}
	if *receipt.Code != 0 {
		result.Message = fmt.Sprintf("HEC rejected the event with code %d", *receipt.Code)
		return result, false
	}
	result.Success = true
	result.Message = "HEC accepted the event"
	return result, false
}
