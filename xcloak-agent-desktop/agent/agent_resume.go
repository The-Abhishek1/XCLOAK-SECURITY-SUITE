package agent

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"xcloak-agent-desktop/config"
)

var ErrSavedTokenRejected = errors.New("agent credential was rejected")

type agentIdentity struct {
	AgentID   int    `json:"agent_id"`
	MachineID string `json:"machine_id"`
}

func ResumeSession() (int, error) {
	identity, err := lookupAgent(LoadToken())
	return identity.AgentID, err
}

// ReplaceToken verifies the replacement belongs to the selected agent on this
// machine before overwriting the local credential.
func ReplaceToken(token string, agentID int) error {
	token = strings.TrimSpace(token)
	bytes, err := hex.DecodeString(token)
	if err != nil || len(bytes) != 32 || agentID <= 0 {
		return fmt.Errorf("supply the replacement token and a valid agent ID")
	}
	server, err := url.Parse(config.ServerURL())
	if err != nil || server.Hostname() == "" || server.User != nil {
		return fmt.Errorf("configure a valid XCloak server URL")
	}
	ip := net.ParseIP(server.Hostname())
	loopbackHTTP := server.Scheme == "http" && (server.Hostname() == "localhost" || ip.IsLoopback())
	if !loopbackHTTP && (server.Scheme != "https" || config.InsecureSkipVerify()) {
		return fmt.Errorf("use verified HTTPS or a local loopback server to replace a token")
	}

	identity, err := lookupAgent(token)
	if err != nil {
		return err
	}
	hostname, err := os.Hostname()
	if err != nil {
		return fmt.Errorf("identify the local endpoint: %w", err)
	}
	if identity.AgentID != agentID || identity.MachineID != deriveMachineID(hostname) {
		return fmt.Errorf("replacement token does not match this machine and the supplied agent ID")
	}
	return SaveToken(token)
}

func lookupAgent(token string) (agentIdentity, error) {
	var identity agentIdentity
	if token == "" {
		return identity, fmt.Errorf("no saved token")
	}
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(config.ServerURL(), "/")+"/api/agents/me", nil)
	if err != nil {
		return identity, fmt.Errorf("build identity request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)

	client := *Client()
	client.Timeout = 15 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return identity, fmt.Errorf("server unreachable: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized {
		return identity, ErrSavedTokenRejected
	}
	if resp.StatusCode != http.StatusOK {
		return identity, fmt.Errorf("unexpected identity response HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&identity); err != nil {
		return agentIdentity{}, err
	}
	if identity.AgentID <= 0 {
		return agentIdentity{}, fmt.Errorf("server returned an invalid agent ID")
	}
	return identity, nil
}
