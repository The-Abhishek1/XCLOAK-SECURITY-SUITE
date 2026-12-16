package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// tokenPath returns a persistent path for the agent token.
// Uses ~/.config/xcloak-agent-desktop/token — survives reboots.
func tokenPath() string {
	// Prefer XDG config dir
	configDir := os.Getenv("XDG_CONFIG_HOME")
	if configDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			// Fallback to /etc if no home dir (running as root service)
			return "/etc/xcloak-agent-desktop/token"
		}
		configDir = filepath.Join(home, ".config")
	}
	return filepath.Join(configDir, "xcloak-agent-desktop", "token")
}

func SaveToken(token string) error {
	token = strings.TrimSpace(token)
	if token == "" {
		return fmt.Errorf("agent token is empty")
	}
	path := tokenPath()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create token directory: %w", err)
	}
	file, err := os.CreateTemp(dir, ".token-*")
	if err != nil {
		return fmt.Errorf("create private token file: %w", err)
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if _, err := file.WriteString(token); err != nil {
		return fmt.Errorf("write private token file: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync private token file: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close private token file: %w", err)
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return fmt.Errorf("replace saved agent token: %w", err)
	}
	return nil
}

func LoadToken() string {
	data, err := os.ReadFile(tokenPath())
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}
