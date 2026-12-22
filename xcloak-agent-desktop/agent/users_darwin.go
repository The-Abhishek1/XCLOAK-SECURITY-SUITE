//go:build darwin

package agent

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"xcloak-agent-desktop/models"
)

// CollectUsers enumerates macOS Directory Service local accounts via dscl and dseditgroup.
func CollectUsers(agentID int) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	out, err := exec.CommandContext(ctx, "dscl", ".", "-list", "/Users", "UniqueID").Output()
	if err != nil {
		return fmt.Errorf("dscl user enumeration failed: %w", err)
	}
	uidMap := parseMacOSDsclUsers(string(out))
	names := make([]string, 0, len(uidMap))
	for name := range uidMap {
		// Skip internal macOS daemon accounts prefixed with "_" except root/human accounts.
		if strings.HasPrefix(name, "_") {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)

	var users []models.User
	for _, name := range names {
		uid := uidMap[name]
		attrsRaw, _ := exec.CommandContext(ctx, "dscl", ".", "-read", "/Users/"+name,
			"PrimaryGroupID", "NFSHomeDirectory", "UserShell").Output()
		attrs := parseMacOSDsclUserAttr(string(attrsRaw))

		gid, _ := strconv.Atoi(attrs["PrimaryGroupID"])
		homeDir := attrs["NFSHomeDirectory"]
		shell := attrs["UserShell"]

		adminErr := exec.CommandContext(ctx, "dseditgroup", "-o", "checkmember", "-m", name, "admin").Run()
		isAdmin := adminErr == nil || uid == 0

		var groups []string
		if grpOut, err := exec.CommandContext(ctx, "id", "-Gn", "--", name).Output(); err == nil {
			groups = strings.Fields(strings.TrimSpace(string(grpOut)))
		}

		hasSSH := false
		if homeDir != "" {
			if st, err := os.Stat(filepath.Join(homeDir, ".ssh", "authorized_keys")); err == nil && st.Size() > 0 {
				hasSSH = true
			}
		}

		enabled := shell != "" && shell != "/usr/bin/false" && shell != "/sbin/nologin"

		users = append(users, models.User{
			AgentID:    agentID,
			Username:   name,
			UID:        uid,
			GID:        gid,
			Shell:      shell,
			HomeDir:    homeDir,
			Groups:     groups,
			SudoAccess: isAdmin,
			HasSSHKey:  hasSSH,
			Enabled:    enabled,
		})
	}

	if err := uploadInventory("/api/agents/users", users); err != nil {
		return err
	}
	slog.Info("macos users sent", "count", len(users))
	return nil
}
