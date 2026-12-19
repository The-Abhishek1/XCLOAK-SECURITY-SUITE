//go:build darwin

package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func readStartupInventory() []startupInventorySource {
	home, _ := os.UserHomeDir()
	daemons, errD := readLaunchdStartupDir("/Library/LaunchDaemons")
	sysAgents, errA := readLaunchdStartupDir("/Library/LaunchAgents")
	var sources []startupInventorySource
	sources = append(sources,
		startupInventoryOutcome("launch_daemons", daemons, errD),
		startupInventoryOutcome("launch_agents", sysAgents, errA),
	)
	if home != "" {
		userAgents, errU := readLaunchdStartupDir(filepath.Join(home, "Library", "LaunchAgents"))
		sources = append(sources, startupInventoryOutcome("user_launch_agents", userAgents, errU))
	}
	return sources
}

func readLaunchdStartupDir(dir string) ([]startupInventoryRecord, error) {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return []startupInventoryRecord{}, nil
	}
	if err != nil {
		return nil, err
	}
	var rows []startupInventoryRecord
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".plist") {
			continue
		}
		fullPath := filepath.Join(dir, entry.Name())
		data, err := os.ReadFile(fullPath)
		if err != nil {
			continue
		}
		if len(data) >= 6 && string(data[:6]) == "bplist" {
			if xmlBytes, convErr := exec.Command("plutil", "-convert", "xml1", "-o", "-", fullPath).Output(); convErr == nil {
				data = xmlBytes
			}
		}
		parsed, ok := parseMacOSLaunchdPlist(data)
		name := parsed.Label
		if !ok || name == "" {
			name = strings.TrimSuffix(entry.Name(), ".plist")
		}
		state := "enabled"
		if parsed.Disabled {
			state = "disabled"
		} else if !parsed.RunAtLoad && !parsed.KeepAlive {
			state = "on-demand"
		}
		location := fullPath
		if parsed.Program != "" {
			location = fullPath + " -> " + parsed.Program
		}
		rows = append(rows, startupInventoryRecord{
			Name:     name,
			Location: location,
			State:    state,
		})
	}
	orderStartupInventory(rows)
	return rows, nil
}
