//go:build darwin

package agent

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func readScheduledTaskInventory() []scheduledTaskSource {
	dirs := []string{"/Library/LaunchDaemons", "/Library/LaunchAgents"}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		dirs = append(dirs, filepath.Join(home, "Library", "LaunchAgents"))
	}
	launchdTasks, errL := readMacOSScheduledLaunchd(dirs...)
	cronTasks, errC := readMacOSCrontab()
	return []scheduledTaskSource{
		scheduledTaskOutcome("launchd_timers", launchdTasks, errL),
		scheduledTaskOutcome("crontab", cronTasks, errC),
	}
}

func readMacOSScheduledLaunchd(dirs ...string) ([]scheduledTaskRecord, error) {
	var rows []scheduledTaskRecord
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		owner := "root"
		if strings.Contains(dir, "/Users/") {
			owner = "user"
		}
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
			if !ok || (parsed.StartInterval <= 0 && !parsed.HasCalendar) {
				continue
			}
			schedule := "calendar"
			if parsed.StartInterval > 0 {
				schedule = fmt.Sprintf("every %ds", parsed.StartInterval)
			}
			state := "enabled"
			if parsed.Disabled {
				state = "disabled"
			}
			name := parsed.Label
			if name == "" {
				name = strings.TrimSuffix(entry.Name(), ".plist")
			}
			rows = append(rows, scheduledTaskRecord{
				Name:     name,
				Location: fullPath,
				Owner:    owner,
				Schedule: schedule,
				State:    state,
			})
		}
	}
	return rows, nil
}

func readMacOSCrontab() ([]scheduledTaskRecord, error) {
	out, err := exec.Command("crontab", "-l").Output()
	if err != nil {
		// No crontab for current user is normal on macOS.
		return []scheduledTaskRecord{}, nil
	}
	var rows []scheduledTaskRecord
	for idx, raw := range strings.Split(string(out), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		schedule := fields[0]
		cmd := strings.Join(fields[1:], " ")
		if !strings.HasPrefix(fields[0], "@") && len(fields) >= 6 {
			schedule = strings.Join(fields[:5], " ")
			cmd = strings.Join(fields[5:], " ")
		}
		rows = append(rows, scheduledTaskRecord{
			Name:     cmd,
			Location: "crontab",
			Owner:    "current",
			Schedule: schedule,
			State:    "enabled",
			Line:     idx + 1,
		})
	}
	return rows, nil
}
