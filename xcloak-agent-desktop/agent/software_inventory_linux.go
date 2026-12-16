//go:build linux

package agent

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func readStartupInventory() []startupInventorySource {
	systemd := startupInventorySource{Source: "systemd", State: "unavailable"}
	if _, err := exec.LookPath("systemctl"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		out, err := exec.CommandContext(ctx, "systemctl", "list-unit-files", "--type=service",
			"--state=enabled,enabled-runtime", "--no-pager", "--no-legend", "--plain", "--full").Output()
		cancel()
		var rows []startupInventoryRecord
		if err == nil {
			rows, err = parseSystemdStartup(string(out))
		}
		if err != nil {
			slog.Debug("Startup service inventory unavailable", "error", err)
		}
		systemd = startupInventoryOutcome("systemd", rows, err)
	}
	desktop, err := readXDGAutoStart("/etc/xdg/autostart")
	if err != nil {
		slog.Debug("Desktop autostart inventory unavailable", "error", err)
	}
	return []startupInventorySource{systemd, startupInventoryOutcome("xdg-system", desktop, err)}
}

func parseSystemdStartup(output string) ([]startupInventoryRecord, error) {
	rows := []startupInventoryRecord{}
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}
		if len(fields) < 2 || !strings.HasSuffix(fields[0], ".service") ||
			(fields[1] != "enabled" && fields[1] != "enabled-runtime") {
			return nil, errors.New("invalid systemd enablement record")
		}
		rows = append(rows, startupInventoryRecord{Name: fields[0], State: fields[1]})
	}
	return rows, scanner.Err()
}

func readXDGAutoStart(dir string) ([]startupInventoryRecord, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return []startupInventoryRecord{}, nil
	}
	if err != nil {
		return nil, err
	}
	rows := []startupInventoryRecord{}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".desktop") || entry.IsDir() {
			continue
		}
		record, err := readXDGStartupFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, err
		}
		rows = append(rows, record)
	}
	return rows, nil
}

func readXDGStartupFile(path string) (startupInventoryRecord, error) {
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return startupInventoryRecord{}, err
	}
	file, err := openFIMFile(target)
	if err != nil {
		return startupInventoryRecord{}, err
	}
	defer file.Close()
	const limit = 128 << 10
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return startupInventoryRecord{}, errors.New("unsupported XDG autostart file")
	}
	bounded := &io.LimitedReader{R: file, N: limit + 1}
	record, err := parseXDGStartup(path, bounded)
	if bounded.N == 0 {
		return startupInventoryRecord{}, errors.New("XDG autostart file exceeded the output limit")
	}
	return record, err
}

func parseXDGStartup(path string, reader io.Reader) (startupInventoryRecord, error) {
	record := startupInventoryRecord{Name: filepath.Base(path), Location: path, State: "configured"}
	scanner := bufio.NewScanner(reader)
	inEntry, found, hidden, conditional := false, false, false, false
	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\ufeff"))
		if strings.HasPrefix(line, "[") {
			inEntry = line == "[Desktop Entry]"
			found = found || inEntry
			continue
		}
		if !inEntry || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch key {
		case "Name":
			if value != "" {
				record.Name = value
			}
		case "Hidden":
			hidden = hidden || value == "true"
		case "OnlyShowIn", "NotShowIn", "TryExec", "AutostartCondition":
			conditional = conditional || value != ""
		}
	}
	if err := scanner.Err(); err != nil {
		return startupInventoryRecord{}, err
	}
	if !found {
		return startupInventoryRecord{}, errors.New("XDG autostart file is missing a Desktop Entry group")
	}
	if hidden {
		record.State = "hidden"
	} else if conditional {
		record.State = "conditional"
	}
	return record, nil
}
