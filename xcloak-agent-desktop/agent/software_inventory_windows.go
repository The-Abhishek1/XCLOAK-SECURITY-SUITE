package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// Callers supply fixed CIM class and property lists. No endpoint-supplied
// startup command lines or executable arguments are requested.
func readWindowsSoftwareRows[T any](class, properties string) ([]T, error) {
	return readWindowsInventoryRows[T]("Get-CimInstance -ClassName " + class + " -Property " + properties +
		" -OperationTimeoutSec 12 | Select-Object " + properties)
}

func readWindowsInventoryRows[T any](query string) ([]T, error) {
	root := os.Getenv("SystemRoot")
	if !filepath.IsAbs(root) {
		return nil, errors.New("Windows system directory unavailable")
	}
	script := "$ErrorActionPreference = 'Stop'\n" +
		"[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)\n" +
		"$rows = @(" + query + ")\n" +
		"ConvertTo-Json -InputObject $rows -Compress"
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	powershell := filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	cmd := exec.CommandContext(ctx, powershell, "-NoProfile", "-NonInteractive", "-Command", script)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	const limit = 8 << 20
	raw, readErr := io.ReadAll(io.LimitReader(pipe, limit+1))
	if readErr != nil || len(raw) > limit {
		cancel()
	}
	waitErr := cmd.Wait()
	if len(raw) > limit {
		return nil, errors.New("Windows software inventory exceeded the output limit")
	}
	if err := errors.Join(readErr, waitErr); err != nil {
		return nil, err
	}
	var rows []T
	if err := json.Unmarshal(raw, &rows); err != nil || rows == nil {
		return nil, errors.New("Windows software inventory was not an array")
	}
	return rows, nil
}

func readStartupInventory() []startupInventorySource {
	type cimStartup struct {
		Name     string
		Location string
	}
	entries, err := readWindowsSoftwareRows[cimStartup]("Win32_StartupCommand", "Name,Location")
	if err != nil {
		return []startupInventorySource{{Source: "windows-logon", State: "failed"}}
	}
	rows := make([]startupInventoryRecord, 0, len(entries))
	for _, item := range entries {
		name := item.Name
		if name == "" {
			name = "(unnamed startup entry)"
		}
		rows = append(rows, startupInventoryRecord{Name: name, Location: item.Location, State: "configured"})
	}
	orderStartupInventory(rows)
	return []startupInventorySource{startupInventoryOutcome("windows-logon", rows, nil)}
}
