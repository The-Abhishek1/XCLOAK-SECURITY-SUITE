package agent

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"time"

	"xcloak-agent-desktop/models"
)

func CollectProcesses(agentID int) error {
	processCollectionMu.Lock()
	defer processCollectionMu.Unlock()

	processes, cimErr := collectProcessesViaCIM(agentID)
	if cimErr == nil && len(processes) > 0 {
		return sendProcessSnapshot(processes)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "wmic", "process", "get",
		"ProcessId,ParentProcessId,Name,CommandLine,ExecutablePath", "/FORMAT:CSV").Output()
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err == nil {
		processes, err = parseWMICProcesses(agentID, out)
	}
	if err != nil {
		return fmt.Errorf("read Windows process list: %w", errors.Join(cimErr, err))
	}
	return sendProcessSnapshot(processes)
}

func collectProcessesViaCIM(agentID int) ([]models.Process, error) {
	const script = `
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$rows = @(Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CommandLine,ExecutablePath)
ConvertTo-Json -InputObject $rows -Compress
`
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", script).Output()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	return parseCIMProcesses(agentID, out)
}
