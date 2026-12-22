//go:build windows

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"xcloak-agent-desktop/models"
)

const scriptTimeout = 120 * time.Second

func resolveWindowsShell(shell string) (string, error) {
	sysRoot := os.Getenv("SystemRoot")
	switch shell {
	case "powershell":
		if sysRoot != "" {
			p := filepath.Join(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				return p, nil
			}
		}
		return exec.LookPath("powershell")
	case "cmd":
		if sysRoot != "" {
			p := filepath.Join(sysRoot, "System32", "cmd.exe")
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				return p, nil
			}
		}
		return exec.LookPath("cmd")
	case "python3", "python":
		return exec.LookPath(shell)
	default:
		return "", fmt.Errorf("shell %q not permitted (allowed: powershell, cmd, python3)", shell)
	}
}

// ExecuteScript on Windows supports PowerShell, cmd, and python3 with a
// bounded output buffer so large stdout/stderr cannot cause OOM.
func ExecuteScript(task models.AgentTask) (string, error) {
	return executeScriptWithLimits(task, scriptTimeout, maxScriptOutputBytes)
}

func executeScriptWithLimits(task models.AgentTask, timeout time.Duration, outputLimit int) (string, error) {
	var payload ExecuteScriptPayload
	if err := json.Unmarshal(task.Payload, &payload); err != nil {
		return "", fmt.Errorf("invalid payload: %w", err)
	}

	shell := payload.Shell
	if shell == "" {
		shell = "powershell"
	}

	shellPath, err := resolveWindowsShell(shell)
	if err != nil {
		return "", err
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var cmd *exec.Cmd
	switch shell {
	case "powershell":
		cmd = exec.CommandContext(ctx,
			shellPath, "-NoProfile", "-NonInteractive",
			"-ExecutionPolicy", "Bypass",
			"-Command", payload.Script,
		)
	case "cmd":
		cmd = exec.CommandContext(ctx, shellPath, "/C", payload.Script)
	default:
		cmd = exec.CommandContext(ctx, shellPath, "-c", payload.Script)
	}

	outBuf := newLimitedOutputBuffer(outputLimit)
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf

	err = cmd.Run()

	if ctx.Err() == context.DeadlineExceeded {
		return outBuf.String() + fmt.Sprintf("\n[TIMEOUT after %s]", timeout), fmt.Errorf("script timed out")
	}

	if err != nil {
		return outBuf.String(), fmt.Errorf("exit %w", err)
	}

	return outBuf.String(), nil
}
