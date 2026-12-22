//go:build !windows

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"

	"xcloak-agent-desktop/models"
)

const scriptTimeout = 120 * time.Second

func resolveUnixShell(shell string) (string, error) {
	preferred := map[string][]string{
		"bash":    {"/bin/bash", "/usr/bin/bash"},
		"sh":      {"/bin/sh", "/usr/bin/sh"},
		"python3": {"/usr/bin/python3", "/bin/python3"},
		"python":  {"/usr/bin/python3", "/usr/bin/python"},
	}
	candidates, ok := preferred[shell]
	if !ok {
		return "", fmt.Errorf("shell %q not permitted (allowed: bash, sh, python3)", shell)
	}
	for _, p := range candidates {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p, nil
		}
	}
	return exec.LookPath(shell)
}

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
		shell = "bash"
	}

	shellPath, err := resolveUnixShell(shell)
	if err != nil {
		return "", err
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.Command(shellPath, "-c", payload.Script)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	outBuf := newLimitedOutputBuffer(outputLimit)
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf

	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("start script: %w", err)
	}

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	select {
	case err := <-waitCh:
		if err != nil {
			return outBuf.String(), fmt.Errorf("exit %w", err)
		}
		return outBuf.String(), nil

	case <-ctx.Done():
		if cmd.Process != nil {
			// Kill the entire process group so background/child processes cannot survive timeout.
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		select {
		case <-waitCh:
		case <-time.After(2 * time.Second):
		}
		return outBuf.String() + fmt.Sprintf("\n[TIMEOUT after %s]", timeout), fmt.Errorf("script timed out")
	}
}
