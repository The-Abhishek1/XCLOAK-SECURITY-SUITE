//go:build !windows

package agent

import (
	"context"
	"os"
	"os/exec"
)

func buildPSCommand(ctx context.Context) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "ps", "-eww", "-o", "pid,ppid,user:64,pcpu,pmem,comm", "--no-headers")
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	return cmd
}
