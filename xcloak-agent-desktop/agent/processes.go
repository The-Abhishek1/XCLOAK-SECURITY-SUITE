//go:build !windows

package agent

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"xcloak-agent-desktop/models"
)

func CollectProcesses(agentID int) error {
	processCollectionMu.Lock()
	defer processCollectionMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := buildPSCommand(ctx).Output()
	if ctx.Err() != nil {
		return fmt.Errorf("read process list: %w", ctx.Err())
	}
	if err != nil {
		return fmt.Errorf("read process list: %w", err)
	}
	processes, err := parsePS(agentID, string(out))
	if err != nil {
		return err
	}
	for i := range processes {
		process := &processes[i]
		process.Cmdline = readCmdline(process.PID)
		process.ExePath = readExePath(process.PID)
	}
	return sendProcessSnapshot(processes)
}

// parsePS reads the headerless process list. A partially decoded list must
// never replace the last good snapshot.
func parsePS(agentID int, raw string) ([]models.Process, error) {
	var processes []models.Process
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for line := 1; scanner.Scan(); line++ {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}
		if len(fields) < 6 {
			return nil, fmt.Errorf("incomplete process row on line %d", line)
		}
		pid, pidErr := strconv.ParseInt(fields[0], 10, 32)
		ppid, ppidErr := strconv.ParseInt(fields[1], 10, 32)
		if pidErr != nil || ppidErr != nil || pid <= 0 || ppid < 0 {
			return nil, fmt.Errorf("invalid process identifier on line %d", line)
		}
		processes = append(processes, models.Process{
			AgentID: agentID, PID: int(pid), PPID: int(ppid), Username: fields[2],
			CPUPercent: fields[3], MemPercent: fields[4], Name: strings.Join(fields[5:], " "),
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read process rows: %w", err)
	}
	return processes, nil
}

func readCmdline(pid int) string {
	file, err := os.Open(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return ""
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxProcessCommandBytes+1))
	if err != nil {
		return ""
	}
	return processCommandPreview(strings.ReplaceAll(string(data), "\x00", " "))
}

func readExePath(pid int) string {
	target, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	return target
}
