//go:build windows

package agent

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// CollectConnections on Windows uses netstat -ano (includes PID column) and
// resolves PID → process name via tasklist.
func CollectConnections(agentID int) error {
	connectionCollectionMu.Lock()
	defer connectionCollectionMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "netstat", "-ano").Output()
	if ctx.Err() != nil {
		return fmt.Errorf("read Windows socket table: %w", ctx.Err())
	}
	if err != nil {
		return fmt.Errorf("read Windows socket table: %w", err)
	}
	connections, err := parseWindowsSocketTable(string(out), agentID)
	if err != nil {
		return err
	}
	if len(connections) != 0 {
		pidNames := buildWindowsPIDNames()
		for i := range connections {
			connections[i].ProcessName = pidNames[connections[i].PID]
		}
	}
	return uploadConnectionSnapshot(connections)
}

// buildWindowsPIDNames runs tasklist /fo csv and returns a PID→name map.
func buildWindowsPIDNames() map[int]string {
	m := make(map[int]string)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "tasklist", "/fo", "csv", "/nh").Output()
	if err != nil {
		return m
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// CSV: "Image Name","PID","Session Name","Session#","Mem Usage"
		fields := splitCSV(line)
		if len(fields) < 2 {
			continue
		}
		name := strings.Trim(fields[0], "\"")
		pidStr := strings.Trim(fields[1], "\"")
		pid, err := strconv.Atoi(pidStr)
		if err != nil {
			continue
		}
		m[pid] = name
	}
	return m
}
