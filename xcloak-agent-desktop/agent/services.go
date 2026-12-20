//go:build linux

package agent

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"xcloak-agent-desktop/models"
)

func readServiceInventory(agentID int) ([]models.Service, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "systemctl", "list-units", "--type=service", "--all", "--plain", "--full", "--no-pager", "--no-legend")
	output, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			if msg := strings.TrimSpace(string(exitErr.Stderr)); msg != "" {
				return nil, fmt.Errorf("%w: %s", err, msg)
			}
		}
		return nil, err
	}
	return parseSystemdServices(agentID, string(output))
}

func parseSystemdServices(agentID int, output string) ([]models.Service, error) {
	var services []models.Service
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}
		if len(fields) < 4 || !strings.HasSuffix(fields[0], ".service") {
			return nil, errors.New("unexpected systemd service record")
		}
		// SUB differentiates a running daemon from an active one-shot unit.
		state := fields[2]
		if state == "active" {
			state = fields[3]
		}
		services = append(services, models.Service{AgentID: agentID, ServiceName: fields[0], ServiceState: state, DisplayName: strings.Join(fields[4:], " ")})
	}
	return services, scanner.Err()
}
