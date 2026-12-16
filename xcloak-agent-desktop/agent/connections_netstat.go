package agent

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"xcloak-agent-desktop/models"
)

// parseWindowsSocketTable accepts the numeric TCP and UDP rows produced by netstat -ano.
func parseWindowsSocketTable(output string, agentID int) ([]models.Connection, error) {
	var connections []models.Connection
	hasHeader := false
	for line, row := range strings.Split(output, "\n") {
		fields := strings.Fields(row)
		if len(fields) == 0 {
			continue
		}
		protocol := strings.ToUpper(fields[0])
		last := fields[len(fields)-1]
		if protocol != "TCP" && protocol != "UDP" {
			if len(fields) >= 4 && strings.EqualFold(last, "PID") {
				hasHeader = true
			}
			continue
		}
		expected := 5
		if protocol == "UDP" {
			expected = 4
		}
		if len(fields) != expected {
			return nil, fmt.Errorf("incomplete Windows socket entry on line %d", line+1)
		}
		_, localErr := netip.ParseAddrPort(fields[1])
		_, remoteErr := netip.ParseAddrPort(fields[2])
		pid, pidErr := strconv.Atoi(last)
		if localErr != nil || (remoteErr != nil && fields[2] != "*:*") || pidErr != nil || pid < 0 {
			return nil, fmt.Errorf("invalid Windows socket entry on line %d", line+1)
		}

		state := fields[3]
		if protocol == "UDP" {
			state = "CONNECTED"
			if fields[2] == "*:*" {
				state = "UNCONNECTED"
			}
		}
		connections = append(connections, models.Connection{
			AgentID: agentID, Protocol: protocol, LocalAddress: fields[1], RemoteAddress: fields[2], State: state, PID: pid,
		})
	}
	if len(connections) == 0 && !hasHeader {
		return nil, errors.New("unrecognized Windows socket table")
	}
	return connections, nil
}
