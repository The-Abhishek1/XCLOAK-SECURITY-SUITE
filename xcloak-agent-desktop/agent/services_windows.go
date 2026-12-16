package agent

import (
	"errors"
	"strings"

	"xcloak-agent-desktop/models"
)

func readServiceInventory(agentID int) ([]models.Service, error) {
	type cimService struct {
		Name        string
		DisplayName string
		State       string
		StartMode   string
	}
	services, err := readWindowsSoftwareRows[cimService]("Win32_Service", "Name,DisplayName,State,StartMode")
	if err != nil {
		return nil, err
	}
	rows := make([]models.Service, 0, len(services))
	for _, item := range services {
		if strings.TrimSpace(item.Name) == "" {
			return nil, errors.New("Windows returned a service without a name")
		}
		rows = append(rows, models.Service{AgentID: agentID, ServiceName: item.Name, DisplayName: item.DisplayName,
			ServiceState: strings.ToLower(item.State), StartMode: strings.ToLower(item.StartMode)})
	}
	return rows, nil
}
