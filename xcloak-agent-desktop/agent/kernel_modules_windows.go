package agent

import (
	"errors"
	"strings"
)

func readDriverInventory() ([]driverInventoryRecord, error) {
	type cimDriver struct {
		Name        string
		DisplayName string
		State       string
		StartMode   string
	}
	drivers, err := readWindowsSoftwareRows[cimDriver]("Win32_SystemDriver", "Name,DisplayName,State,StartMode")
	if err != nil {
		return nil, err
	}
	rows := make([]driverInventoryRecord, 0, len(drivers))
	for _, item := range drivers {
		if strings.TrimSpace(item.Name) == "" {
			return nil, errors.New("Windows returned a driver without a name")
		}
		rows = append(rows, driverInventoryRecord{Name: item.Name, DisplayName: item.DisplayName,
			State: strings.ToLower(item.State), StartMode: strings.ToLower(item.StartMode)})
	}
	return rows, nil
}
