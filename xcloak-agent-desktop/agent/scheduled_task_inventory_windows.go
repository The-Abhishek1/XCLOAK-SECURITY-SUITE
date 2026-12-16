package agent

import (
	"errors"
	"slices"
	"strings"
)

type windowsScheduledTask struct {
	TaskName string
	TaskPath string
	State    string
	Triggers string
}

func readScheduledTaskInventory() []scheduledTaskSource {
	const query = `Get-ScheduledTask -TaskPath '*' -TaskName '*' | Select-Object TaskName,TaskPath,@{Name='State'; Expression={[string]$_.State}},@{Name='Triggers'; Expression={($_.Triggers | ForEach-Object {$_.CimClass.CimClassName}) -join ','}}`
	items, err := readWindowsInventoryRows[windowsScheduledTask](query)
	var rows []scheduledTaskRecord
	if err == nil {
		rows, err = windowsScheduledTasks(items)
	}
	return []scheduledTaskSource{scheduledTaskOutcome("windows-scheduler", rows, err)}
}

func windowsScheduledTasks(items []windowsScheduledTask) ([]scheduledTaskRecord, error) {
	rows := make([]scheduledTaskRecord, 0, len(items))
	for _, task := range items {
		if strings.TrimSpace(task.TaskName) == "" || !strings.HasPrefix(task.TaskPath, "\\") || !strings.HasSuffix(task.TaskPath, "\\") {
			return nil, errors.New("Windows returned an invalid scheduled task name or folder")
		}
		var state string
		switch strings.ToLower(task.State) {
		case "ready", "3":
			state = "ready"
		case "running", "4":
			state = "running"
		case "queued", "2":
			state = "queued"
		case "disabled", "1":
			state = "disabled"
		default:
			state = "unknown"
		}
		var triggers []string
		for _, trigger := range strings.Split(task.Triggers, ",") {
			if trigger == "" {
				continue
			}
			kind := windowsTriggerName(trigger)
			if !slices.Contains(triggers, kind) {
				triggers = append(triggers, kind)
			}
		}
		slices.Sort(triggers)
		rows = append(rows, scheduledTaskRecord{
			Name: task.TaskName, Location: task.TaskPath, State: state, Schedule: strings.Join(triggers, ", "),
		})
	}
	return rows, nil
}

func windowsTriggerName(class string) string {
	switch class {
	case "MSFT_TaskBootTrigger":
		return "Boot"
	case "MSFT_TaskLogonTrigger":
		return "Logon"
	case "MSFT_TaskTimeTrigger":
		return "Time"
	case "MSFT_TaskDailyTrigger":
		return "Daily"
	case "MSFT_TaskWeeklyTrigger":
		return "Weekly"
	case "MSFT_TaskMonthlyTrigger", "MSFT_TaskMonthlyDOWTrigger":
		return "Monthly"
	case "MSFT_TaskEventTrigger":
		return "Event"
	case "MSFT_TaskIdleTrigger":
		return "Idle"
	case "MSFT_TaskRegistrationTrigger":
		return "Registration"
	case "MSFT_TaskSessionStateChangeTrigger":
		return "Session state change"
	default:
		return "Other"
	}
}
