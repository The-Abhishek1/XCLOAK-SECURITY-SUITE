package agent

import "testing"

func TestScheduledTaskInventoryWindowsProjection(t *testing.T) {
	rows, err := windowsScheduledTasks([]windowsScheduledTask{
		{TaskName: "Local maintenance", TaskPath: "\\Maintenance\\", State: "Ready",
			Triggers: "MSFT_TaskDailyTrigger,MSFT_TaskLogonTrigger,MSFT_TaskDailyTrigger"},
		{TaskName: "Manual task", TaskPath: "\\", State: "1"},
	})
	if err != nil || len(rows) != 2 || rows[0].Schedule != "Daily, Logon" || rows[0].State != "ready" ||
		rows[1].Schedule != "" || rows[1].State != "disabled" {
		t.Fatalf("Windows scheduled tasks: %+v (%v)", rows, err)
	}
}
