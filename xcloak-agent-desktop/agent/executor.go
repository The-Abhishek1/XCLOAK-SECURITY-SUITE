package agent

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"xcloak-agent-desktop/models"
)

const taskTimeout = 5 * time.Minute

// ExecuteTask runs a server-dispatched task and submits its result. Unlike
// the autonomous collectors (see collector.go's runSafe), this used to have
// no panic recovery at all — a panic in any runTask branch (kill_process,
// isolate_host, anything) would crash the entire agent process, not just
// this task. Both layers below recover: the inner goroutine (where runTask
// actually executes) reports the panic as a failed result instead of
// propagating it, and the outer defer is a second line of defense for
// anything in this function itself.
func ExecuteTask(task models.AgentTask) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("ExecuteTask panicked", "task_id", task.ID, "task_type", task.TaskType, "panic", r)
		}
	}()

	done := make(chan string, 1)

	go func() {
		defer func() {
			if r := recover(); r != nil {
				slog.Error("task panicked", "task_id", task.ID, "task_type", task.TaskType, "panic", r)
				done <- fmt.Sprintf("task failed: panic: %v", r)
			}
		}()
		done <- runTask(task)
	}()

	var output string

	select {
	case output = <-done:
	case <-time.After(taskTimeout):
		output = fmt.Sprintf("task timed out after %s", taskTimeout)
		slog.Warn("task timed out", "task_id", task.ID, "task_type", task.TaskType, "timeout", taskTimeout)
	}

	submitResult(task.ID, output, taskResultStatus(task.TaskType, output))
}

func taskResultStatus(taskType, output string) string {
	status := ""
	switch taskType {
	case "collect_processes", "collect_connections", "collect_services", "collect_startup", "collect_drivers", "collect_kernel_modules", "collect_cron_jobs", "collect_scheduled_tasks", "collect_packages", "collect_users", "collect_auth_logs", "collect_file_hashes", "fim_scan":
		status = "completed"
		if strings.HasPrefix(output, "inventory failed: ") || strings.HasPrefix(output, "task failed: ") ||
			strings.HasPrefix(output, "task timed out ") {
			status = "failed"
		}
	case "isolate_host":
		status = "failed"
		if output == "host isolated" {
			status = "completed"
		}
	}
	return status
}

func runTask(task models.AgentTask) string {

	switch task.TaskType {

	case "collect_processes":
		if err := CollectProcesses(task.AgentID); err != nil {
			return "inventory failed: " + err.Error()
		}
		return "process inventory delivered"

	case "collect_connections":
		if err := CollectConnections(task.AgentID); err != nil {
			return "inventory failed: " + err.Error()
		}
		return "connection inventory delivered"

	case "collect_services":
		if err := CollectServices(task.AgentID); err != nil {
			return "inventory failed: " + err.Error()
		}
		return "service inventory delivered"

	case "collect_packages", "vulnerability_scan":
		if err := CollectPackages(task.AgentID); err != nil {
			return "inventory failed: " + err.Error()
		}
		return "package inventory delivered"

	case "collect_users":
		if err := CollectUsers(task.AgentID); err != nil {
			return "inventory failed: " + err.Error()
		}
		return "user inventory delivered"

	case "collect_auth_logs":
		if err := CollectAuthLogs(task.AgentID); err != nil {
			return "task failed: auth log check: " + err.Error()
		}
		return "auth log check completed"

	case "kill_process":
		if err := KillProcess(task); err != nil {
			return "kill_process failed: " + err.Error()
		}
		return "process terminated"

	case "collect_file":
		CollectFile(task)
		return "file collected"

	case "isolate_host":
		if err := IsolateHost(task); err != nil {
			return "isolate failed: " + err.Error()
		}
		return "host isolated"

	case "quarantine_file":
		if err := QuarantineFile(task); err != nil {
			return "quarantine failed: " + err.Error()
		}
		return "file quarantined"

	case "execute_script":
		result, err := ExecuteScript(task)
		if err != nil {
			return err.Error() + "\n" + result
		}
		return result

	case "collect_file_hashes":
		hashes := CollectFileHashes(task.AgentID)
		if err := SendFileHashes(hashes); err != nil {
			return "inventory failed: " + err.Error()
		}
		return fmt.Sprintf("%d file hashes delivered", len(hashes))

	case "scan_yara":
		var payload models.TaskPayload
		if err := json.Unmarshal(task.Payload, &payload); err != nil {
			return "invalid scan_yara payload: " + err.Error()
		}
		// Empty path means "scan default targets" (scheduled/automatic
		// scans dispatch with payload {}) — see ScanWithYara.
		matches := ScanWithYara(task.AgentID, payload.Path)
		SendYaraMatches(matches)
		return fmt.Sprintf("YARA matches found: %d", len(matches))

	case "fim_scan":
		count, err := RunFIMScan(task.AgentID, task.Payload)
		if err != nil {
			return "inventory failed: " + err.Error()
		}
		return fmt.Sprintf("FIM scan delivered for %d files", count)

	// apply_firewall_rules: translate XCloak rules into iptables commands.
	case "apply_firewall_rules":
		result, err := ApplyFirewallRules(task)
		if err != nil {
			return "firewall sync failed: " + err.Error()
		}
		return result

	// restore_file: move a quarantined file back to its original path.
	case "restore_file":
		return RestoreQuarantinedFile(task)

	case "collect_cron_jobs", "collect_scheduled_tasks":
		if err := CollectScheduledTasks(task.AgentID); err != nil {
			return "inventory failed: " + err.Error()
		}
		return "scheduled-task inventory delivered"

	case "collect_kernel_modules", "collect_drivers":
		if err := CollectKernelModules(task.AgentID); err != nil {
			return "inventory failed: " + err.Error()
		}
		return "driver inventory delivered"

	case "collect_startup":
		if err := CollectStartup(task.AgentID); err != nil {
			return "inventory failed: " + err.Error()
		}
		return "startup inventory delivered"

	case "collect_suid_binaries":
		CollectSUIDBinaries(task.AgentID)
		return "SUID/SGID binary scan completed"

	case "collect_disk_usage":
		CollectDiskUsage(task.AgentID)
		return "disk usage collected"

	default:
		return "unknown task type: " + task.TaskType
	}
}

func submitResult(taskID int, output string, status string) {

	result := models.TaskResult{
		TaskID: taskID,
		Result: output,
		Status: status,
	}

	body, _ := json.Marshal(result)

	resp, err := authPost("/api/tasks/result", body)
	if err != nil {
		slog.Error("failed sending task result", "task_id", taskID, "err", err)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		slog.Warn("task result rejected", "task_id", taskID, "http_status", resp.StatusCode)
		return
	}
	slog.Info("task result submitted", "task_id", taskID)
}
