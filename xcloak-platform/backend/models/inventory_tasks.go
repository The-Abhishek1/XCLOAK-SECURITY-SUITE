package models

func IsInventoryTask(taskType string) bool {
	switch taskType {
	case "collect_processes", "collect_connections", "collect_services", "collect_startup", "collect_drivers", "collect_kernel_modules", "collect_cron_jobs", "collect_scheduled_tasks", "collect_packages", "collect_users", "collect_auth_logs", "collect_file_hashes", "fim_scan":
		return true
	default:
		return false
	}
}
