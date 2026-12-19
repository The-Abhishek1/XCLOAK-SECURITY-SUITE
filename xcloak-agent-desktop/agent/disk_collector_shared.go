package agent

// DiskUsage represents filesystem capacity metrics reported to /api/agents/disk_usage.
type DiskUsage struct {
	AgentID    int     `json:"agent_id"`
	MountPoint string  `json:"mount_point"`
	Device     string  `json:"device"`
	FSType     string  `json:"fs_type"`
	TotalGB    float64 `json:"total_gb"`
	UsedGB     float64 `json:"used_gb"`
	FreeGB     float64 `json:"free_gb"`
	UsedPct    float64 `json:"used_pct"`
}
