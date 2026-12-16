package models

import "time"

type Service struct {
	ID           int       `json:"id"`
	AgentID      int       `json:"agent_id"`
	ServiceName  string    `json:"service_name"`
	ServiceState string    `json:"service_state"`
	DisplayName  string    `json:"display_name"`
	StartMode    string    `json:"start_mode"`
	CollectedAt  time.Time `json:"collected_at"`
}

type DriverInventoryRecord struct {
	ID          int       `json:"id"`
	AgentID     int       `json:"agent_id"`
	Name        string    `json:"name"`
	DisplayName string    `json:"display_name"`
	State       string    `json:"state"`
	StartMode   string    `json:"start_mode"`
	SizeBytes   *int64    `json:"size_bytes"`
	UsedBy      string    `json:"used_by"`
	CollectedAt time.Time `json:"collected_at"`
}

type StartupInventoryRecord struct {
	ID          int       `json:"id"`
	AgentID     int       `json:"agent_id"`
	Source      string    `json:"source"`
	Name        string    `json:"name"`
	Location    string    `json:"location"`
	State       string    `json:"state"`
	CollectedAt time.Time `json:"collected_at"`
}

type SourceInventorySurvey[T any] struct {
	Sources []SourceInventoryReport[T] `json:"sources"`
}

type SourceInventoryReport[T any] struct {
	Source string `json:"source"`
	State  string `json:"state"`
	Items  []T    `json:"items"`
}

type StartupSurvey = SourceInventorySurvey[StartupInventoryRecord]

type ScheduledTaskInventoryRecord struct {
	ID          int       `json:"id"`
	AgentID     int       `json:"agent_id"`
	Source      string    `json:"source"`
	Name        string    `json:"name"`
	Location    string    `json:"location"`
	Owner       string    `json:"owner"`
	Schedule    string    `json:"schedule"`
	State       string    `json:"state"`
	Line        int       `json:"line"`
	CollectedAt time.Time `json:"collected_at"`
}

type SoftwareInventorySnapshot[T any] struct {
	InventorySnapshotPage
	Rows     []T                            `json:"rows"`
	Sources  map[string]PackageSourceHealth `json:"sources,omitempty"`
	Platform string                         `json:"platform,omitempty"`
}
