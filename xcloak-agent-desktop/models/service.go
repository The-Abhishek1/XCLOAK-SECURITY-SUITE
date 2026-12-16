package models

type Service struct {
	DisplayName  string `json:"display_name,omitempty"`
	StartMode    string `json:"start_mode,omitempty"`
	AgentID      int    `json:"agent_id"`
	ServiceName  string `json:"service_name"`
	ServiceState string `json:"service_state"`
}
