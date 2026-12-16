package models

type TaskResult struct {
	TaskID int    `json:"task_id"`
	Result string `json:"result"`
	Status string `json:"status,omitempty"`
}
