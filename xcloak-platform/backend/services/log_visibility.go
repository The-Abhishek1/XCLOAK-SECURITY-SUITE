package services

import (
	"encoding/json"
	"slices"
)

const RestrictedLogMessage = "Raw message is restricted for viewer accounts."

var viewerLogFields = []string{"hostname", "severity", "auth_result", "event_id", "src_ip", "dst_ip", "dst_port", "process", "pid"}

func ViewerLogFieldNames() []string {
	return slices.Clone(viewerLogFields)
}

// ViewerLogFields returns scalar operational metadata from a stored event.
func ViewerLogFields(value string) string {
	var fields map[string]json.RawMessage
	if json.Unmarshal([]byte(value), &fields) != nil {
		return "{}"
	}
	view := make(map[string]json.RawMessage)
	for _, key := range viewerLogFields {
		if value := fields[key]; len(value) > 0 && value[0] != '{' && value[0] != '[' && string(value) != "null" {
			view[key] = value
		}
	}
	encoded, err := json.Marshal(view)
	if err != nil {
		return "{}"
	}
	return string(encoded)
}
