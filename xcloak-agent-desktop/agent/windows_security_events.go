package agent

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf16"

	"xcloak-agent-desktop/models"
)

const (
	windowsSecurityFilter = "(EventID=4624 or EventID=4625 or EventID=4648 or EventID=4634)"
	windowsSecurityLimit  = 500
)

type windowsSecurityEvent struct {
	EventID int    `xml:"System>EventID"`
	ID      uint64 `xml:"System>EventRecordID"`
	Time    struct {
		Value string `xml:"SystemTime,attr"`
	} `xml:"System>TimeCreated"`
	Data []struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:",chardata"`
	} `xml:"EventData>Data"`
}

type windowsSecurityCheckpoint struct {
	ID       uint64 `json:"record_id"`
	Recorded string `json:"recorded_at"`
}

type windowsSecurityQuery func(filter string, limit int, newestFirst bool) ([]windowsSecurityEvent, error)

func decodeWindowsSecurity(output []byte) ([]windowsSecurityEvent, error) {
	var byteOrder binary.ByteOrder
	switch {
	case bytes.HasPrefix(output, []byte{0xff, 0xfe}):
		output, byteOrder = output[2:], binary.LittleEndian
	case bytes.HasPrefix(output, []byte{0xfe, 0xff}):
		output, byteOrder = output[2:], binary.BigEndian
	case bytes.HasPrefix(output, []byte{'<', 0}):
		byteOrder = binary.LittleEndian
	case bytes.HasPrefix(output, []byte{0, '<'}):
		byteOrder = binary.BigEndian
	}
	if byteOrder != nil {
		if len(output)%2 != 0 {
			return nil, errors.New("incomplete UTF-16 Windows Security output")
		}
		characters := make([]uint16, len(output)/2)
		for i := range characters {
			characters[i] = byteOrder.Uint16(output[i*2:])
		}
		output = []byte(string(utf16.Decode(characters)))
	}
	output = bytes.TrimSpace(bytes.TrimPrefix(output, []byte{0xef, 0xbb, 0xbf}))
	if len(output) == 0 {
		return nil, nil
	}
	var envelope struct {
		XMLName xml.Name               `xml:"Events"`
		Events  []windowsSecurityEvent `xml:"Event"`
	}
	decoder := xml.NewDecoder(bytes.NewReader(output))
	if byteOrder != nil {
		decoder.CharsetReader = func(label string, input io.Reader) (io.Reader, error) {
			switch strings.ToLower(label) {
			case "utf-16", "utf-16le", "utf-16be":
				return input, nil // The output is already decoded to UTF-8.
			default:
				return nil, fmt.Errorf("unexpected Windows Security output encoding %q", label)
			}
		}
	}
	if err := decoder.Decode(&envelope); err != nil {
		return nil, fmt.Errorf("decode Windows Security events: %w", err)
	}
	for _, event := range envelope.Events {
		if event.ID == 0 || event.EventID == 0 {
			return nil, errors.New("Windows Security event has no event or record ID")
		}
		if _, err := time.Parse(time.RFC3339Nano, event.Time.Value); err != nil {
			return nil, fmt.Errorf("Windows Security record %d has an invalid timestamp: %w", event.ID, err)
		}
	}
	return envelope.Events, nil
}

func collectWindowsAuthLogs(agentID int, path string, query windowsSecurityQuery, deliver func([]models.Log) error) error {
	var checkpoint windowsSecurityCheckpoint
	saved, err := os.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(saved, &checkpoint); err != nil || checkpoint.ID == 0 {
			return errors.New("invalid Windows Security log checkpoint")
		}
		if _, err := time.Parse(time.RFC3339Nano, checkpoint.Recorded); err != nil {
			return errors.New("invalid Windows Security log checkpoint timestamp")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	var events []windowsSecurityEvent
	if checkpoint.ID > 0 {
		// Include the checkpoint record as an anchor even if it no longer matches
		// the filter. A reused record ID carries a different creation timestamp.
		filter := fmt.Sprintf("*[System[EventRecordID=%d or (%s and EventRecordID>%d)]]", checkpoint.ID, windowsSecurityFilter, checkpoint.ID)
		events, err = query(filter, windowsSecurityLimit+1, false)
		if err != nil {
			return err
		}
		if len(events) > 0 && events[0].ID == checkpoint.ID {
			if events[0].Time.Value != checkpoint.Recorded {
				checkpoint = windowsSecurityCheckpoint{}
			}
		} else {
			// The anchor can disappear through normal retention or a log clear.
			clears, err := query("*[System[EventID=1102]]", 1, true)
			if err != nil {
				return err
			}
			if len(clears) > 0 && clears[0].ID <= checkpoint.ID &&
				securityEventAfter(clears[0].Time.Value, checkpoint.Recorded) {
				checkpoint = windowsSecurityCheckpoint{}
			} else if len(events) == 0 {
				latest, err := query("*", 1, true)
				if err != nil {
					return err
				}
				if len(latest) == 0 || latest[0].ID < checkpoint.ID {
					checkpoint = windowsSecurityCheckpoint{}
				}
			}
		}
	}
	if checkpoint.ID == 0 {
		events, err = query("*[System["+windowsSecurityFilter+"]]", windowsSecurityLimit, true)
		if err != nil {
			return err
		}
		slices.Reverse(events)
	}

	logs := make([]models.Log, 0, len(events))
	next := checkpoint
	for _, event := range events {
		if event.ID <= next.ID {
			continue
		}
		logs = append(logs, models.Log{AgentID: agentID, LogSource: "Security", LogMessage: event.logMessage()})
		next = windowsSecurityCheckpoint{ID: event.ID, Recorded: event.Time.Value}
		if len(logs) == windowsSecurityLimit {
			break
		}
	}
	if len(logs) == 0 {
		if checkpoint.ID == 0 && len(saved) > 0 {
			// An empty reset channel has no valid record to store yet.
			return os.Remove(path)
		}
		return nil
	}
	if err := deliver(logs); err != nil {
		return err
	}
	return saveAuthLogCheckpoint(path, next)
}

func securityEventAfter(event, checkpoint string) bool {
	eventTime, _ := time.Parse(time.RFC3339Nano, event)
	checkpointTime, _ := time.Parse(time.RFC3339Nano, checkpoint)
	return eventTime.After(checkpointTime)
}

func (event windowsSecurityEvent) logMessage() string {
	var message strings.Builder
	fmt.Fprintf(&message, "Event ID: %d\nEvent Record ID: %d\nLog Name: Security\nTime Created: %s", event.EventID, event.ID, event.Time.Value)

	fields := map[string]string{
		"SubjectUserName": "Subject Account Name", "TargetUserName": "Target Account Name",
		"IpAddress": "Source Network Address", "IpPort": "Source Port",
		"WorkstationName": "Workstation Name", "LogonType": "Logon Type",
		"ProcessName": "Process Name", "AuthenticationPackageName": "Authentication Package",
		"Status": "Status", "SubStatus": "Sub Status",
	}
	for _, item := range event.Data {
		if label := fields[item.Name]; label != "" {
			value := strings.Join(strings.Fields(item.Value), " ")
			fmt.Fprintf(&message, "\n%s: %s", label, value)
		}
	}
	return message.String()
}
