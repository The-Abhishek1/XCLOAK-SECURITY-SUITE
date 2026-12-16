package agent

import (
	"bytes"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf16"

	"xcloak-agent-desktop/models"
)

func parseCIMProcesses(agentID int, output []byte) ([]models.Process, error) {
	var rows []struct {
		PID     *int   `json:"ProcessId"`
		PPID    int    `json:"ParentProcessId"`
		Name    string `json:"Name"`
		Cmdline string `json:"CommandLine"`
		ExePath string `json:"ExecutablePath"`
	}
	if err := json.Unmarshal(bytes.TrimPrefix(output, []byte{0xef, 0xbb, 0xbf}), &rows); err != nil {
		return nil, errors.New("invalid CIM process output")
	}
	processes := make([]models.Process, 0, len(rows))
	for _, row := range rows {
		if row.PID == nil || *row.PID < 0 || int64(*row.PID) > 2147483647 || row.PPID < 0 || int64(row.PPID) > 2147483647 {
			return nil, errors.New("invalid CIM process identifiers")
		}
		if *row.PID == 0 {
			continue
		}
		if strings.TrimSpace(row.Name) == "" {
			return nil, errors.New("CIM process name is missing")
		}
		processes = append(processes, models.Process{
			AgentID: agentID, PID: *row.PID, PPID: row.PPID, Name: row.Name,
			Cmdline: processCommandPreview(row.Cmdline), ExePath: row.ExePath,
		})
	}
	return processes, nil
}

func parseWMICProcesses(agentID int, output []byte) ([]models.Process, error) {
	text, err := decodeWMICProcessText(output)
	if err != nil {
		return nil, err
	}
	reader := csv.NewReader(strings.NewReader(text))
	reader.TrimLeadingSpace = true
	headers, err := reader.Read()
	if err != nil {
		return nil, errors.New("WMIC process header is missing")
	}
	index := make(map[string]int)
	for i, name := range headers {
		index[strings.ToLower(strings.TrimSpace(name))] = i
	}
	for _, required := range []string{"processid", "parentprocessid", "name", "commandline", "executablepath"} {
		if _, exists := index[required]; !exists {
			return nil, fmt.Errorf("WMIC process header is missing %s", required)
		}
	}
	var processes []models.Process
	for {
		row, err := reader.Read()
		if errors.Is(err, io.EOF) {
			return processes, nil
		}
		if err != nil {
			return nil, errors.New("invalid WMIC process row")
		}
		pid, pidErr := strconv.ParseInt(strings.TrimSpace(row[index["processid"]]), 10, 32)
		ppid, ppidErr := strconv.ParseInt(strings.TrimSpace(row[index["parentprocessid"]]), 10, 32)
		if pidErr != nil || ppidErr != nil || pid < 0 || ppid < 0 {
			return nil, errors.New("invalid WMIC process identifiers")
		}
		if pid == 0 {
			continue
		}
		name := row[index["name"]]
		if strings.TrimSpace(name) == "" {
			return nil, errors.New("WMIC process name is missing")
		}
		processes = append(processes, models.Process{
			AgentID: agentID, PID: int(pid), PPID: int(ppid), Name: name,
			Cmdline: processCommandPreview(row[index["commandline"]]), ExePath: row[index["executablepath"]],
		})
	}
}

func decodeWMICProcessText(output []byte) (string, error) {
	if bytes.HasPrefix(output, []byte{0xff, 0xfe}) {
		output = output[2:]
		if len(output)%2 != 0 {
			return "", errors.New("incomplete UTF-16 WMIC process output")
		}
		codes := make([]uint16, len(output)/2)
		for i := range codes {
			codes[i] = binary.LittleEndian.Uint16(output[i*2:])
		}
		return strings.ReplaceAll(string(utf16.Decode(codes)), "\r\r\n", "\r\n"), nil
	}
	return strings.ReplaceAll(string(bytes.TrimPrefix(output, []byte{0xef, 0xbb, 0xbf})), "\r\r\n", "\r\n"), nil
}
