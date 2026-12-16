//go:build !windows

package agent

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"xcloak-agent-desktop/models"
)

// CollectConnections reads the Linux socket tables and attaches visible process owners.
func CollectConnections(agentID int) error {
	connectionCollectionMu.Lock()
	defer connectionCollectionMu.Unlock()
	conns, err := collectConnectionsWithProc(agentID, "/proc/net", buildInodePIDMap(), buildPIDNameMap())
	if err != nil {
		return err
	}
	return uploadConnectionSnapshot(conns)
}

func collectConnectionsWithProc(agentID int, socketDir string, inodeMap map[string]int, pidNames map[int]string) ([]models.Connection, error) {
	var conns []models.Connection
	for _, entry := range []struct {
		name, protocol string
		optional       bool
	}{
		{"tcp", "tcp", false},
		{"tcp6", "tcp6", true},
		{"udp", "udp", false},
		{"udp6", "udp6", true},
	} {
		entries, err := parseProcNetFile(filepath.Join(socketDir, entry.name), entry.protocol, agentID, inodeMap, pidNames)
		if errors.Is(err, os.ErrNotExist) && entry.optional {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read socket table %s: %w", entry.name, err)
		}
		conns = append(conns, entries...)
	}
	return conns, nil
}

// buildInodePIDMap reads /proc/<pid>/fd/* symlinks (which point at
// socket:[inode]) to build an inode→PID lookup table.
func buildInodePIDMap() map[string]int {
	m := make(map[string]int)
	dirs, err := os.ReadDir("/proc")
	if err != nil {
		return m
	}
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		fdDir := filepath.Join("/proc", d.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			// links look like "socket:[12345678]"
			if strings.HasPrefix(link, "socket:[") && strings.HasSuffix(link, "]") {
				inode := link[8 : len(link)-1]
				if current, exists := m[inode]; !exists || pid < current {
					m[inode] = pid
				}
			}
		}
	}
	return m
}

// buildPIDNameMap reads /proc/<pid>/comm for every PID.
func buildPIDNameMap() map[int]string {
	m := make(map[int]string)
	dirs, _ := os.ReadDir("/proc")
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		data, err := os.ReadFile(filepath.Join("/proc", d.Name(), "comm"))
		if err != nil {
			continue
		}
		m[pid] = strings.TrimSpace(string(data))
	}
	return m
}

// parseProcNetFile reads a /proc/net/{tcp,udp,...} file and returns Connection
// entries. The kernel format is fixed-width hex columns.
func parseProcNetFile(path, proto string, agentID int, inodeMap map[string]int, pidNames map[int]string) ([]models.Connection, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	stateNames := map[string]string{
		"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV",
		"04": "FIN_WAIT1", "05": "FIN_WAIT2", "06": "TIME_WAIT",
		"07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK",
		"0A": "LISTEN", "0B": "CLOSING",
	}

	var conns []models.Connection
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		if err := sc.Err(); err != nil {
			return nil, err
		}
		return nil, errors.New("socket table has no header")
	}
	header := strings.Fields(sc.Text())
	if len(header) < 4 || header[0] != "sl" || header[1] != "local_address" ||
		(header[2] != "rem_address" && header[2] != "remote_address") || header[3] != "st" {
		return nil, errors.New("unrecognized socket table header")
	}
	for line := 2; sc.Scan(); line++ {
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			return nil, fmt.Errorf("incomplete socket entry on line %d", line)
		}
		local := hexToAddr(fields[1])
		remote := hexToAddr(fields[2])
		rawState := strings.ToUpper(fields[3])
		if _, err := strconv.ParseUint(rawState, 16, 8); err != nil || len(rawState) != 2 || local == "" || remote == "" {
			return nil, fmt.Errorf("invalid socket entry on line %d", line)
		}
		state := stateNames[rawState]
		if state == "" {
			state = rawState
		}
		if strings.HasPrefix(proto, "udp") {
			state = "UNCONNECTED"
			if rawState == "01" {
				state = "CONNECTED"
			}
		}
		inode := fields[9]
		pid := inodeMap[inode]
		name := pidNames[pid]

		c := models.Connection{
			AgentID:       agentID,
			Protocol:      proto,
			LocalAddress:  local,
			RemoteAddress: remote,
			State:         state,
			PID:           pid,
			ProcessName:   name,
		}
		if pid > 0 {
			if exe, err := os.Readlink(filepath.Join("/proc", strconv.Itoa(pid), "exe")); err == nil {
				c.ProcessPath = exe
			}
		}
		conns = append(conns, c)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return conns, nil
}

// /proc lists addresses as native-endian words and the port as a hex number.
func hexToAddr(s string) string {
	address, portHex, ok := strings.Cut(s, ":")
	if !ok || (len(address) != 8 && len(address) != 32) || len(portHex) != 4 {
		return ""
	}
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return ""
	}
	var raw [16]byte
	for index := 0; index < len(address)/8; index++ {
		word, err := strconv.ParseUint(address[index*8:index*8+8], 16, 32)
		if err != nil {
			return ""
		}
		binary.NativeEndian.PutUint32(raw[index*4:index*4+4], uint32(word))
	}
	ip := netip.AddrFrom16(raw)
	if len(address) == 8 {
		ip = netip.AddrFrom4([4]byte(raw[:4]))
	}
	return netip.AddrPortFrom(ip, uint16(port)).String()
}
