package agent

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"strings"

	"xcloak-agent-desktop/models"
)

// macosPolicyEvidence carries macOS-specific security posture signals alongside
// the cross-platform fields in desktopPosture.
type macosPolicyEvidence struct {
	FileVaultEnabled    *bool `json:"filevault_enabled,omitempty"`
	GatekeeperEnabled   *bool `json:"gatekeeper_enabled,omitempty"`
	SIPEnabled          *bool `json:"sip_enabled,omitempty"`
	AppFirewallEnabled  *bool `json:"app_firewall_enabled,omitempty"`
	StealthModeEnabled  *bool `json:"stealth_mode_enabled,omitempty"`
}

// parseMacOSProcesses parses the output of:
//
//	ps -axo pid=,ppid=,user=,%cpu=,%mem=,comm=
//
// and an optional second map of pid -> full command line from:
//
//	ps -axo pid=,args=
func parseMacOSProcesses(agentID int, summaryRaw, argsRaw string) ([]models.Process, error) {
	cmdlines := make(map[int]string)
	for _, line := range strings.Split(argsRaw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		idx := strings.IndexAny(line, " \t")
		if idx <= 0 {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(line[:idx]))
		if err != nil {
			continue
		}
		cmdlines[pid] = processCommandPreview(strings.TrimSpace(line[idx:]))
	}

	var procs []models.Process
	for _, line := range strings.Split(summaryRaw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil {
			continue
		}
		ppid, _ := strconv.Atoi(fields[1])
		user := fields[2]
		cpuPct := fields[3]
		memPct := fields[4]
		commPath := strings.Join(fields[5:], " ")
		name := filepath.Base(commPath)
		exePath := ""
		if strings.HasPrefix(commPath, "/") {
			exePath = commPath
		}
		cmdline := cmdlines[pid]
		if cmdline == "" {
			cmdline = commPath
		}
		procs = append(procs, models.Process{
			AgentID:    agentID,
			PID:        pid,
			PPID:       ppid,
			Name:       name,
			Cmdline:    cmdline,
			Username:   user,
			CPUPercent: cpuPct,
			MemPercent: memPct,
			ExePath:    exePath,
		})
	}
	return procs, nil
}

// parseMacOSLsof parses machine-readable output of:
//
//	lsof -nP -iTCP -iUDP -F pcnPtTn
//
// Field prefixes emitted by lsof -F:
//   p = PID, c = command name, P = protocol (TCP/UDP), n = socket name (local->remote),
//   T = TCP/TPI info (e.g. "TST=LISTEN", "TST=ESTABLISHED").
func parseMacOSLsof(agentID int, raw string) []models.Connection {
	var (
		conns   []models.Connection
		curPID  int
		curComm string
		curConn *models.Connection
	)
	flush := func() {
		if curConn != nil && curConn.LocalAddress != "" {
			if curConn.State == "" && strings.EqualFold(curConn.Protocol, "udp") {
				curConn.State = "UNCONN"
			}
			conns = append(conns, *curConn)
		}
		curConn = nil
	}

	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		if len(line) < 2 {
			continue
		}
		tag := line[0]
		val := line[1:]
		switch tag {
		case 'p':
			flush()
			curPID, _ = strconv.Atoi(val)
			curComm = ""
		case 'c':
			curComm = val
		case 'f':
			flush()
			curConn = &models.Connection{
				AgentID:     agentID,
				PID:         curPID,
				ProcessName: curComm,
			}
		case 'P':
			if curConn == nil {
				curConn = &models.Connection{AgentID: agentID, PID: curPID, ProcessName: curComm}
			}
			curConn.Protocol = strings.ToLower(val)
		case 'n':
			if curConn == nil {
				curConn = &models.Connection{AgentID: agentID, PID: curPID, ProcessName: curComm}
			}
			if left, right, ok := strings.Cut(val, "->"); ok {
				curConn.LocalAddress = left
				curConn.RemoteAddress = right
			} else {
				curConn.LocalAddress = val
				curConn.RemoteAddress = "0.0.0.0:0"
			}
		case 'T':
			if curConn != nil && strings.HasPrefix(val, "ST=") {
				curConn.State = strings.TrimPrefix(val, "ST=")
			}
		}
	}
	flush()
	return conns
}

// parseMacOSLaunchctlList parses `launchctl list` output:
//
//	PID	Status	Label
//	123	0	com.xcloak.agent
//	-	0	com.apple.Finder
func parseMacOSLaunchctlList(agentID int, raw string) []models.Service {
	var services []models.Service
	for i, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		if i == 0 && fields[0] == "PID" && fields[2] == "Label" {
			continue
		}
		pidStr := fields[0]
		label := strings.Join(fields[2:], " ")
		state := "stopped"
		if pidStr != "-" {
			if pid, err := strconv.Atoi(pidStr); err == nil && pid > 0 {
				state = "running"
			}
		}
		services = append(services, models.Service{
			AgentID:      agentID,
			ServiceName:  label,
			DisplayName:  label,
			ServiceState: state,
			StartMode:    "launchd",
		})
	}
	return services
}

type macOSLaunchdPlist struct {
	Label            string
	Program          string
	RunAtLoad        bool
	Disabled         bool
	StartInterval    int
	HasCalendar      bool
	KeepAlive        bool
}

// parseMacOSLaunchdPlist parses an XML macOS launchd .plist file without external dependencies.
func parseMacOSLaunchdPlist(data []byte) (macOSLaunchdPlist, bool) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	var (
		out        macOSLaunchdPlist
		inDict     int
		currentKey string
		inProgArgs bool
	)
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return out, false
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "dict":
				inDict++
				if inDict == 2 && currentKey == "StartCalendarInterval" {
					out.HasCalendar = true
				}
			case "array":
				if inDict == 1 && currentKey == "ProgramArguments" {
					inProgArgs = true
				}
				if inDict == 1 && currentKey == "StartCalendarInterval" {
					out.HasCalendar = true
				}
			case "key":
				if inDict == 1 {
					var k string
					if err := dec.DecodeElement(&k, &t); err == nil {
						currentKey = k
					}
				}
			case "string":
				var v string
				if err := dec.DecodeElement(&v, &t); err == nil {
					if inDict == 1 {
						switch {
						case currentKey == "Label":
							out.Label = strings.TrimSpace(v)
						case currentKey == "Program":
							out.Program = strings.TrimSpace(v)
						case inProgArgs && out.Program == "":
							out.Program = strings.TrimSpace(v)
						}
					}
				}
			case "integer":
				if inDict == 1 && currentKey == "StartInterval" {
					var v string
					if err := dec.DecodeElement(&v, &t); err == nil {
						out.StartInterval, _ = strconv.Atoi(strings.TrimSpace(v))
					}
				}
			case "true":
				if inDict == 1 {
					switch currentKey {
					case "RunAtLoad":
						out.RunAtLoad = true
					case "Disabled":
						out.Disabled = true
					case "KeepAlive":
						out.KeepAlive = true
					}
				}
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "dict":
				if inDict > 0 {
					inDict--
				}
			case "array":
				inProgArgs = false
			}
		}
	}
	return out, out.Label != "" || out.Program != ""
}

// parseMacOSAppInfoPlist extracts bundle identifier, display name, and version
// from an XML Info.plist inside /Applications/*.app/Contents/Info.plist.
func parseMacOSAppInfoPlist(data []byte) (bundleID, name, version string) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	var (
		inDict     int
		currentKey string
		display    string
		cfName     string
		shortVer   string
		bundleVer  string
	)
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "dict":
				inDict++
			case "key":
				if inDict == 1 {
					var k string
					if err := dec.DecodeElement(&k, &t); err == nil {
						currentKey = k
					}
				}
			case "string":
				if inDict == 1 {
					var v string
					if err := dec.DecodeElement(&v, &t); err == nil {
						v = strings.TrimSpace(v)
						switch currentKey {
						case "CFBundleIdentifier":
							bundleID = v
						case "CFBundleDisplayName":
							display = v
						case "CFBundleName":
							cfName = v
						case "CFBundleShortVersionString":
							shortVer = v
						case "CFBundleVersion":
							bundleVer = v
						}
					}
				}
			}
		case xml.EndElement:
			if t.Name.Local == "dict" && inDict > 0 {
				inDict--
			}
		}
	}
	name = display
	if name == "" {
		name = cfName
	}
	version = shortVer
	if version == "" {
		version = bundleVer
	}
	return bundleID, name, version
}

// parseMacOSBrewVersions parses `brew list --versions` (and `brew list --cask --versions`).
func parseMacOSBrewVersions(raw, source string) []models.Package {
	var pkgs []models.Package
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		pkgs = append(pkgs, models.Package{
			PackageName: fields[0],
			Version:     fields[len(fields)-1],
			Source:      source,
		})
	}
	return pkgs
}

// parseMacOSPkgInfo parses `pkgutil --pkg-info <id>` key-value output.
func parseMacOSPkgInfo(raw string) (pkgID, version string) {
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "package-id":
			pkgID = v
		case "version":
			version = v
		}
	}
	return pkgID, version
}

// parseMacOSDsclUsers parses `dscl . -list /Users UniqueID`.
func parseMacOSDsclUsers(raw string) map[string]int {
	users := make(map[string]int)
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		uid, err := strconv.Atoi(fields[1])
		if err != nil {
			continue
		}
		users[fields[0]] = uid
	}
	return users
}

// parseMacOSDsclUserAttr extracts single-value attributes from `dscl . -read /Users/<name> ...`.
func parseMacOSDsclUserAttr(raw string) map[string]string {
	attrs := make(map[string]string)
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k != "" && v != "" {
			attrs[k] = v
		}
	}
	return attrs
}

// parseMacOSUnifiedLogNDJSON parses `log show --style ndjson` output into models.Log
// records with deterministic EventUIDs for backend deduplication.
func parseMacOSUnifiedLogNDJSON(agentID int, raw string) []models.Log {
	var logs []models.Log
	scanner := bufio.NewScanner(strings.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || line[0] != '{' {
			continue
		}
		var entry struct {
			Timestamp    string `json:"timestamp"`
			ProcessImage string `json:"processImagePath"`
			Subsystem    string `json:"subsystem"`
			EventMessage string `json:"eventMessage"`
			ProcessID    int    `json:"processID"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		msg := strings.TrimSpace(entry.EventMessage)
		if msg == "" {
			continue
		}
		proc := filepath.Base(entry.ProcessImage)
		if proc == "" || proc == "." {
			proc = entry.Subsystem
		}
		if proc == "" {
			proc = "unified_log"
		}
		formatted := fmt.Sprintf("%s %s[%d]: %s", entry.Timestamp, proc, entry.ProcessID, msg)
		sum := sha256.Sum256([]byte(formatted))
		logs = append(logs, models.Log{
			AgentID:    agentID,
			LogSource:  "macos_unified_auth",
			LogMessage: formatted,
			EventUID:   "macos-" + hex.EncodeToString(sum[:16]),
		})
	}
	return logs
}

func parseMacOSFileVault(raw string) *bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(lower, "filevault is on"):
		v := true
		return &v
	case strings.Contains(lower, "filevault is off"):
		v := false
		return &v
	default:
		return nil
	}
}

func parseMacOSGatekeeper(raw string) *bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(lower, "assessments enabled"):
		v := true
		return &v
	case strings.Contains(lower, "assessments disabled"):
		v := false
		return &v
	default:
		return nil
	}
}

func parseMacOSSIP(raw string) *bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(lower, "enabled"):
		v := true
		return &v
	case strings.Contains(lower, "disabled"):
		v := false
		return &v
	default:
		return nil
	}
}

func parseMacOSFirewallState(raw string) *bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(lower, "enabled") || strings.Contains(lower, "state = 1") || strings.Contains(lower, "state = 2"):
		v := true
		return &v
	case strings.Contains(lower, "disabled") || strings.Contains(lower, "state = 0"):
		v := false
		return &v
	default:
		return nil
	}
}

// parseMacOSLoadAvg parses `sysctl -n vm.loadavg` (e.g. "{ 1.42 1.38 1.29 }").
func parseMacOSLoadAvg(raw string) (l1, l5, l15 float64, ok bool) {
	cleaned := strings.Trim(strings.TrimSpace(raw), "{}")
	fields := strings.Fields(cleaned)
	if len(fields) < 3 {
		return 0, 0, 0, false
	}
	v1, err1 := strconv.ParseFloat(fields[0], 64)
	v5, err5 := strconv.ParseFloat(fields[1], 64)
	v15, err15 := strconv.ParseFloat(fields[2], 64)
	if err1 != nil || err5 != nil || err15 != nil {
		return 0, 0, 0, false
	}
	return v1, v5, v15, true
}

// parseMacOSDiskDF parses POSIX `df -kP` output on macOS into DiskUsage rows.
func parseMacOSDiskDF(agentID int, raw string) []DiskUsage {
	var usages []DiskUsage
	seen := make(map[string]bool)
	for i, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		device := fields[0]
		if !strings.HasPrefix(device, "/dev/") {
			continue
		}
		totalKB, err1 := strconv.ParseFloat(fields[1], 64)
		usedKB, err2 := strconv.ParseFloat(fields[2], 64)
		availKB, err3 := strconv.ParseFloat(fields[3], 64)
		if err1 != nil || err2 != nil || err3 != nil || totalKB <= 0 {
			continue
		}
		mount := strings.Join(fields[5:], " ")
		if seen[mount] {
			continue
		}
		seen[mount] = true
		const kbPerGB = 1e6
		usedPct := (usedKB / totalKB) * 100
		usages = append(usages, DiskUsage{
			AgentID:    agentID,
			MountPoint: mount,
			Device:     device,
			FSType:     "apfs",
			TotalGB:    totalKB / kbPerGB,
			UsedGB:     usedKB / kbPerGB,
			FreeGB:     availKB / kbPerGB,
			UsedPct:    usedPct,
		})
	}
	return usages
}

// parseMacOSKextstat parses `kextstat` / `kmutil showloaded` tabular output.
func parseMacOSKextstat(raw string) []driverInventoryRecord {
	var rows []driverInventoryRecord
	for i, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || (i == 0 && strings.Contains(line, "Index")) {
			continue
		}
		fields := strings.Fields(line)
		// Columns: Index Refs Address Size Wired Name (Version) UUID <Linked Against>
		if len(fields) < 6 {
			continue
		}
		name := fields[5]
		if name == "" {
			continue
		}
		var sizePtr *int64
		if sz, err := strconv.ParseInt(fields[3], 0, 64); err == nil && sz > 0 {
			sizePtr = &sz
		}
		rows = append(rows, driverInventoryRecord{
			Name:        name,
			DisplayName: name,
			State:       "loaded",
			StartMode:   "kext",
			SizeBytes:   sizePtr,
		})
	}
	return rows
}

// parseMacOSUSBProfilerJSON parses `system_profiler SPUSBDataType -json` output.
func parseMacOSUSBProfilerJSON(raw []byte) ([]desktopUSBDevice, error) {
	var doc struct {
		Buses []map[string]any `json:"SPUSBDataType"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	var devices []desktopUSBDevice
	var walk func(items []any)
	walk = func(items []any) {
		for _, item := range items {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if children, ok := m["_items"].([]any); ok {
				walk(children)
			}
			// Only emit actual USB devices (those with vendor_id / product_id), skipping root hubs.
			vendorID, _ := m["vendor_id"].(string)
			productID, _ := m["product_id"].(string)
			if vendorID == "" && productID == "" {
				continue
			}
			name, _ := m["_name"].(string)
			serial, _ := m["serial_num"].(string)
			location, _ := m["location_id"].(string)
			identity := fmt.Sprintf("usb:%s:%s:%s:%s", vendorID, productID, serial, location)
			devices = append(devices, desktopUSBEntry(identity, name))
		}
	}
	for _, bus := range doc.Buses {
		if children, ok := bus["_items"].([]any); ok {
			walk(children)
		}
	}
	return devices, nil
}

// buildMacOSPFRules renders validated pf.conf rules for the dedicated
// /etc/pf.anchors/com.xcloak anchor.
func buildMacOSPFRules(payload FirewallSyncPayload) ([]string, error) {
	var lines []string
	lines = append(lines, "# Managed by Xcloak Security Suite — do not edit manually")
	lines = append(lines, "pass quick on lo0 all")

	if payload.AllowManage != "" {
		if !isValidPFAddress(payload.AllowManage) {
			return nil, fmt.Errorf("invalid allow_manage IP: %q", payload.AllowManage)
		}
		lines = append(lines,
			fmt.Sprintf("pass in quick from %s to any", payload.AllowManage),
			fmt.Sprintf("pass out quick from any to %s", payload.AllowManage),
		)
	}

	for _, r := range payload.Rules {
		ruleLines, err := macOSPFRuleLines(r)
		if err != nil {
			return nil, fmt.Errorf("rule %d (%s): %w", r.ID, r.Name, err)
		}
		lines = append(lines, ruleLines...)
	}

	if strings.EqualFold(payload.DefaultAction, "deny") {
		lines = append(lines, "block in all")
	}
	return lines, nil
}

func macOSPFRuleLines(r SyncRule) ([]string, error) {
	action := "block drop"
	switch strings.ToLower(strings.TrimSpace(r.Action)) {
	case "allow", "accept", "pass":
		action = "pass"
	case "deny", "drop", "block", "reject":
		action = "block drop"
	default:
		return nil, fmt.Errorf("unsupported action %q", r.Action)
	}

	dirs := []string{"in", "out"}
	switch strings.ToLower(strings.TrimSpace(r.Direction)) {
	case "in", "inbound":
		dirs = []string{"in"}
	case "out", "outbound":
		dirs = []string{"out"}
	case "", "both":
		dirs = []string{"in", "out"}
	default:
		return nil, fmt.Errorf("unsupported direction %q", r.Direction)
	}

	proto := strings.ToLower(strings.TrimSpace(r.Protocol))
	protoClause := ""
	switch proto {
	case "", "any", "all":
		protoClause = ""
	case "tcp", "udp", "icmp":
		protoClause = " proto " + proto
	default:
		return nil, fmt.Errorf("unsupported protocol %q", r.Protocol)
	}

	src := "any"
	if r.SourceIP != "" && r.SourceIP != "0.0.0.0/0" && r.SourceIP != "::/0" && r.SourceIP != "*" {
		if !isValidPFAddress(r.SourceIP) {
			return nil, fmt.Errorf("invalid source_ip %q", r.SourceIP)
		}
		src = r.SourceIP
	}
	dst := "any"
	if r.DestinationIP != "" && r.DestinationIP != "0.0.0.0/0" && r.DestinationIP != "::/0" && r.DestinationIP != "*" {
		if !isValidPFAddress(r.DestinationIP) {
			return nil, fmt.Errorf("invalid destination_ip %q", r.DestinationIP)
		}
		dst = r.DestinationIP
	}

	portClause := ""
	if spec := effectivePortSpec(r); spec != "" {
		pfPort, err := formatPFPortSpec(spec)
		if err != nil {
			return nil, err
		}
		if protoClause == "" {
			protoClause = " proto tcp"
		}
		portClause = " port " + pfPort
	}

	logClause := ""
	if r.LogEnabled {
		logClause = " log"
	}

	var out []string
	for _, dir := range dirs {
		line := fmt.Sprintf("%s %s%s quick%s from %s to %s%s", action, dir, logClause, protoClause, src, dst, portClause)
		if r.Name != "" {
			line += " # xcloak:" + sanitizeComment(r.Name)
		}
		out = append(out, line)
	}
	return out, nil
}

// buildMacOSIsolatePFRules generates pf anchor rules that isolate the Mac from
// all network traffic except loopback and explicitly allowed management IPs.
func buildMacOSIsolatePFRules(allowIPs []string) ([]string, error) {
	lines := []string{
		"# Xcloak host isolation anchor",
		"pass quick on lo0 all",
	}
	for _, ip := range allowIPs {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			continue
		}
		if !isValidPFAddress(ip) {
			return nil, fmt.Errorf("invalid allow_ip %q", ip)
		}
		lines = append(lines,
			fmt.Sprintf("pass in quick from %s to any", ip),
			fmt.Sprintf("pass out quick from any to %s", ip),
		)
	}
	lines = append(lines, "block drop in quick all", "block drop out quick all")
	return lines, nil
}

func isValidPFAddress(addr string) bool {
	if ip := net.ParseIP(addr); ip != nil {
		return true
	}
	if _, _, err := net.ParseCIDR(addr); err == nil {
		return true
	}
	return false
}

func formatPFPortSpec(spec string) (string, error) {
	spec = strings.TrimSpace(spec)
	if strings.Contains(spec, "-") {
		parts := strings.Split(spec, "-")
		if len(parts) != 2 {
			return "", fmt.Errorf("invalid port range %q", spec)
		}
		lo, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		hi, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
			return "", fmt.Errorf("invalid port range %q", spec)
		}
		return fmt.Sprintf("%d:%d", lo, hi), nil
	}
	if strings.Contains(spec, ",") {
		parts := strings.Split(spec, ",")
		clean := make([]string, 0, len(parts))
		for _, p := range parts {
			n, err := strconv.Atoi(strings.TrimSpace(p))
			if err != nil || n < 1 || n > 65535 {
				return "", fmt.Errorf("invalid port %q", p)
			}
			clean = append(clean, strconv.Itoa(n))
		}
		return "{ " + strings.Join(clean, ", ") + " }", nil
	}
	n, err := strconv.Atoi(spec)
	if err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("invalid port %q", spec)
	}
	return strconv.Itoa(n), nil
}
