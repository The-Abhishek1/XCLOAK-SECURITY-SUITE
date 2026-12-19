package agent

import (
	"strings"
	"testing"
)

func TestParseMacOSProcesses(t *testing.T) {
	summary := `
    1     0 root      0.1  0.2 /sbin/launchd
  412     1 _windowserver 4.3 2.1 /System/Library/PrivateFrameworks/SkyLight.framework/Resources/WindowServer
 9001   412 alice    12.5  1.8 /usr/local/bin/xcloak-agent
`
	args := `
    1 /sbin/launchd
 9001 /usr/local/bin/xcloak-agent --mode active
`
	procs, err := parseMacOSProcesses(7, summary, args)
	if err != nil {
		t.Fatalf("parseMacOSProcesses error: %v", err)
	}
	if len(procs) != 3 {
		t.Fatalf("got %d processes, want 3", len(procs))
	}
	if procs[2].PID != 9001 || procs[2].PPID != 412 || procs[2].Name != "xcloak-agent" {
		t.Fatalf("unexpected process[2]: %+v", procs[2])
	}
	if procs[2].Cmdline != "/usr/local/bin/xcloak-agent --mode active" {
		t.Fatalf("unexpected cmdline: %q", procs[2].Cmdline)
	}
	if procs[2].ExePath != "/usr/local/bin/xcloak-agent" {
		t.Fatalf("unexpected exe path: %q", procs[2].ExePath)
	}
}

func TestParseMacOSLsof(t *testing.T) {
	raw := strings.Join([]string{
		"p1234",
		"csshd",
		"f4",
		"PTCP",
		"n*:22",
		"TST=LISTEN",
		"f5",
		"PTCP",
		"n192.168.1.50:54321->203.0.113.10:443",
		"TST=ESTABLISHED",
		"p5678",
		"cmDNSResponder",
		"f8",
		"PUDP",
		"n*:5353",
	}, "\n")

	conns := parseMacOSLsof(9, raw)
	if len(conns) != 3 {
		t.Fatalf("got %d connections, want 3: %+v", len(conns), conns)
	}
	if conns[0].PID != 1234 || conns[0].ProcessName != "sshd" || conns[0].State != "LISTEN" || conns[0].LocalAddress != "*:22" {
		t.Fatalf("unexpected conn[0]: %+v", conns[0])
	}
	if conns[1].LocalAddress != "192.168.1.50:54321" || conns[1].RemoteAddress != "203.0.113.10:443" || conns[1].State != "ESTABLISHED" {
		t.Fatalf("unexpected conn[1]: %+v", conns[1])
	}
	if conns[2].Protocol != "udp" || conns[2].State != "UNCONN" {
		t.Fatalf("unexpected conn[2]: %+v", conns[2])
	}
}

func TestParseMacOSLaunchctlAndPlist(t *testing.T) {
	raw := "PID\tStatus\tLabel\n882\t0\tcom.xcloak.agent\n-\t0\tcom.apple.SoftwareUpdate\n"
	svcs := parseMacOSLaunchctlList(4, raw)
	if len(svcs) != 2 {
		t.Fatalf("got %d services, want 2", len(svcs))
	}
	if svcs[0].ServiceName != "com.xcloak.agent" || svcs[0].ServiceState != "running" {
		t.Fatalf("unexpected svc[0]: %+v", svcs[0])
	}
	if svcs[1].ServiceName != "com.apple.SoftwareUpdate" || svcs[1].ServiceState != "stopped" {
		t.Fatalf("unexpected svc[1]: %+v", svcs[1])
	}

	plist := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>Label</key><string>com.xcloak.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/xcloak-agent</string>
    <string>--mode</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StartInterval</key><integer>300</integer>
</dict>
</plist>`)
	parsed, ok := parseMacOSLaunchdPlist(plist)
	if !ok {
		t.Fatal("expected plist to parse")
	}
	if parsed.Label != "com.xcloak.agent" || parsed.Program != "/usr/local/bin/xcloak-agent" || !parsed.RunAtLoad || !parsed.KeepAlive || parsed.StartInterval != 300 {
		t.Fatalf("unexpected launchd plist: %+v", parsed)
	}
}

func TestParseMacOSPackagesAndAppInfo(t *testing.T) {
	appPlist := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.apple.Safari</string>
  <key>CFBundleDisplayName</key><string>Safari</string>
  <key>CFBundleShortVersionString</key><string>18.2</string>
</dict></plist>`)
	bid, name, ver := parseMacOSAppInfoPlist(appPlist)
	if bid != "com.apple.Safari" || name != "Safari" || ver != "18.2" {
		t.Fatalf("unexpected Info.plist: bid=%q name=%q ver=%q", bid, name, ver)
	}

	brewOut := "openssl@3 3.4.0\ncurl 8.11.0 8.11.1\n"
	pkgs := parseMacOSBrewVersions(brewOut, "homebrew")
	if len(pkgs) != 2 || pkgs[1].PackageName != "curl" || pkgs[1].Version != "8.11.1" {
		t.Fatalf("unexpected brew pkgs: %+v", pkgs)
	}

	pkgID, pkgVer := parseMacOSPkgInfo("package-id: com.apple.pkg.CLTools_Executables\nversion: 16.2.0.0.1\n")
	if pkgID != "com.apple.pkg.CLTools_Executables" || pkgVer != "16.2.0.0.1" {
		t.Fatalf("unexpected pkgutil info: id=%q ver=%q", pkgID, pkgVer)
	}
}

func TestParseMacOSPostureAndLogs(t *testing.T) {
	if v := parseMacOSFileVault("FileVault is On."); v == nil || !*v {
		t.Fatalf("expected FileVault true, got %v", v)
	}
	if v := parseMacOSFileVault("FileVault is Off."); v == nil || *v {
		t.Fatalf("expected FileVault false, got %v", v)
	}
	if v := parseMacOSGatekeeper("assessments enabled"); v == nil || !*v {
		t.Fatalf("expected Gatekeeper true, got %v", v)
	}
	if v := parseMacOSSIP("System Integrity Protection status: enabled."); v == nil || !*v {
		t.Fatalf("expected SIP true, got %v", v)
	}
	if v := parseMacOSFirewallState("Firewall is enabled. (State = 1)"); v == nil || !*v {
		t.Fatalf("expected ALF true, got %v", v)
	}

	ndjson := `{"timestamp":"2026-12-20 02:10:00.123456+0000","processImagePath":"/usr/bin/sudo","processID":555,"eventMessage":"alice : TTY=ttys001 ; USER=root ; COMMAND=/usr/bin/id"}` + "\n"
	logs := parseMacOSUnifiedLogNDJSON(3, ndjson)
	if len(logs) != 1 || logs[0].LogSource != "macos_unified_auth" || !strings.HasPrefix(logs[0].EventUID, "macos-") {
		t.Fatalf("unexpected unified logs: %+v", logs)
	}
}

func TestParseMacOSDiskKextUSBAndLoad(t *testing.T) {
	l1, l5, l15, ok := parseMacOSLoadAvg("{ 2.15 1.80 1.44 }")
	if !ok || l1 != 2.15 || l5 != 1.80 || l15 != 1.44 {
		t.Fatalf("unexpected loadavg: %v %v %v %v", l1, l5, l15, ok)
	}

	dfOut := "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/disk3s1s1 482797652 10485760 200000000 5% /\ndevfs 200 200 0 100% /dev\n"
	disks := parseMacOSDiskDF(2, dfOut)
	if len(disks) != 1 || disks[0].MountPoint != "/" || disks[0].Device != "/dev/disk3s1s1" {
		t.Fatalf("unexpected disks: %+v", disks)
	}

	kextOut := "Index Refs Address            Size       Wired      Name (Version) UUID <Linked Against>\n    1  102 0                  0x10000    0x10000    com.apple.kpi.bsd (24.2.0)\n"
	kexts := parseMacOSKextstat(kextOut)
	if len(kexts) != 1 || kexts[0].Name != "com.apple.kpi.bsd" || kexts[0].SizeBytes == nil || *kexts[0].SizeBytes != 0x10000 {
		t.Fatalf("unexpected kexts: %+v", kexts)
	}

	usbJSON := []byte(`{"SPUSBDataType":[{"_name":"USB31Bus","_items":[{"_name":"SanDisk Ultra","vendor_id":"0x0781","product_id":"0x5581","serial_num":"ABC123","location_id":"0x01100000"}]}]}`)
	usbs, err := parseMacOSUSBProfilerJSON(usbJSON)
	if err != nil || len(usbs) != 1 || usbs[0].Name != "SanDisk Ultra" {
		t.Fatalf("unexpected usb devices: err=%v devices=%+v", err, usbs)
	}
}

func TestBuildMacOSPFRulesAndIsolation(t *testing.T) {
	payload := FirewallSyncPayload{
		AllowManage:   "10.0.0.5",
		DefaultAction: "deny",
		Rules: []SyncRule{
			{ID: 1, Name: "Block SSH brute", SourceIP: "198.51.100.7", Protocol: "tcp", Port: 22, Direction: "in", Action: "drop", LogEnabled: true},
			{ID: 2, Name: "Allow HTTPS", DestinationIP: "0.0.0.0/0", Protocol: "tcp", PortRange: "80,443", Direction: "out", Action: "allow"},
		},
	}
	lines, err := buildMacOSPFRules(payload)
	if err != nil {
		t.Fatalf("buildMacOSPFRules error: %v", err)
	}
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "pass quick on lo0 all") ||
		!strings.Contains(joined, "pass in quick from 10.0.0.5 to any") ||
		!strings.Contains(joined, "block drop in log quick proto tcp from 198.51.100.7 to any port 22") ||
		!strings.Contains(joined, "pass out quick proto tcp from any to any port { 80, 443 }") ||
		!strings.Contains(joined, "block in all") {
		t.Fatalf("unexpected PF rules:\n%s", joined)
	}

	// Reject command-injection style IP values.
	if _, err := buildMacOSIsolatePFRules([]string{"10.0.0.1; rm -rf /"}); err == nil {
		t.Fatal("expected invalid allow_ip to fail validation")
	}

	isoLines, err := buildMacOSIsolatePFRules([]string{"10.0.0.5"})
	if err != nil {
		t.Fatalf("buildMacOSIsolatePFRules error: %v", err)
	}
	isoJoined := strings.Join(isoLines, "\n")
	if !strings.Contains(isoJoined, "block drop out quick all") || !strings.Contains(isoJoined, "pass out quick from any to 10.0.0.5") {
		t.Fatalf("unexpected isolate rules:\n%s", isoJoined)
	}
}
