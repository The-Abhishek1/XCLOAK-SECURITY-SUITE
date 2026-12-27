package services

import (
	"context"
	"database/sql"
	"log/slog"
	"os"
	"strings"

	"xcloak-platform/database"
)

// StarterPackCounts summarizes starter-pack content counts (either newly
// inserted by SeedStarterPack or currently present in StarterPackStatus).
type StarterPackCounts struct {
	SigmaRules       int `json:"sigma_rules"`
	YARARules        int `json:"yara_rules"`
	CorrelationRules int `json:"correlation_rules"`
	ThreatActors     int `json:"threat_actors"`
	ThreatFeeds      int `json:"threat_feeds"`
	HuntTemplates    int `json:"hunt_templates"`
	Playbooks        int `json:"playbooks"`
	FirewallRules    int `json:"firewall_rules"`
}

// OnboardingChecklistStatus returns real, backend-derived setup milestones for
// the Dashboard Getting Started checklist and Settings Starter Pack panel.
type OnboardingChecklistStatus struct {
	AgentsCount    int               `json:"agents_count"`
	SMTPConfigured bool              `json:"smtp_configured"`
	AIConfigured   bool              `json:"ai_configured"`
	StarterLoaded  bool              `json:"starter_loaded"`
	Counts         StarterPackCounts `json:"counts"`
}

// SeedStarterPack idempotently populates safe, production-ready starter
// libraries for a tenant on first-time setup (or via Settings -> Load Starter Pack).
//
// Safety contract:
//   - Detection/reference libraries (25 YARA rules, 15 Correlation rules,
//     18 Threat Actors, 8 Public Threat Feeds with ioc_count=0, 16 Hunt
//     Templates) are enabled out of the box.
//   - Active-enforcement templates (12 SOAR Playbooks, 16 Firewall Baselines)
//     are always inserted with enabled=false so no host is isolated and no
//     traffic is blocked without explicit administrator activation.
//   - Zero fake telemetry (no fake agents, alerts, logs, or incidents).
func SeedStarterPack(ctx context.Context, tenantID int) (StarterPackCounts, error) {
	var inserted StarterPackCounts
	if tenantID <= 0 || database.DB == nil {
		return inserted, nil
	}

	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		inserted.YARARules = seedStarterYARA(ctx, tx, tenantID)
		inserted.CorrelationRules = seedStarterCorrelation(ctx, tx, tenantID)
		inserted.ThreatActors = seedStarterThreatActors(ctx, tx, tenantID)
		inserted.ThreatFeeds = seedStarterThreatFeeds(ctx, tx, tenantID)
		inserted.HuntTemplates = seedStarterHuntTemplates(ctx, tx, tenantID)
		inserted.Playbooks = seedStarterPlaybooks(ctx, tx, tenantID)
		inserted.FirewallRules = seedStarterFirewallTemplates(ctx, tx, tenantID)
		return nil
	})
	return inserted, err
}

// GetOnboardingChecklistStatus computes live first-run status for a tenant.
func GetOnboardingChecklistStatus(ctx context.Context, tenantID int) (OnboardingChecklistStatus, error) {
	var out OnboardingChecklistStatus
	if tenantID <= 0 || database.DB == nil {
		return out, nil
	}

	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		count := func(q string, args ...any) int {
			var n int
			_ = tx.QueryRowContext(ctx, q, args...).Scan(&n) // #nosec G104 -- error is intentionally ignored at this call site
			return n
		}
		out.AgentsCount = count(`SELECT COUNT(*) FROM agents a WHERE a.tenant_id=$1 AND COALESCE(a.machine_id,'') NOT LIKE 'logsource-%' AND NOT EXISTS (SELECT 1 FROM log_sources s WHERE s.tenant_id = a.tenant_id AND s.agent_id = a.id)`, tenantID)
		out.Counts.SigmaRules = count(`SELECT COUNT(*) FROM sigma_rules WHERE tenant_id=$1`, tenantID)
		out.Counts.YARARules = count(`SELECT COUNT(*) FROM yara_rules WHERE tenant_id=$1`, tenantID)
		out.Counts.CorrelationRules = count(`SELECT COUNT(*) FROM correlation_rules WHERE tenant_id=$1`, tenantID)
		out.Counts.ThreatActors = count(`SELECT COUNT(*) FROM threat_actors WHERE tenant_id=$1`, tenantID)
		out.Counts.ThreatFeeds = count(`SELECT COUNT(*) FROM threat_feeds WHERE tenant_id=$1`, tenantID)
		out.Counts.HuntTemplates = count(`SELECT COUNT(*) FROM hunt_templates WHERE tenant_id=$1`, tenantID)
		out.Counts.Playbooks = count(`SELECT COUNT(*) FROM playbooks WHERE tenant_id=$1`, tenantID)
		out.Counts.FirewallRules = count(`SELECT COUNT(*) FROM firewall_rules WHERE tenant_id=$1`, tenantID)
		return nil
	})
	if err != nil {
		return out, err
	}

	out.SMTPConfigured = ReportSMTPStatus(ctx, tenantID) == "configured"
	out.AIConfigured = strings.TrimSpace(os.Getenv("ANTHROPIC_API_KEY")) != "" ||
		strings.TrimSpace(os.Getenv("OPENAI_API_KEY")) != "" ||
		strings.TrimSpace(os.Getenv("GEMINI_API_KEY")) != "" ||
		strings.TrimSpace(os.Getenv("OLLAMA_URL")) != "" ||
		strings.EqualFold(strings.TrimSpace(os.Getenv("LLM_PROVIDER")), "ollama")
	out.StarterLoaded = out.Counts.YARARules > 0 && out.Counts.Playbooks > 0 && out.Counts.CorrelationRules > 0
	return out, nil
}

func seedExecCount(ctx context.Context, tx *sql.Tx, query string, args ...any) int {
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		slog.Warn("starter seed statement skipped", "err", err)
		return 0
	}
	n, _ := res.RowsAffected() // #nosec G104 -- error is intentionally ignored at this call site
	return int(n)
}

type starterYARARule struct{ name, desc, content string }

func starterYARARules() []starterYARARule {
	return []starterYARARule{
		{
			"Mimikatz_Strings",
			"Detects Mimikatz credential-dumper commands and module signatures",
			`rule Mimikatz_Strings {
  meta:
    description = "Detects Mimikatz credential dumper"
    severity    = "critical"
    platform    = "windows"
  strings:
    $s1 = "sekurlsa::logonpasswords" ascii nocase
    $s2 = "privilege::debug" ascii nocase
    $s3 = "lsadump::dcsync" ascii nocase
    $s4 = "mimikatz" ascii nocase
  condition:
    2 of them
}`,
		},
		{
			"CobaltStrike_Beacon",
			"Detects Cobalt Strike beacon reflective loader and staging strings",
			`rule CobaltStrike_Beacon {
  meta:
    description = "Detects Cobalt Strike beacon artefacts"
    severity    = "critical"
    platform    = "windows"
  strings:
    $s1 = "ReflectiveLoader" ascii
    $s2 = "%s (admin)" ascii
    $s3 = "beacon.dll" ascii nocase
    $s4 = "beacon.x64.dll" ascii nocase
    $s5 = "sleeptime" ascii
  condition:
    2 of them
}`,
		},
		{
			"Sliver_C2_Implant",
			"Detects BishopFox Sliver cross-platform C2 implant strings (Linux/macOS/Windows)",
			`rule Sliver_C2_Implant {
  meta:
    description = "Detects Sliver C2 framework implants"
    severity    = "critical"
    platform    = "cross-platform"
  strings:
    $s1 = "github.com/bishopfox/sliver" ascii
    $s2 = "sliverpb." ascii
    $s3 = "implant/sliver/transports" ascii
    $s4 = "implant/sliver/handlers" ascii
  condition:
    2 of them
}`,
		},
		{
			"Havoc_C2_Demon",
			"Detects Havoc C2 Demon agent artifacts and reflective implant strings",
			`rule Havoc_C2_Demon {
  meta:
    description = "Detects Havoc C2 Demon implant"
    severity    = "critical"
    platform    = "windows"
  strings:
    $s1 = "DemonInit" ascii
    $s2 = "DemonMain" ascii
    $s3 = "HavocFramework" ascii nocase
    $s4 = "CoffeeLdr" ascii
  condition:
    2 of them
}`,
		},
		{
			"Meterpreter_Reverse_Shell",
			"Detects Metasploit Meterpreter reverse shell payload strings",
			`rule Meterpreter_Reverse_Shell {
  meta:
    description = "Detects Meterpreter reverse shell artefacts"
    severity    = "high"
    platform    = "cross-platform"
  strings:
    $s1 = "meterpreter" ascii nocase
    $s2 = "stdapi_sys_process_execute" ascii
    $s3 = "core_loadlib" ascii
    $s4 = "metsrv.x64.dll" ascii nocase
  condition:
    2 of them
}`,
		},
		{
			"Linux_ELF_Reverse_Shell",
			"Detects Linux scripts and binaries establishing interactive /dev/tcp or socket reverse shells",
			`rule Linux_ELF_Reverse_Shell {
  meta:
    description = "Detects Linux reverse shell payloads"
    severity    = "critical"
    platform    = "linux"
  strings:
    $s1 = "/dev/tcp/" ascii
    $s2 = "bash -i >& /dev/tcp/" ascii
    $s3 = "mkfifo /tmp/f" ascii
    $s4 = "pty.spawn(\"/bin/sh\")" ascii
    $s5 = "pty.spawn(\"/bin/bash\")" ascii
  condition:
    any of them
}`,
		},
		{
			"Linux_LD_Preload_Rootkit",
			"Detects Linux userland rootkits hijacking libc via /etc/ld.so.preload and dlsym(RTLD_NEXT)",
			`rule Linux_LD_Preload_Rootkit {
  meta:
    description = "Detects Linux LD_PRELOAD userland rootkit"
    severity    = "critical"
    platform    = "linux"
  strings:
    $s1 = "/etc/ld.so.preload" ascii
    $s2 = "RTLD_NEXT" ascii
    $s3 = "readdir64" ascii
    $s4 = "dlsym" ascii
  condition:
    3 of them
}`,
		},
		{
			"Linux_BPFdoor_Implant",
			"Detects BPFDoor passive Linux backdoor strings and BPF filter hooks",
			`rule Linux_BPFdoor_Implant {
  meta:
    description = "Detects BPFDoor Linux backdoor"
    severity    = "critical"
    platform    = "linux"
  strings:
    $s1 = "hald-runner" ascii
    $s2 = "kdmtmpflush" ascii
    $s3 = "SO_ATTACH_FILTER" ascii
    $s4 = "MYSQL_HISTFILE=/dev/null" ascii
  condition:
    2 of them
}`,
		},
		{
			"MacOS_Infostealer_AppleScript",
			"Detects macOS AppleScript infostealers (AMOS/Poseidon style) harvesting Keychain and browser profiles",
			`rule MacOS_Infostealer_AppleScript {
  meta:
    description = "Detects macOS AppleScript credential & wallet stealer"
    severity    = "critical"
    platform    = "macos"
  strings:
    $s1 = "login.keychain-db" ascii
    $s2 = "dscl /Local/Default -authonly" ascii
    $s3 = "display dialog" ascii
    $s4 = "with hidden answer" ascii
    $s5 = "Electrum" ascii
  condition:
    3 of them
}`,
		},
		{
			"MacOS_LaunchDaemon_Persistence",
			"Detects malicious macOS LaunchDaemon/LaunchAgent dropper scripts installing hidden persistence",
			`rule MacOS_LaunchDaemon_Persistence {
  meta:
    description = "Detects suspicious macOS LaunchAgent persistence dropper"
    severity    = "high"
    platform    = "macos"
  strings:
    $s1 = "/Library/LaunchDaemons/" ascii
    $s2 = "launchctl bootstrap system" ascii
    $s3 = "com.apple.quarantine" ascii
    $s4 = "xattr -d" ascii
    $s5 = "curl -fsSL" ascii
  condition:
    3 of them
}`,
		},
		{
			"Webshell_PHP_Generic",
			"Detects obfuscated PHP webshells using eval/base64/system/passthru over HTTP input",
			`rule Webshell_PHP_Generic {
  meta:
    description = "Detects PHP webshells"
    severity    = "high"
    platform    = "cross-platform"
  strings:
    $p1 = "eval(base64_decode(" ascii nocase
    $p2 = "eval(gzinflate(" ascii nocase
    $p3 = "passthru($_" ascii nocase
    $p4 = "exec($_REQUEST" ascii nocase
    $p5 = "shell_exec($_POST" ascii nocase
  condition:
    any of them
}`,
		},
		{
			"Webshell_ASPX_JSP",
			"Detects ASPX and JSP server-side webshells spawning OS shells",
			`rule Webshell_ASPX_JSP {
  meta:
    description = "Detects ASPX and JSP webshells"
    severity    = "high"
    platform    = "cross-platform"
  strings:
    $a1 = "<%@ Page Language=" ascii nocase
    $a2 = "Runtime.getRuntime().exec(" ascii
    $a3 = "ProcessStartInfo" ascii
    $a4 = "cmd.exe /c" ascii nocase
    $a5 = "/bin/sh -c" ascii
  condition:
    2 of them
}`,
		},
		{
			"LockBit_Ransomware",
			"Detects LockBit ransomware ransom note and shadow-copy wipe strings",
			`rule LockBit_Ransomware {
  meta:
    description = "Detects LockBit ransomware indicators"
    severity    = "critical"
    platform    = "cross-platform"
  strings:
    $s1 = "Restore-My-Files.txt" ascii nocase
    $s2 = "LockBit" ascii nocase
    $s3 = "vssadmin delete shadows" ascii nocase
    $s4 = ".lockbit" ascii nocase
  condition:
    2 of them
}`,
		},
		{
			"Akira_BlackCat_Ransomware",
			"Detects Akira and ALPHV/BlackCat ransomware strings across Windows and Linux ESXi",
			`rule Akira_BlackCat_Ransomware {
  meta:
    description = "Detects Akira / BlackCat ransomware"
    severity    = "critical"
    platform    = "cross-platform"
  strings:
    $s1 = "akira_readme.txt" ascii nocase
    $s2 = "RECOVER-FILES.txt" ascii nocase
    $s3 = "esxcli vm process kill" ascii
    $s4 = ".akira" ascii nocase
    $s5 = "access-token" ascii
  condition:
    2 of them
}`,
		},
		{
			"WannaCry_Ransomware",
			"Detects WannaCry/WannaCrypt ransomware artefacts",
			`rule WannaCry_Ransomware {
  meta:
    description = "Detects WannaCry ransomware"
    severity    = "critical"
    platform    = "windows"
  strings:
    $f1 = "tasksche.exe" ascii nocase
    $f2 = "WanaCrypt0r" ascii
    $f3 = ".WNCRY" ascii
    $f4 = "msg/m_portuguese.wnry" ascii
  condition:
    2 of them
}`,
		},
		{
			"Ransomware_FileEncryptor",
			"Detects generic ransomware file enumeration and encryption behaviour",
			`rule Ransomware_FileEncryptor {
  meta:
    description = "Generic ransomware file encryption detector"
    severity    = "critical"
    platform    = "cross-platform"
  strings:
    $r1 = "YOUR_FILES_ARE_ENCRYPTED" ascii nocase
    $r2 = "HOW_TO_DECRYPT" ascii nocase
    $r3 = "CryptEncrypt" ascii
    $r4 = "FindFirstFileW" ascii
    $r5 = "vssadmin.exe delete shadows" ascii nocase
  condition:
    2 of them
}`,
		},
		{
			"ProcessHollowing_Injector",
			"Detects process hollowing and remote memory-injection API sequences",
			`rule ProcessHollowing_Injector {
  meta:
    description = "Detects process hollowing / code injection"
    severity    = "high"
    platform    = "windows"
  strings:
    $s1 = "NtUnmapViewOfSection" ascii
    $s2 = "WriteProcessMemory" ascii
    $s3 = "SetThreadContext" ascii
    $s4 = "ResumeThread" ascii
    $s5 = "VirtualAllocEx" ascii
  condition:
    4 of them
}`,
		},
		{
			"CredentialDumper_LSASS",
			"Detects tools targeting LSASS memory for Windows credential extraction",
			`rule CredentialDumper_LSASS {
  meta:
    description = "Detects LSASS credential dumping tools"
    severity    = "critical"
    platform    = "windows"
  strings:
    $s1 = "lsass.exe" ascii nocase
    $s2 = "MiniDumpWriteDump" ascii
    $s3 = "OpenProcess" ascii
    $s4 = "lsasrv.dll" ascii nocase
    $s5 = "comsvcs.dll" ascii nocase
  condition:
    3 of them
}`,
		},
		{
			"CryptoMiner_XMRig",
			"Detects XMRig and Stratum cryptocurrency miner binaries and configs",
			`rule CryptoMiner_XMRig {
  meta:
    description = "Detects XMRig cryptocurrency miner"
    severity    = "high"
    platform    = "cross-platform"
  strings:
    $m1 = "stratum+tcp://" ascii nocase
    $m2 = "stratum+ssl://" ascii nocase
    $m3 = "randomx" ascii nocase
    $m4 = "xmrig" ascii nocase
    $m5 = "donate-level" ascii
  condition:
    2 of them
}`,
		},
		{
			"Tunneling_Chisel_Ligolo",
			"Detects Chisel and Ligolo-ng C2 pivoting/SOCKS tunneling tools used in lateral movement",
			`rule Tunneling_Chisel_Ligolo {
  meta:
    description = "Detects Chisel / Ligolo-ng pivoting tunnels"
    severity    = "high"
    platform    = "cross-platform"
  strings:
    $s1 = "github.com/jpillora/chisel" ascii
    $s2 = "github.com/nicocha30/ligolo-ng" ascii
    $s3 = "chisel-v3" ascii
    $s4 = "ligolo-ng/cmd/agent" ascii
  condition:
    any of them
}`,
		},
		{
			"Cloud_SSH_Credential_Harvester",
			"Detects scripts harvesting AWS/GCP/Kubernetes/SSH private keys and metadata tokens",
			`rule Cloud_SSH_Credential_Harvester {
  meta:
    description = "Detects cloud & SSH credential stealer scripts"
    severity    = "high"
    platform    = "cross-platform"
  strings:
    $s1 = "169.254.169.254/latest/meta-data/iam/security-credentials" ascii
    $s2 = "/.aws/credentials" ascii
    $s3 = "/.ssh/id_rsa" ascii
    $s4 = "/.kube/config" ascii
    $s5 = "/.docker/config.json" ascii
  condition:
    3 of them
}`,
		},
		{
			"PowerShell_AMSI_Bypass",
			"Detects PowerShell AMSI bypasses and encoded reflection loaders",
			`rule PowerShell_AMSI_Bypass {
  meta:
    description = "Detects PowerShell AMSI bypass payloads"
    severity    = "critical"
    platform    = "windows"
  strings:
    $s1 = "AmsiScanBuffer" ascii nocase
    $s2 = "amsiInitFailed" ascii nocase
    $s3 = "System.Management.Automation.AmsiUtils" ascii nocase
    $s4 = "FromBase64String" ascii nocase
  condition:
    2 of them
}`,
		},
		{
			"Log4Shell_JNDI_Exploit",
			"Detects Log4Shell (CVE-2021-44228) JNDI LDAP/RMI exploit payloads in files or logs",
			`rule Log4Shell_JNDI_Exploit {
  meta:
    description = "Detects JNDI Log4Shell exploit strings"
    severity    = "critical"
    platform    = "cross-platform"
  strings:
    $s1 = "${jndi:ldap://" ascii nocase
    $s2 = "${jndi:rmi://" ascii nocase
    $s3 = "${jndi:dns://" ascii nocase
    $s4 = "${jndi:ldaps://" ascii nocase
  condition:
    any of them
}`,
		},
		{
			"Rootkit_Windows_DriverLoad",
			"Detects suspicious kernel driver callbacks and BYOVD rootkit artifacts",
			`rule Rootkit_Windows_DriverLoad {
  meta:
    description = "Detects Windows kernel rootkit / BYOVD driver artefacts"
    severity    = "high"
    platform    = "windows"
  strings:
    $s1 = "ZwLoadDriver" ascii
    $s2 = "ObRegisterCallbacks" ascii
    $s3 = "PsSetCreateProcessNotifyRoutine" ascii
    $s4 = "MmMapIoSpace" ascii
  condition:
    2 of them
}`,
		},
		{
			"Linux_Persistence_Cron_Systemd_Dropper",
			"Detects Linux dropper scripts combining remote fetch with cron/systemd/SSH persistence",
			`rule Linux_Persistence_Cron_Systemd_Dropper {
  meta:
    description = "Detects Linux persistence dropper scripts"
    severity    = "high"
    platform    = "linux"
  strings:
    $s1 = "/etc/cron.d/" ascii
    $s2 = "/root/.ssh/authorized_keys" ascii
    $s3 = "chmod +x /tmp/" ascii
    $s4 = "nohup /tmp/" ascii
    $s5 = "systemctl enable" ascii
  condition:
    3 of them
}`,
		},
	}
}

func seedStarterYARA(ctx context.Context, tx *sql.Tx, tid int) int {
	total := 0
	for _, r := range starterYARARules() {
		total += seedExecCount(ctx, tx, `
			INSERT INTO yara_rules (name, description, rule_content, enabled, tenant_id)
			SELECT $1, $2, $3, true, $4
			WHERE NOT EXISTS (SELECT 1 FROM yara_rules WHERE tenant_id = $4 AND name = $1)`,
			r.name, r.desc, r.content, tid,
		)
	}
	return total
}

func seedStarterCorrelation(ctx context.Context, tx *sql.Tx, tid int) int {
	rules := []struct {
		name, desc, sev, technique, action, corrType, src string
		window, threshold                                 int
	}{
		{"Brute Force: 10 Failed Logins in 5 min", "Multiple rapid authentication failures from a single source — likely brute force", "high", "T1110", "create_incident", "threshold", "auth_log", 5, 10},
		{"Brute Force Followed by Successful Login", "Repeated failed logins followed by a successful login on the same host within 10 min", "critical", "T1110.001", "create_incident", "sequence", "auth_log", 10, 2},
		{"Port Scan: >20 Unique Ports in 2 min", "Sequential or random port probing from one source — reconnaissance activity", "medium", "T1046", "alert", "threshold", "network", 2, 20},
		{"C2 Beacon: Periodic Outbound Every 60s", "Regular periodic outbound connections to a single IP — C2 heartbeat pattern", "high", "T1071", "create_incident", "periodic", "network", 5, 5},
		{"Lateral Movement: 3+ Hosts in 10 min", "Endpoint connecting to 3+ internal hosts in a short window — pivot detection", "high", "T1021", "alert", "threshold", "network", 10, 3},
		{"Data Exfil: Large Outbound >100MB in 1h", "Unusually large outbound data transfer — potential exfiltration event", "critical", "T1048", "create_incident", "volume", "network", 60, 1},
		{"Privilege Escalation Chain Detected", "Low-privilege process spawning high-privilege child within 2 min", "critical", "T1068", "create_incident", "sequence", "process", 2, 2},
		{"Ransomware: Mass File Modification", "Rapid modification of >50 files in 1 min — ransomware encryption pattern", "critical", "T1486", "create_incident", "threshold", "fim", 1, 50},
		{"Account Created Then Used Immediately", "New user account created and authenticated within 5 min — persistence pattern", "high", "T1136", "alert", "sequence", "auth_log", 5, 2},
		{"DNS Tunneling: High-Frequency DNS Queries", "Abnormal DNS query rate to a single domain — DNS tunneling indicator", "high", "T1071.004", "alert", "threshold", "dns", 5, 50},
		{"Impossible Travel: Auth from 2+ Countries", "Logins from geographically impossible locations within a short timeframe", "high", "T1078", "alert", "geo_anomaly", "auth_log", 30, 2},
		{"Webshell Write Followed by Shell Spawn", "Web directory file modification followed by shell execution within 3 min", "critical", "T1505.003", "create_incident", "sequence", "process", 3, 2},
		{"Security Tool Disabled Followed by Persistence", "Firewall/AV tamper event followed by new startup/cron/service persistence within 10 min", "critical", "T1562.001", "create_incident", "sequence", "alert", 10, 2},
		{"YARA Detection + External Network Activity", "Malware YARA signature match correlated with outbound external connection on the same host", "critical", "T1071", "create_incident", "sequence", "alert", 15, 2},
		{"New SSH Key Added Followed by Sudo Escalation", "authorized_keys modification followed by sudo privilege escalation within 5 min", "high", "T1098.004", "create_incident", "sequence", "auth_log", 5, 2},
	}
	total := 0
	for _, r := range rules {
		total += seedExecCount(ctx, tx, `
			INSERT INTO correlation_rules
				(name, description, severity, mitre_technique, action, enabled,
				 correlation_type, window_minutes, threshold, source_type, tenant_id, created_by)
			SELECT $1, $2, $3, $4, $5, true, $6, $7, $8, $9, $10, 'system'
			WHERE NOT EXISTS (SELECT 1 FROM correlation_rules WHERE tenant_id = $10 AND name = $1)`,
			r.name, r.desc, r.sev, r.technique, r.action,
			r.corrType, r.window, r.threshold, r.src, tid,
		)
	}
	return total
}

func seedStarterThreatActors(ctx context.Context, tx *sql.Tx, tid int) int {
	actors := []struct {
		name, country, motivation, sophistication, desc string
		aliases, sectors, techniques                    []string
	}{
		{
			"APT28", "Russia", "espionage", "nation-state",
			"GRU-linked threat group targeting government, defense, and enterprise networks via spear-phishing, credential theft, and custom implants.",
			[]string{"Fancy Bear", "STRONTIUM", "Sofacy", "Pawn Storm"},
			[]string{"government", "defense", "aerospace", "energy"},
			[]string{"T1566", "T1078", "T1059.001", "T1003.001", "T1021"},
		},
		{
			"APT29", "Russia", "espionage", "nation-state",
			"SVR-linked espionage group known for cloud identity compromise, OAuth token abuse, supply-chain intrusions, and stealthy persistence.",
			[]string{"Cozy Bear", "Midnight Blizzard", "NOBELIUM", "The Dukes"},
			[]string{"government", "technology", "think-tanks", "diplomatic"},
			[]string{"T1195", "T1078.004", "T1528", "T1071.001", "T1027"},
		},
		{
			"Lazarus Group", "North Korea", "financial", "nation-state",
			"DPRK-attributed group responsible for financial theft, supply-chain intrusions, macOS developer targeting, and destructive ransomware.",
			[]string{"Hidden Cobra", "ZINC", "Diamond Sleet"},
			[]string{"financial", "cryptocurrency", "defense", "technology"},
			[]string{"T1566", "T1190", "T1486", "T1059", "T1070"},
		},
		{
			"Kimsuky", "North Korea", "espionage", "nation-state",
			"DPRK intelligence collection group focusing on spear-phishing, browser credential harvesting, and macOS/Windows script payloads.",
			[]string{"Emerald Sleet", "VELVET CHOLLIMA", "APT43"},
			[]string{"government", "academia", "research", "media"},
			[]string{"T1566.001", "T1059.001", "T1555", "T1056.001", "T1547"},
		},
		{
			"APT41", "China", "espionage_financial", "nation-state",
			"Dual espionage and financially motivated group known for supply-chain compromises and web-facing application exploitation.",
			[]string{"Winnti", "Barium", "Double Dragon"},
			[]string{"technology", "healthcare", "telecommunications", "gaming"},
			[]string{"T1195", "T1190", "T1078", "T1505.003", "T1027"},
		},
		{
			"Volt Typhoon", "China", "espionage", "nation-state",
			"Stealthy living-off-the-land (LOTL) group targeting edge routers, SOHO appliances, and critical infrastructure with built-in OS tools.",
			[]string{"Bronze Silhouette", "Vanguard Panda"},
			[]string{"communications", "energy", "transportation", "water"},
			[]string{"T1190", "T1078", "T1059", "T1090", "T1070"},
		},
		{
			"Salt Typhoon", "China", "espionage", "nation-state",
			"Telecommunications-focused intrusion group exploiting edge networking devices for long-term lawful-intercept and backbone access.",
			[]string{"GhostEmperor", "FamousSparrow", "Earth Estries"},
			[]string{"telecommunications", "government", "isp"},
			[]string{"T1190", "T1505.003", "T1040", "T1078", "T1021"},
		},
		{
			"Sandworm", "Russia", "sabotage", "nation-state",
			"GRU Unit 74455 linked to destructive wiper and critical-infrastructure operations including NotPetya and power-grid attacks.",
			[]string{"Voodoo Bear", "Seashell Blizzard", "IRIDIUM"},
			[]string{"energy", "government", "media", "financial"},
			[]string{"T1486", "T1561", "T1485", "T1565", "T1059"},
		},
		{
			"Turla", "Russia", "espionage", "nation-state",
			"Long-running FSB-attributed group deploying sophisticated Linux/Windows implants, hijacked C2 infrastructure, and covert exfiltration.",
			[]string{"Waterbug", "Venomous Bear", "Secret Blizzard"},
			[]string{"government", "defense", "research", "embassies"},
			[]string{"T1071", "T1547", "T1055", "T1027", "T1041"},
		},
		{
			"FIN7", "Unknown", "financial", "high",
			"Financially motivated intrusion group targeting retail, hospitality, and enterprise payment infrastructure.",
			[]string{"Carbanak", "Sangria Tempest"},
			[]string{"retail", "hospitality", "financial", "restaurant"},
			[]string{"T1566.001", "T1059.001", "T1055", "T1003", "T1041"},
		},
		{
			"Scattered Spider", "Unknown", "financial", "high",
			"Social-engineering and identity-focused threat group targeting helpdesks, SSO, MFA fatigue, cloud consoles, and ransomware extortion.",
			[]string{"UNC3944", "Octo Tempest", "0ktapus"},
			[]string{"technology", "telecommunications", "hospitality", "financial"},
			[]string{"T1078", "T1621", "T1556", "T1486", "T1219"},
		},
		{
			"LockBit", "Unknown", "ransomware", "high",
			"Prolific Ransomware-as-a-Service ecosystem targeting Windows domains and Linux ESXi hypervisors via exposed RDP/VPN and stolen credentials.",
			[]string{"LockBit 3.0", "LockBit Black"},
			[]string{"manufacturing", "healthcare", "government", "financial"},
			[]string{"T1486", "T1490", "T1133", "T1021.001", "T1562.001"},
		},
		{
			"BlackCat (ALPHV)", "Unknown", "ransomware", "high",
			"Rust-based cross-platform ransomware operation known for rapid lateral movement, triple extortion, and ESXi/Windows encryption.",
			[]string{"ALPHV", "Noberus"},
			[]string{"healthcare", "legal", "energy", "technology"},
			[]string{"T1486", "T1490", "T1078", "T1048", "T1562"},
		},
		{
			"Cl0p", "Unknown", "ransomware", "high",
			"Financially motivated extortion group specializing in zero-day exploitation of managed file transfer (MFT) appliances for mass data theft.",
			[]string{"TA505", "Lace Tempest"},
			[]string{"financial", "healthcare", "government", "retail"},
			[]string{"T1190", "T1505.003", "T1567", "T1486", "T1059"},
		},
		{
			"RansomHub", "Unknown", "ransomware", "high",
			"Cross-platform Go/C++ RaaS operation targeting Windows, Linux, and ESXi environments using EDR killers and legitimate RMM tools.",
			[]string{"Cyclops", "Knight"},
			[]string{"healthcare", "water", "manufacturing", "financial"},
			[]string{"T1486", "T1219", "T1562.001", "T1021", "T1490"},
		},
		{
			"Akira", "Unknown", "ransomware", "high",
			"Ransomware group frequently gaining initial access through unpatched VPN appliances without MFA, then encrypting Windows and Linux hosts.",
			[]string{"Storm-1567"},
			[]string{"education", "manufacturing", "finance", "real-estate"},
			[]string{"T1133", "T1078", "T1486", "T1490", "T1041"},
		},
		{
			"MuddyWater", "Iran", "espionage", "nation-state",
			"MOIS-linked group using legitimate remote monitoring & management (RMM) tools, PowerShell scripts, and phishing attachments.",
			[]string{"Mango Sandstorm", "Seedworm", "TEMP.Zagros"},
			[]string{"telecommunications", "government", "oil-gas", "defense"},
			[]string{"T1566", "T1219", "T1059.001", "T1003", "T1071"},
		},
		{
			"APT35 (Charming Kitten)", "Iran", "espionage", "nation-state",
			"IRGC-linked cyber espionage group conducting credential phishing, cloud account takeover, and opportunistic N-day exploitation.",
			[]string{"Mint Sandstorm", "Phosphorus", "TA453"},
			[]string{"academia", "media", "government", "energy"},
			[]string{"T1566", "T1190", "T1078.004", "T1114", "T1059"},
		},
	}
	total := 0
	for _, a := range actors {
		total += seedExecCount(ctx, tx, `
			INSERT INTO threat_actors
				(name, aliases, origin_country, motivation, sophistication, description,
				 targeted_sectors, mitre_techniques, tenant_id, is_builtin)
			SELECT $1, $2::text[], $3, $4, $5, $6, $7::text[], $8::text[], $9, true
			WHERE NOT EXISTS (SELECT 1 FROM threat_actors WHERE tenant_id = $9 AND name = $1)`,
			a.name, starterPGArray(a.aliases), a.country, a.motivation, a.sophistication, a.desc,
			starterPGArray(a.sectors), starterPGArray(a.techniques), tid,
		)
	}
	return total
}

func seedStarterThreatFeeds(ctx context.Context, tx *sql.Tx, tid int) int {
	feeds := []struct{ name, source, feedType, format string }{
		{"Abuse.ch URLhaus Recent", "https://urlhaus.abuse.ch/downloads/csv_recent/", "flatfile", "csv"},
		{"Abuse.ch Feodo Tracker C2 IPs", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "flatfile", "csv"},
		{"CISA KEV Catalog", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "flatfile", "json"},
		{"Abuse.ch MalwareBazaar Recent", "https://bazaar.abuse.ch/export/csv/recent/", "flatfile", "csv"},
		{"Emerging Threats Compromised IPs", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", "flatfile", "csv"},
		{"ThreatFox Recent IOCs", "https://threatfox.abuse.ch/export/csv/recent/", "flatfile", "csv"},
		{"Spamhaus DROP Blocklist", "https://www.spamhaus.org/drop/drop.txt", "flatfile", "csv"},
		{"CINS Army Bad IPs", "https://cinsscore.com/list/ci-badguys.txt", "flatfile", "csv"},
	}
	total := 0
	for _, f := range feeds {
		total += seedExecCount(ctx, tx, `
			INSERT INTO threat_feeds
				(name, source, feed_type, format, enabled, ioc_count, tenant_id)
			SELECT $1, $2, $3, $4, true, 0, $5
			WHERE NOT EXISTS (SELECT 1 FROM threat_feeds WHERE tenant_id = $5 AND name = $1)`,
			f.name, f.source, f.feedType, f.format, tid,
		)
	}
	return total
}

func seedStarterHuntTemplates(ctx context.Context, tx *sql.Tx, tid int) int {
	tpls := []struct{ name, desc, tactic, technique, query string }{
		{
			"Hunt: PowerShell Download Cradles",
			"Find PowerShell commands downloading and executing remote payloads via IEX, Invoke-Expression, or WebClient",
			"Execution", "T1059.001",
			`process_name:"powershell.exe" AND (cmdline:*IEX* OR cmdline:*Invoke-Expression* OR cmdline:*DownloadString* OR cmdline:*WebClient*)`,
		},
		{
			"Hunt: Living off the Land Binaries (LOLBins)",
			"Find abuse of certutil, mshta, regsvr32, curl, or wget fetching remote payloads",
			"Defense Evasion", "T1218",
			`process_name:(certutil.exe OR mshta.exe OR regsvr32.exe OR curl OR wget) AND (cmdline:*http* OR cmdline:*ftp*)`,
		},
		{
			"Hunt: Suspicious Parent-Child Process Trees",
			"Detect Office apps, web servers, or browsers spawning command shells or script interpreters",
			"Execution", "T1059",
			`parent_process:(winword.exe OR excel.exe OR outlook.exe OR nginx OR apache2 OR httpd) AND process_name:(cmd.exe OR powershell.exe OR bash OR sh)`,
		},
		{
			"Hunt: Credential Access (LSASS / /etc/shadow)",
			"Find attempts to dump Windows LSASS memory or read Linux /etc/shadow",
			"Credential Access", "T1003",
			`cmdline:*lsass* OR cmdline:*/etc/shadow* OR cmdline:*sekurlsa* OR cmdline:*comsvcs*`,
		},
		{
			"Hunt: Persistence via Startup / Cron / LaunchAgents",
			"Audit modifications to Windows Run keys, Linux cron/systemd, or macOS LaunchAgents/LaunchDaemons",
			"Persistence", "T1547",
			`cmdline:*LaunchAgents* OR cmdline:*LaunchDaemons* OR cmdline:*crontab* OR cmdline:*CurrentVersion\\Run*`,
		},
		{
			"Hunt: Shadow Copy & Backup Deletion",
			"Detect ransomware precursor commands deleting volume shadow copies or system backups",
			"Impact", "T1490",
			`process_name:(vssadmin.exe OR wmic.exe OR bcdedit.exe OR wbadmin.exe) AND (cmdline:*delete* OR cmdline:*shadows*)`,
		},
		{
			"Hunt: SSH Authorized Keys & Sudo Escalation",
			"Review unexpected sudo privilege escalations, useradd calls, or SSH authorized_keys writes",
			"Privilege Escalation", "T1548",
			`log_message:*sudo:* OR log_message:*authorized_keys* OR log_message:*useradd*`,
		},
		{
			"Hunt: Unusual Outbound Connections",
			"Identify endpoints making outbound connections on non-standard ports to external IPs",
			"Command and Control", "T1071",
			`direction:outbound AND NOT dst_port:(80 OR 443 OR 53 OR 123)`,
		},
		{
			"Hunt: Linux curl/wget Pipe-to-Shell Droppers",
			"Find interactive curl|bash or wget|sh execution patterns commonly used in Linux intrusions",
			"Execution", "T1059.004",
			`(cmdline:*curl* OR cmdline:*wget*) AND (cmdline:*|sh* OR cmdline:*| sh* OR cmdline:*|bash* OR cmdline:*| bash*)`,
		},
		{
			"Hunt: Linux LD_PRELOAD & SUID Privilege Abuse",
			"Detect userland rootkit injection via /etc/ld.so.preload or suspicious chmod +s SUID binaries",
			"Privilege Escalation", "T1574.006",
			`cmdline:*ld.so.preload* OR cmdline:*LD_PRELOAD* OR (process_name:chmod AND cmdline:*+s*)`,
		},
		{
			"Hunt: macOS AppleScript & Gatekeeper Bypass",
			"Find osascript credential prompts or xattr quarantine removal on macOS endpoints",
			"Defense Evasion", "T1553.001",
			`process_name:osascript OR (process_name:xattr AND cmdline:*com.apple.quarantine*) OR (process_name:spctl AND cmdline:*--master-disable*)`,
		},
		{
			"Hunt: Container Escape & Privileged Docker Exec",
			"Detect nsenter, docker.sock mounts, or privileged container breakout commands",
			"Privilege Escalation", "T1611",
			`cmdline:*docker.sock* OR cmdline:*nsenter* OR (process_name:docker AND cmdline:*--privileged*)`,
		},
		{
			"Hunt: Encoded Bash / Python One-Liners",
			"Spot base64-decoded shell or Python one-liners hiding reverse shells and droppers",
			"Defense Evasion", "T1027",
			`(cmdline:*base64 -d* OR cmdline:*base64 --decode*) AND (cmdline:*bash* OR cmdline:*sh* OR cmdline:*python*)`,
		},
		{
			"Hunt: Crypto-Miner Pool Connections",
			"Find endpoints connecting to mining pools or executing XMRig / Stratum protocols",
			"Impact", "T1496",
			`cmdline:*stratum+tcp* OR cmdline:*xmrig* OR dst_port:(3333 OR 4444 OR 14444)`,
		},
		{
			"Hunt: Kerberoasting & Active Directory Enumeration",
			"Identify Kerberos TGS ticket requests (Event 4769 RC4) or BloodHound/SharpHound AD recon",
			"Credential Access", "T1558.003",
			`log_message:*4769* OR cmdline:*SharpHound* OR cmdline:*BloodHound* OR cmdline:*Rubeus*`,
		},
		{
			"Hunt: Remote Management & Pivoting Tunnels",
			"Detect unauthorized Ngrok, Chisel, Ligolo-ng, Cloudflare Tunnel, or SSH reverse port forwarding",
			"Command and Control", "T1572",
			`process_name:(chisel OR ligolo OR ngrok OR cloudflared) OR (process_name:ssh AND cmdline:* -R *)`,
		},
	}
	total := 0
	for _, t := range tpls {
		total += seedExecCount(ctx, tx, `
			INSERT INTO hunt_templates
				(name, description, mitre_tactic, mitre_technique, kql_query,
				 is_active, tenant_id, created_by)
			SELECT $1, $2, $3, $4, $5, true, $6, 'system'
			WHERE NOT EXISTS (SELECT 1 FROM hunt_templates WHERE tenant_id = $6 AND name = $1)`,
			t.name, t.desc, t.tactic, t.technique, t.query, tid,
		)
	}
	return total
}

func seedStarterPlaybooks(ctx context.Context, tx *sql.Tx, tid int) int {
	type step struct {
		order                            int
		actionType, payload, cond, label string
	}
	playbooks := []struct {
		name, triggerType, actionType string
		steps                         []step
	}{
		{
			"Ransomware: Full Containment Response (Template)",
			"alert_critical", "isolate_host",
			[]step{
				{1, "collect_processes", `{}`, ``, "snapshot_processes"},
				{2, "collect_connections", `{}`, ``, "snapshot_connections"},
				{3, "isolate_host", `{}`, ``, "isolate_endpoint"},
			},
		},
		{
			"C2 Beacon: Block & Collect Evidence (Template)",
			"alert_high", "collect_connections",
			[]step{
				{1, "collect_connections", `{}`, ``, "collect_network"},
				{2, "collect_processes", `{}`, ``, "collect_processes"},
				{3, "block_ip", `{"ip":"{{alert.source_ip}}"}`, ``, "block_c2_ip"},
			},
		},
		{
			"YARA Malware Match: Quarantine & Snapshot (Template)",
			"YARA Match", "quarantine_file",
			[]step{
				{1, "quarantine_file", `{"path":"{{alert.file_path}}"}`, ``, "quarantine_artifact"},
				{2, "collect_processes", `{}`, ``, "snapshot_processes"},
			},
		},
		{
			"Brute Force SSH/RDP: Block Source IP (Template)",
			"Brute Force", "block_ip",
			[]step{
				{1, "block_ip", `{"ip":"{{alert.source_ip}}"}`, ``, "block_attacker_ip"},
			},
		},
		{
			"Privilege Escalation: Capture Host Triage (Template)",
			"Privilege Escalation", "collect_processes",
			[]step{
				{1, "collect_processes", `{}`, ``, "capture_processes"},
				{2, "collect_users", `{}`, ``, "capture_users"},
			},
		},
		{
			"Persistence Alert: Audit Startup & Scheduled Tasks (Template)",
			"Persistence", "collect_startup",
			[]step{
				{1, "collect_startup", `{}`, ``, "audit_startup"},
				{2, "collect_scheduled_tasks", `{}`, ``, "audit_scheduled_tasks"},
			},
		},
		{
			"Linux Reverse Shell: Kill Process & Capture Network (Template)",
			"Reverse Shell", "kill_process",
			[]step{
				{1, "collect_connections", `{}`, ``, "capture_sockets"},
				{2, "collect_processes", `{}`, ``, "capture_process_tree"},
				{3, "kill_process", `{"pid":"{{alert.pid}}"}`, ``, "terminate_shell"},
			},
		},
		{
			"Webshell Detected: Quarantine & Triage Web Host (Template)",
			"Webshell", "quarantine_file",
			[]step{
				{1, "quarantine_file", `{"path":"{{alert.file_path}}"}`, ``, "quarantine_webshell"},
				{2, "collect_connections", `{}`, ``, "capture_web_connections"},
				{3, "collect_processes", `{}`, ``, "capture_web_procs"},
			},
		},
		{
			"Critical CISA KEV Exposure: Open Remediation Case (Template)",
			"kev_vulnerability", "create_case",
			[]step{
				{1, "create_case", `{"title":"Patch CISA KEV vulnerability on {{alert.hostname}}","severity":"critical"}`, ``, "open_patch_case"},
			},
		},
		{
			"Malicious JA3 / TLS C2 Match: Block & Snapshot (Template)",
			"JA3 Match", "block_ip",
			[]step{
				{1, "collect_connections", `{}`, ``, "capture_tls_sockets"},
				{2, "block_ip", `{"ip":"{{alert.destination_ip}}"}`, ``, "block_ja3_dest"},
			},
		},
		{
			"New Admin Account Created: Audit Users & Escalate (Template)",
			"New User Created", "collect_users",
			[]step{
				{1, "collect_users", `{}`, ``, "snapshot_local_users"},
				{2, "create_case", `{"title":"Verify new account on {{alert.hostname}}","severity":"high"}`, ``, "open_audit_case"},
			},
		},
		{
			"Compromised Mobile Device (MDM): Collect Posture & Lock (Template)",
			"mdm_root_detected", "mdm_lock",
			[]step{
				{1, "create_case", `{"title":"Root/Tamper detected on mobile device {{alert.hostname}}","severity":"high"}`, ``, "open_mdm_case"},
			},
		},
	}

	total := 0
	for _, p := range playbooks {
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM playbooks WHERE tenant_id=$1 AND name=$2)`, tid, p.name).Scan(&exists); err != nil || exists {
			continue
		}
		var pbID int
		// Always seeded with enabled=false so no automated containment runs until an admin reviews and enables it.
		if err := tx.QueryRowContext(ctx, `
			INSERT INTO playbooks (name, trigger_type, action_type, enabled, tenant_id)
			VALUES ($1, $2, $3, false, $4)
			RETURNING id`,
			p.name, p.triggerType, p.actionType, tid,
		).Scan(&pbID); err != nil {
			slog.Warn("starter playbook insert skipped", "name", p.name, "err", err)
			continue
		}
		total++
		for _, s := range p.steps {
			payload := s.payload
			if payload == "" {
				payload = "{}"
			}
			_ = seedExecCount(ctx, tx, `
				INSERT INTO playbook_actions
					(playbook_id, step_order, action_type, payload, condition_expr,
					 max_retries, retry_delay_secs, timeout_seconds, run_parallel,
					 step_name, tenant_id)
				VALUES ($1, $2, $3, $4::jsonb, $5, 0, 5, 60, false, $6, $7)`,
				pbID, s.order, s.actionType, payload, s.cond, s.label, tid,
			)
		}
	}
	return total
}

func seedStarterFirewallTemplates(ctx context.Context, tx *sql.Tx, tid int) int {
	rules := []struct {
		name, srcIP, dstIP, proto, action, group, desc, direction string
		port, priority                                            int
		logEnabled                                                bool
	}{
		{"Block Inbound Telnet (Template)", "0.0.0.0/0", "0.0.0.0/0", "tcp", "deny", "Hardening", "Block plaintext Telnet (23) inbound — enable after verifying no legacy devices require it", "in", 23, 10, true},
		{"Block Inbound RDP from Internet (Template)", "0.0.0.0/0", "0.0.0.0/0", "tcp", "deny", "Hardening", "Block direct RDP (3389) from untrusted networks — restrict RDP to VPN/bastion", "in", 3389, 20, true},
		{"Block Inbound SMB (Template)", "0.0.0.0/0", "0.0.0.0/0", "tcp", "deny", "Hardening", "Block inbound SMB (445) from untrusted sources — lateral movement & ransomware vector", "in", 445, 30, true},
		{"Block Inbound NetBIOS (Template)", "0.0.0.0/0", "0.0.0.0/0", "tcp", "deny", "Hardening", "Block legacy NetBIOS (139) inbound", "in", 139, 40, true},
		{"Block Inbound TFTP (Template)", "0.0.0.0/0", "0.0.0.0/0", "udp", "deny", "Hardening", "Block inbound TFTP (69) — commonly abused for staging", "in", 69, 50, true},
		{"Block Inbound WinRM HTTP (Template)", "0.0.0.0/0", "0.0.0.0/0", "tcp", "deny", "Hardening", "Block unencrypted WinRM (5985) from external networks", "in", 5985, 60, true},
		{"Block Inbound SNMP UDP (Template)", "0.0.0.0/0", "0.0.0.0/0", "udp", "deny", "Hardening", "Block external SNMP (161) to prevent amplification and config leaks", "in", 161, 70, true},
		{"Block Outbound IRC C2 (Template)", "0.0.0.0/0", "0.0.0.0/0", "tcp", "deny", "C2 Prevention", "Block outbound IRC (6667) — legacy botnet C2 channel", "out", 6667, 200, true},
		{"Block Outbound Tor SOCKS (Template)", "0.0.0.0/0", "0.0.0.0/0", "tcp", "deny", "C2 Prevention", "Block outbound Tor SOCKS port (9050)", "out", 9050, 210, true},
		{"Block Inbound Exposed MySQL (Template)", "0.0.0.0/0", "0.0.0.0/0", "tcp", "deny", "Database Hardening", "Prevent direct external exposure of MySQL/MariaDB (3306)", "in", 3306, 300, true},
		{"Block Inbound Exposed PostgreSQL (Template)", "0.0.0.0/0", "0.0.0.0/0", "tcp", "deny", "Database Hardening", "Prevent direct external exposure of PostgreSQL (5432)", "in", 5432, 310, true},
		{"Block Inbound Exposed Redis (Template)", "0.0.0.0/0", "0.0.0.0/0", "tcp", "deny", "Database Hardening", "Prevent unauthenticated external Redis (6379) compromise", "in", 6379, 320, true},
		{"Block Inbound Exposed MongoDB (Template)", "0.0.0.0/0", "0.0.0.0/0", "tcp", "deny", "Database Hardening", "Prevent direct external MongoDB (27017) exposure", "in", 27017, 330, true},
		{"Block Inbound Exposed Elasticsearch (Template)", "0.0.0.0/0", "0.0.0.0/0", "tcp", "deny", "Database Hardening", "Prevent external access to Elasticsearch HTTP API (9200)", "in", 9200, 340, true},
		{"Block Inbound Unencrypted Docker API (Template)", "0.0.0.0/0", "0.0.0.0/0", "tcp", "deny", "Cloud & Container", "Block exposed Docker daemon TCP API (2375) — immediate root RCE risk", "in", 2375, 350, true},
		{"Block Inbound Memcached (Template)", "0.0.0.0/0", "0.0.0.0/0", "udp", "deny", "Cloud & Container", "Block external Memcached UDP (11211) DDoS amplification & data leak risk", "in", 11211, 360, true},
	}
	total := 0
	for _, r := range rules {
		// Always seeded with enabled=false so no host traffic is blocked until an admin explicitly activates a rule.
		total += seedExecCount(ctx, tx, `
			INSERT INTO firewall_rules
				(name, source_ip, destination_ip, protocol, port, action, enabled,
				 priority, tenant_id, group_name, description, direction, log_enabled, hit_count, created_by)
			SELECT $1, $2, $3, $4, $5, $6, false, $7, $8, $9, $10, $11, $12, 0, 'system'
			WHERE NOT EXISTS (SELECT 1 FROM firewall_rules WHERE tenant_id = $8 AND name = $1)`,
			r.name, r.srcIP, r.dstIP, r.proto, r.port, r.action,
			r.priority, tid, r.group, r.desc, r.direction, r.logEnabled,
		)
	}
	return total
}

func starterPGArray(ss []string) string {
	if len(ss) == 0 {
		return "{}"
	}
	var b strings.Builder
	b.WriteByte('{')
	for i, s := range ss {
		if i > 0 {
			b.WriteByte(',')
		}
		escaped := strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`)
		b.WriteByte('"')
		b.WriteString(escaped)
		b.WriteByte('"')
	}
	b.WriteByte('}')
	return b.String()
}
