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
//   - Detection/reference libraries (YARA, Correlation, Threat Actors, Public
//     Threat Feeds with ioc_count=0, Hunt Templates) are enabled out of the box.
//   - Active-enforcement templates (SOAR Playbooks, Firewall Baselines) are
//     always inserted with enabled=false so no host is isolated and no traffic
//     is blocked without explicit administrator activation.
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
			_ = tx.QueryRowContext(ctx, q, args...).Scan(&n)
			return n
		}
		out.AgentsCount = count(`SELECT COUNT(*) FROM agents WHERE tenant_id=$1 AND COALESCE(machine_id,'') NOT LIKE 'logsource-%'`, tenantID)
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
	n, _ := res.RowsAffected()
	return int(n)
}

func seedStarterYARA(ctx context.Context, tx *sql.Tx, tid int) int {
	rules := []struct{ name, desc, content string }{
		{
			"Mimikatz_Strings",
			"Detects common Mimikatz credential-dumper strings on disk or in memory dumps",
			`rule Mimikatz_Strings {
  meta:
    description = "Detects Mimikatz credential dumper"
    severity    = "critical"
  strings:
    $s1 = "sekurlsa::logonpasswords" ascii nocase
    $s2 = "privilege::debug" ascii nocase
    $s3 = "lsadump::dcsync" ascii nocase
    $s4 = "mimikatz" ascii nocase wide
  condition:
    2 of them
}`,
		},
		{
			"CobaltStrike_Beacon",
			"Detects Cobalt Strike beacon shellcode and staging artefacts",
			`rule CobaltStrike_Beacon {
  meta:
    description = "Detects Cobalt Strike beacon artefacts"
    severity    = "critical"
  strings:
    $b1 = { 4D 5A 90 00 03 00 00 00 }
    $b2 = "ReflectiveLoader" ascii
    $b3 = "%s (admin)" ascii
    $cfg = { 00 01 00 01 00 02 ?? ?? 00 02 00 01 00 02 }
  condition:
    ($b2 and $b1) or ($b3 and $cfg)
}`,
		},
		{
			"Meterpreter_Reverse_Shell",
			"Detects Metasploit Meterpreter reverse shell payload patterns",
			`rule Meterpreter_Reverse_Shell {
  meta:
    description = "Detects Meterpreter reverse shell artefacts"
    severity    = "high"
  strings:
    $s1 = "meterpreter" ascii nocase
    $s2 = "stdapi_sys_process_execute" ascii
    $s3 = "core_loadlib" ascii
    $h  = { FC E8 82 00 00 00 60 89 E5 31 C0 64 8B }
  condition:
    2 of ($s*) or $h
}`,
		},
		{
			"WannaCry_Ransomware",
			"Detects WannaCry/WannaCrypt ransomware artefacts",
			`rule WannaCry_Ransomware {
  meta:
    description = "Detects WannaCry ransomware"
    severity    = "critical"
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
			"Webshell_Generic",
			"Detects common PHP/ASPX webshell patterns",
			`rule Webshell_Generic {
  meta:
    description = "Detects PHP and ASPX webshells"
    severity    = "high"
  strings:
    $p1 = "eval(base64_decode(" ascii nocase
    $p2 = "eval(gzinflate(" ascii nocase
    $p3 = "passthru($_" ascii nocase
    $p4 = "exec($_REQUEST" ascii nocase
    $a1 = "cmd.exe /c" ascii nocase
    $a2 = "<%@ Page Language=" ascii
  condition:
    any of ($p*) or ($a2 and $a1)
}`,
		},
		{
			"ProcessHollowing_Injector",
			"Detects process hollowing and memory-injection API sequences",
			`rule ProcessHollowing_Injector {
  meta:
    description = "Detects process hollowing / code injection"
    severity    = "high"
  strings:
    $s1 = "NtUnmapViewOfSection" ascii
    $s2 = "WriteProcessMemory" ascii
    $s3 = "SetThreadContext" ascii
    $s4 = "ResumeThread" ascii
    $s5 = "CreateProcess" ascii
  condition:
    4 of them
}`,
		},
		{
			"CredentialDumper_LSASS",
			"Detects tools that target LSASS memory for credential extraction",
			`rule CredentialDumper_LSASS {
  meta:
    description = "Detects LSASS credential dumping tools"
    severity    = "critical"
  strings:
    $s1 = "lsass.exe" ascii nocase wide
    $s2 = "MiniDumpWriteDump" ascii
    $s3 = "OpenProcess" ascii
    $s4 = "lsasrv.dll" ascii nocase
    $s5 = "wdigest" ascii nocase
  condition:
    3 of them
}`,
		},
		{
			"Ransomware_FileEncryptor",
			"Detects generic ransomware file enumeration and encryption behaviour",
			`rule Ransomware_FileEncryptor {
  meta:
    description = "Generic ransomware file encryption detector"
    severity    = "critical"
  strings:
    $r1 = "YOUR_FILES_ARE_ENCRYPTED" ascii nocase wide
    $r2 = "HOW_TO_DECRYPT" ascii nocase wide
    $r3 = "bitcoin" ascii nocase wide
    $r4 = "CryptEncrypt" ascii
    $r5 = "FindFirstFileW" ascii
  condition:
    ($r4 and $r5 and 1 of ($r1,$r2,$r3))
}`,
		},
		{
			"CryptoMiner_XMRig",
			"Detects XMRig and Stratum cryptocurrency miner strings",
			`rule CryptoMiner_XMRig {
  meta:
    description = "Detects XMRig cryptocurrency miner"
    severity    = "high"
  strings:
    $m1 = "stratum+tcp://" ascii nocase
    $m2 = "stratum+ssl://" ascii nocase
    $m3 = "randomx" ascii nocase
    $m4 = "xmrig" ascii nocase
  condition:
    2 of them
}`,
		},
		{
			"Rootkit_DriverLoad",
			"Detects suspicious kernel driver loading artefacts",
			`rule Rootkit_DriverLoad {
  meta:
    description = "Detects rootkit driver loading artefacts"
    severity    = "high"
  strings:
    $s1 = "ZwLoadDriver" ascii
    $s2 = "\\\\Driver\\\\" ascii wide
    $s3 = "ObRegisterCallbacks" ascii
    $s4 = "PsSetCreateProcessNotifyRoutine" ascii
  condition:
    2 of them
}`,
		},
	}
	total := 0
	for _, r := range rules {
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
		{"Port Scan: >20 Unique Ports in 2 min", "Sequential or random port probing from one source — reconnaissance activity", "medium", "T1046", "alert", "threshold", "network", 2, 20},
		{"C2 Beacon: Periodic Outbound Every 60s", "Regular periodic outbound connections to a single IP — C2 heartbeat pattern", "high", "T1071", "create_incident", "periodic", "network", 5, 5},
		{"Lateral Movement: 3+ Hosts in 10 min", "Endpoint connecting to 3+ internal hosts in a short window — pivot detection", "high", "T1021", "alert", "threshold", "network", 10, 3},
		{"Data Exfil: Large Outbound >100MB in 1h", "Unusually large outbound data transfer — potential exfiltration event", "critical", "T1048", "create_incident", "volume", "network", 60, 1},
		{"Privilege Escalation Chain Detected", "Low-privilege process spawning high-privilege child within 2 min", "critical", "T1068", "create_incident", "sequence", "process", 2, 2},
		{"Ransomware: Mass File Modification", "Rapid modification of >50 files in 1 min — ransomware encryption pattern", "critical", "T1486", "create_incident", "threshold", "fim", 1, 50},
		{"Account Created Then Used Immediately", "New user account created and authenticated within 5 min — persistence pattern", "high", "T1136", "alert", "sequence", "auth_log", 5, 2},
		{"DNS Tunneling: High-Frequency DNS Queries", "Abnormal DNS query rate to a single domain — DNS tunneling indicator", "high", "T1071.004", "alert", "threshold", "dns", 5, 50},
		{"Impossible Travel: Auth from 2+ Countries", "Logins from geographically impossible locations within a short timeframe", "high", "T1078", "alert", "geo_anomaly", "auth_log", 30, 2},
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
			"Lazarus Group", "North Korea", "financial", "nation-state",
			"DPRK-attributed group responsible for financial theft, supply-chain intrusions, and destructive ransomware campaigns.",
			[]string{"Hidden Cobra", "ZINC", "Guardians of Peace"},
			[]string{"financial", "cryptocurrency", "defense", "government"},
			[]string{"T1566", "T1190", "T1486", "T1059", "T1070"},
		},
		{
			"APT41", "China", "espionage_financial", "nation-state",
			"Dual espionage and financially motivated group known for supply-chain compromises and web-facing application exploitation.",
			[]string{"Winnti", "Barium", "Double Dragon"},
			[]string{"technology", "healthcare", "telecommunications", "gaming"},
			[]string{"T1195", "T1190", "T1078", "T1505.003", "T1027"},
		},
		{
			"Sandworm", "Russia", "sabotage", "nation-state",
			"GRU Unit 74455 linked to destructive wiper and critical-infrastructure operations.",
			[]string{"Voodoo Bear", "BlackEnergy", "TeleBots"},
			[]string{"energy", "government", "media", "financial"},
			[]string{"T1486", "T1561", "T1485", "T1565", "T1059"},
		},
		{
			"FIN7", "Unknown", "financial", "high",
			"Financially motivated intrusion group targeting retail, hospitality, and enterprise payment infrastructure.",
			[]string{"Carbanak", "Navigator Group", "Sangria Tempest"},
			[]string{"retail", "hospitality", "financial", "restaurant"},
			[]string{"T1566.001", "T1059.001", "T1055", "T1003", "T1041"},
		},
		{
			"Scattered Spider", "Unknown", "financial", "high",
			"Social-engineering and identity-focused threat group targeting SSO, MFA fatigue, cloud consoles, and ransomware extortion.",
			[]string{"UNC3944", "Octo Tempest", "0ktapus"},
			[]string{"technology", "telecommunications", "hospitality", "financial"},
			[]string{"T1078", "T1621", "T1556", "T1486", "T1219"},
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
		{"Abuse.ch URLhaus", "https://urlhaus.abuse.ch/downloads/csv_recent/", "flatfile", "csv"},
		{"Abuse.ch Feodo Tracker C2 IPs", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "flatfile", "csv"},
		{"CISA KEV Catalog", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "flatfile", "json"},
		{"Abuse.ch MalwareBazaar Recent", "https://bazaar.abuse.ch/export/csv/recent/", "flatfile", "csv"},
		{"Emerging Threats Compromised IPs", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", "flatfile", "csv"},
		{"ThreatFox Recent IOCs", "https://threatfox.abuse.ch/export/csv/recent/", "flatfile", "csv"},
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
			"Find PowerShell commands used to download and execute payloads via IEX, Invoke-Expression, or WebClient",
			"Execution", "T1059.001",
			`process_name:"powershell.exe" AND (cmdline:*IEX* OR cmdline:*Invoke-Expression* OR cmdline:*DownloadString* OR cmdline:*WebClient*)`,
		},
		{
			"Hunt: Living off the Land Binaries",
			"Find LOLBin abuse — certutil, mshta, regsvr32, curl, or wget fetching remote payloads",
			"Defense Evasion", "T1218",
			`process_name:(certutil.exe OR mshta.exe OR regsvr32.exe OR curl OR wget) AND (cmdline:*http* OR cmdline:*ftp*)`,
		},
		{
			"Hunt: Suspicious Parent-Child Process",
			"Detect Office apps or browsers spawning command shells or script interpreters",
			"Execution", "T1059",
			`parent_process:(winword.exe OR excel.exe OR outlook.exe OR chrome OR firefox) AND process_name:(cmd.exe OR powershell.exe OR bash OR sh)`,
		},
		{
			"Hunt: Credential Access via LSASS / Shadow",
			"Find attempts to dump LSASS memory on Windows or read /etc/shadow on Linux",
			"Credential Access", "T1003",
			`cmdline:*lsass* OR cmdline:*/etc/shadow* OR cmdline:*sekurlsa*`,
		},
		{
			"Hunt: Persistence via Startup / Cron / LaunchAgents",
			"Find modifications to Registry Run keys, cron spools, systemd units, or macOS LaunchAgents",
			"Persistence", "T1547",
			`cmdline:*LaunchAgents* OR cmdline:*crontab* OR cmdline:*CurrentVersion\\Run*`,
		},
		{
			"Hunt: Shadow Copy & Backup Deletion",
			"Detect ransomware precursor commands deleting shadow copies or backups",
			"Impact", "T1490",
			`process_name:(vssadmin.exe OR wmic.exe OR bcdedit.exe OR wbadmin.exe) AND (cmdline:*delete* OR cmdline:*shadows*)`,
		},
		{
			"Hunt: SSH & Sudo Privilege Escalation",
			"Review unexpected sudo escalations or newly added SSH authorized_keys entries",
			"Privilege Escalation", "T1548",
			`log_message:*sudo:* OR log_message:*authorized_keys* OR log_message:*useradd*`,
		},
		{
			"Hunt: Unusual Outbound Connections",
			"Identify endpoints making outbound connections on non-standard ports to external IPs",
			"Command and Control", "T1071",
			`direction:outbound AND NOT dst_port:(80 OR 443 OR 53 OR 123)`,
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
			"C2 Beacon: Collect Evidence & Alert (Template)",
			"alert_high", "collect_connections",
			[]step{
				{1, "collect_connections", `{}`, ``, "collect_network"},
				{2, "collect_processes", `{}`, ``, "collect_processes"},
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
		{"Block Outbound IRC C2 (Template)", "0.0.0.0/0", "0.0.0.0/0", "tcp", "deny", "C2 Prevention", "Block outbound IRC (6667) — legacy botnet C2 channel", "out", 6667, 200, true},
		{"Block Outbound Tor SOCKS (Template)", "0.0.0.0/0", "0.0.0.0/0", "tcp", "deny", "C2 Prevention", "Block outbound Tor SOCKS port (9050)", "out", 9050, 210, true},
		{"Block Inbound Exposed MySQL (Template)", "0.0.0.0/0", "0.0.0.0/0", "tcp", "deny", "Hardening", "Prevent direct external exposure of MySQL (3306)", "in", 3306, 300, true},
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
