# Xcloak Atomic Red Team (MITRE ATT&CK) Detection Validation Results

This report is **auto-generated directly by CI** (`go test ./services -run TestAtomicRedTeam`) against the actual production Sigma rule migrations (`000056_sigma_rule_library.up.sql` & `000059_sigma_rule_pack_v2.up.sql`), `NormalizeLog`, `ruleMatchesLogsource`, and `matchSigmaRuleWithFields`.

## Executive Summary

| Metric | Result |
| --- | --- |
| **Suite Version** | `1.2.0` |
| **Production Sigma Rules Loaded** | `102` |
| **Atomic Attack Scenarios Detected (True Positives)** | **43 / 43 (100.0%)** |
| **Benign Baseline Controls Clean (True Negatives)** | **10 / 10 (0.0% FP rate)** |
| **EDR Heuristics (T1490 Ransomware, T1059 Chains, T1218 LOLBins)** | **PASS** |
| **Pure-Go Agent YARA Atomic Suite (`xcloak-agent-desktop`)** | **PASS (0 FP)** |

## Coverage by MITRE ATT&CK Tactic

| MITRE ATT&CK Tactic | Detected | Status |
| --- | :---: | :---: |
| Collection | 1 / 1 | PASS |
| Command and Control | 1 / 1 | PASS |
| Credential Access | 7 / 7 | PASS |
| Defense Evasion | 7 / 7 | PASS |
| Discovery | 1 / 1 | PASS |
| Execution | 5 / 5 | PASS |
| Exfiltration | 1 / 1 | PASS |
| Impact | 2 / 2 | PASS |
| Initial Access | 5 / 5 | PASS |
| Lateral Movement | 3 / 3 | PASS |
| Persistence | 5 / 5 | PASS |
| Privilege Escalation | 4 / 4 | PASS |
| Reconnaissance | 1 / 1 | PASS |

## Scenario-by-Scenario Matrix

| Scenario ID | Technique | Tactic | Platform | Expected Rule | Outcome |
| --- | --- | --- | --- | --- | :---: |
| `ART-T1590.002-01` | `T1590.002` | Reconnaissance | linux | DNS Zone Transfer Attempt | **PASS** (Detected) |
| `ART-T1110.001-01` | `T1110.001` | Initial Access | linux | SSH Brute Force Login Attempts | **PASS** (Detected) |
| `ART-T1110.001-02` | `T1110.001` | Initial Access | windows | RDP Brute Force via Windows Event Log | **PASS** (Detected) |
| `ART-T1190-01` | `T1190` | Initial Access | web | Log4Shell Exploitation Attempt | **PASS** (Detected) |
| `ART-T1190-02` | `T1190` | Initial Access | web | SQL Injection Pattern in Web Logs | **PASS** (Detected) |
| `ART-T1190-03` | `T1190` | Initial Access | web | Path Traversal Attack Detected | **PASS** (Detected) |
| `ART-T1059.001-01` | `T1059.001` | Execution | windows | PowerShell Encoded Command Execution | **PASS** (Detected) |
| `ART-T1059.001-02` | `T1059.001` | Execution | windows | PowerShell Download Cradle | **PASS** (Detected) |
| `ART-T1059.004-01` | `T1059.004` | Execution | linux | Linux Bash Reverse Shell | **PASS** (Detected) |
| `ART-T1047-01` | `T1047` | Execution | windows | Suspicious WMIC Remote Execution | **PASS** (Detected) |
| `ART-T1053.005-01` | `T1053.005` | Execution | windows | Scheduled Task Created via schtasks | **PASS** (Detected) |
| `ART-T1053.003-01` | `T1053.003` | Persistence | linux | New Cron Job Added on Linux | **PASS** (Detected) |
| `ART-T1098.004-01` | `T1098.004` | Persistence | linux | SSH Authorized Keys Modification | **PASS** (Detected) |
| `ART-T1547.001-01` | `T1547.001` | Persistence | windows | Registry Run Key Persistence | **PASS** (Detected) |
| `ART-T1546.003-01` | `T1546.003` | Persistence | windows | WMI Event Subscription for Persistence | **PASS** (Detected) |
| `ART-T1197-01` | `T1197` | Persistence | windows | BITS Job Used for Persistence or Download | **PASS** (Detected) |
| `ART-T1548.001-01` | `T1548.001` | Privilege Escalation | linux | SUID / SGID Binary Execution | **PASS** (Detected) |
| `ART-T1548.002-01` | `T1548.002` | Privilege Escalation | windows | UAC Bypass via Fodhelper or Eventvwr | **PASS** (Detected) |
| `ART-T1548.003-01` | `T1548.003` | Privilege Escalation | linux | Sudo Privilege Escalation to Root | **PASS** (Detected) |
| `ART-T1611-01` | `T1611` | Privilege Escalation | kubernetes | Docker Socket Accessed from Container | **PASS** (Detected) |
| `ART-T1070.001-01` | `T1070.001` | Defense Evasion | windows | Windows Security Log Cleared | **PASS** (Detected) |
| `ART-T1562.001-01` | `T1562.001` | Defense Evasion | windows | AMSI Bypass Technique Detected | **PASS** (Detected) |
| `ART-T1562.008-01` | `T1562.008` | Defense Evasion | cloud | AWS CloudTrail Logging Disabled or Deleted | **PASS** (Detected) |
| `ART-T1140-01` | `T1140` | Defense Evasion | windows | CertUtil Used to Download or Decode File | **PASS** (Detected) |
| `ART-T1218.005-01` | `T1218.005` | Defense Evasion | windows | Mshta Remote Content Execution | **PASS** (Detected) |
| `ART-T1218.010-01` | `T1218.010` | Defense Evasion | windows | Regsvr32 COM Scriptlet Abuse | **PASS** (Detected) |
| `ART-T1218.011-01` | `T1218.011` | Defense Evasion | windows | Suspicious Rundll32 Process Injection | **PASS** (Detected) |
| `ART-T1003.001-01` | `T1003.001` | Credential Access | windows | Mimikatz Credential Dumping | **PASS** (Detected) |
| `ART-T1003.001-02` | `T1003.001` | Credential Access | windows | LSASS Memory Dump via ProcDump or TaskMgr | **PASS** (Detected) |
| `ART-T1003.002-01` | `T1003.002` | Credential Access | windows | Windows SAM Database Dump | **PASS** (Detected) |
| `ART-T1003.006-01` | `T1003.006` | Credential Access | windows | DCSync Attack Detected | **PASS** (Detected) |
| `ART-T1003.008-01` | `T1003.008` | Credential Access | linux | Shadow Password File Access | **PASS** (Detected) |
| `ART-T1558.003-01` | `T1558.003` | Credential Access | windows | Kerberoasting Attack | **PASS** (Detected) |
| `ART-T1552.005-01` | `T1552.005` | Credential Access | cloud | Cloud Instance Metadata SSRF | **PASS** (Detected) |
| `ART-T1087.002-01` | `T1087.002` | Discovery | windows | Active Directory Enumeration | **PASS** (Detected) |
| `ART-T1021.002-01` | `T1021.002` | Lateral Movement | windows | PsExec Remote Execution | **PASS** (Detected) |
| `ART-T1021.004-01` | `T1021.004` | Lateral Movement | linux | SSH ProxyJump or ProxyCommand Lateral Movement | **PASS** (Detected) |
| `ART-T1550.002-01` | `T1550.002` | Lateral Movement | windows | Pass-the-Hash Attack | **PASS** (Detected) |
| `ART-T1560.001-01` | `T1560.001` | Collection | linux | Sensitive Directory Archived for Exfiltration | **PASS** (Detected) |
| `ART-T1572-01` | `T1572` | Command and Control | linux | Ngrok Tunnel Detected | **PASS** (Detected) |
| `ART-T1567.002-01` | `T1567.002` | Exfiltration | linux | Rclone or Megatools Cloud Exfiltration | **PASS** (Detected) |
| `ART-T1490-01` | `T1490` | Impact | windows | Shadow Copies Deleted | **PASS** (Detected) |
| `ART-T1486-01` | `T1486` | Impact | windows | Ransomware File Extension Pattern | **PASS** (Detected) |
| `BENIGN-01` | `NONE` | Benign Baseline | linux | *(None — Benign Control)* | **PASS** (Clean (0 FP)) |
| `BENIGN-02` | `NONE` | Benign Baseline | windows | *(None — Benign Control)* | **PASS** (Clean (0 FP)) |
| `BENIGN-03` | `NONE` | Benign Baseline | web | *(None — Benign Control)* | **PASS** (Clean (0 FP)) |
| `BENIGN-04` | `NONE` | Benign Baseline | linux | *(None — Benign Control)* | **PASS** (Clean (0 FP)) |
| `BENIGN-05` | `NONE` | Benign Baseline | windows | *(None — Benign Control)* | **PASS** (Clean (0 FP)) |
| `BENIGN-06` | `NONE` | Benign Baseline | linux | *(None — Benign Control)* | **PASS** (Clean (0 FP)) |
| `BENIGN-07` | `NONE` | Benign Baseline | linux | *(None — Benign Control)* | **PASS** (Clean (0 FP)) |
| `BENIGN-08` | `NONE` | Benign Baseline | windows | *(None — Benign Control)* | **PASS** (Clean (0 FP)) |
| `BENIGN-09` | `NONE` | Benign Baseline | linux | *(None — Benign Control)* | **PASS** (Clean (0 FP)) |
| `BENIGN-10` | `NONE` | Benign Baseline | linux | *(None — Benign Control)* | **PASS** (Clean (0 FP)) |

## Reproduce Locally in 2 Seconds

```bash
# Backend Sigma + EDR Atomic Red Team suite (offline, zero DB required)
cd xcloak-platform/backend && go test -v ./services -run TestAtomicRedTeam

# Endpoint pure-Go YARA Atomic suite
cd xcloak-agent-desktop && go test -v ./agent -run TestAtomicYara
```
