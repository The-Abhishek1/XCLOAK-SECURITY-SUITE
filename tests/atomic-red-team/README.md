# Atomic Red Team (MITRE ATT&CK) Detection Validation Suite

This suite deterministically validates Xcloak Security Suite's detection engines against **MITRE ATT&CK / Atomic Red Team** telemetry across all **13 tactics** — plus benign baseline controls to verify **0% false positives** — on every commit and pull request in CI.

## What Is Tested (Zero Mocked Rules)

1. **Production Sigma Engine (`xcloak-platform/backend/services/atomic_red_team_test.go`)**
   - Parses all **102 production Sigma rules** directly from the shipped SQL migrations (`000056_sigma_rule_library.up.sql` & `000059_sigma_rule_pack_v2.up.sql`).
   - Replays all 53 scenarios in [scenarios.json](scenarios.json) (**43 attack scenarios + 10 benign false-positive controls**) through the exact production pipeline: `NormalizeLog` → `ruleMatchesLogsource` → `matchSigmaRuleWithFields`.
2. **Specialized EDR Heuristics (`TestAtomicRedTeam_EDRHeuristics`)**
   - **T1490** Ransomware kill-chain patterns (`vssadmin`, `wmic shadowcopy`, `wbadmin`, `bcdedit`, `diskshadow`) + benign admin commands.
   - **T1059 / T1055 / T1068** Suspicious parent→child process chains (Office→Shell, `mshta`→PowerShell, `spoolsv`→`cmd`, `svchost`→PowerShell) + benign chains.
   - **T1218 / T1140 / T1047** LOLBin command-line abuse (`certutil`, `regsvr32`, `mshta`, `bitsadmin`, `wmic`, `rundll32`, `odbcconf`, PowerShell IEX) + benign usage.
3. **Pure-Go Endpoint YARA Scanner (`xcloak-agent-desktop/agent/atomic_yara_test.go`)**
   - Tests the zero-CGO pure-Go YARA scanner (`runYaraPureGo`) against safe synthetic indicator fixtures (EICAR, T1003.001 Mimikatz markers, T1505.003 PHP webshell, T1059.004 bash reverse shell, T1496 cryptominer stratum) + benign source/config controls.

## Run Locally (2 Seconds, Zero External Services)

```bash
# 1. Run backend Sigma + EDR Atomic Red Team suite
cd xcloak-platform/backend
go test -v ./services -run TestAtomicRedTeam

# 2. Regenerate the Markdown ATT&CK coverage matrix
ATOMIC_REPORT_OUT=../../docs/atomic-red-team-results.md \
  go test -v ./services -run TestAtomicRedTeam_SigmaDetectionSuite

# 3. Run endpoint pure-Go YARA Atomic suite
cd ../../xcloak-agent-desktop
go test -v ./agent -run TestAtomicYara
```

## Live-Stack Replay (Optional)

To replay synthetic attack telemetry against a running Xcloak server's `/api/ingest` endpoint, see [test_detections.sh](../../test_detections.sh):

```bash
XCLOAK_KEY=<your-log-source-api-key> bash test_detections.sh
```

## Latest Auto-Generated Results

See [docs/atomic-red-team-results.md](../../docs/atomic-red-team-results.md).
