# Changelog

All notable changes to Xcloak are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Xcloak uses [semantic versioning](https://semver.org/).

Technical release posts and deep-dives at [blog.xcloak.tech](https://blog.xcloak.tech).

---

## [Unreleased]

Nothing pending — see [roadmap.md](roadmap.md) for planned work.

---

## [1.2.3] — 2026-12-30

### Added
- Database migration `000135_ueba_watchlist_and_insider_policies` creating tenant-scoped, RLS-protected `ueba_watchlist` and `insider_threat_policies` tables.
- `InfraDevices` (`infra_devices`) count in Network Map summary (`network_map_service.go`).
- Optional Ed25519 `signature` field in the Platform Agent Releases publish form.

### Fixed
- **Firewall IP/CIDR Blocking:** `PostFWEBlock` now creates `deny` firewall rules (matching validator actions) and surfaces HTTP 500 on enforcement failure instead of silently returning `201 ok: true`.
- **Hunt Workbench (`IOC`, `TTP`, `Actor` hunts):** Fixed SQL column names (`endpoint_logs.log_source`, `iocs.type`) and parameterized actor search so hunts no longer abort transactions with empty hits.
- **Threat Actors:** Wrapped string slice parameters in `pq.Array(...)` in `UpdateThreatActor` so edits persist cleanly.
- **Suppression Preview Impact:** `PostSupPreview` now computes real `historicalMatches` via `SELECT COUNT(*)`.
- **SOC Metrics:** Tenant-scoped `sigma_rules` and `yara_rules` counts in `GetSMEDetection`.
- **Demo Mode Startup:** Registered `POST /api/demo/start` on the backend and proxied `/api/demo/start` to `BACKEND_INTERNAL_URL` when `NEXT_PUBLIC_DEMO_ONLY !== 'true'`.
- **Agent Releases:** Normalized `-` to `_` in `PublishAgentRelease` and updated platform selector options (`linux_amd64`, `linux_arm64`, `windows_amd64`, etc.) to match agent self-update queries.
- **Active Directory & Defense Evasion:** Populated real threat category counts and `auth_health` in `GetADDashboard`, implemented `isolate_endpoint` dispatch via `agent_tasks`, replaced static AD protocol/lateral cards with real API data, and removed unsupported 501 response action buttons.
- **Insider Threat:** Removed 6 hardcoded fallback policies from `GetInsiderPolicies` so real DB errors are returned.
- **Supply Chain, Risk Posture, Network Map & DFIR:** Fixed `downloads_weekly.toLocaleString()` crash on Supply Chain Third-Party Risk, wired `riskPostureAPI.history(30)` for Risk Posture trends and sparklines, fixed `NaN%` CPU calculation in Network Map `HardwareTab`, and loaded full investigation details via `dfirAPI.getInvestigation(id)` in DFIR.

### Security
- Added `useUser()` RBAC gating (`canWrite`, `canManageAgents`, `canManageIntegrations`, `isAdmin`) and `Modal` confirmation dialogs for destructive actions across Cloud Security, Container Security, Email Security, OT/ICS Security, and Supply Chain Security pages.

---

## [1.2.2] — 2026-12-30

### Changed
- Switched Community Edition to **GNU AGPL-3.0** (free and unlimited endpoints/users for self-hosted deployments) with CLA + Commercial dual-license.
- Defaulted `XCLOAK_ENFORCE_LICENSE=false` in self-hosted Compose and setup scripts, returning unlimited community defaults when license enforcement is disabled.

---

## [1.2.1] — 2026-12-24

### Security
- License minting now requires `LICENSE_SIGNING_KEY`. `AGENT_RELEASE_SIGNING_KEY` is no longer accepted as a fallback.
- `scripts/get-xcloak.sh` now matches the website installer: `umask 077`, HTTPS-only downloads, and Ed25519 release-signature verification.

### Changed
- The Community license file is now `LICENSE-COMMUNITY.md`, formatted as Markdown to match `LICENSE-COMMERCIAL.md`. The license terms are unchanged.
- Community licensing for versions released after this change uses the Xcloak Community License. Community use is free forever, limited to 10 endpoints and 3 users, and that limit does not expire. Use above those limits requires an Xcloak Commercial License. The Xcloak Community License is not an open source license and does not convert to AGPL or any other open source license. Paid editions use the Xcloak Commercial License. Versions already released, including v1.2.0, remain under AGPL-3.0.
- Helm chart metadata is `1.2.0` / `v1.2.0`. Bundled Helm Postgres remains vanilla PostgreSQL 16; Compose continues to use TimescaleDB.
- Production starter packs ship **102** Sigma rules (migrations `000056` + `000059`).
- Installer fallback version stays `v1.2.0` until a `v1.2.1` release is published.

### Fixed
- Console routes now have root `error`, `global-error`, `not-found`, and `loading` UI.
- Operator workflow tests isolate `/api/mdm/self-enroll` clients so the existing 10 requests/minute enrollment rate limit is not exhausted by the suite.
- The Windows agent installer loads the inbox `Microsoft.PowerShell.Security` module before Authenticode verification, including when PowerShell 7 is on `PSModulePath`.
- The Windows agent installer writes `%ProgramData%\XCloak\agent.env`, which is the privileged config path the agent loads after working-directory `.env` files were disabled.

---

## [1.2.0] — 2026-12-20

### Added
- **First-Run Interactive Onboarding Guide & Getting Started Checklist:** New self-hosted installs now land on the Dashboard with a replayable **6-step spotlight onboarding tour** (`Tour.tsx`) and a live-tracked **Getting Started** checklist (`GET /api/settings/onboarding-status`) that auto-checks milestones as endpoints enroll, starter packs load, and SMTP/AI are configured.
- **Built-in Production Starter Security Packs (~215+ Items Out of the Box):** Automatically seeded on `/setup` (and idempotently re-syncable anytime via **Settings → Load / Sync Starter Packs** / `POST /api/settings/load-starter-pack`):
  - **25** cross-platform pure-Go YARA rules (Linux ELF/LD_PRELOAD/BPFDoor, macOS AppleScript/LaunchDaemon, Windows Mimikatz/LSASS/AMSI, Sliver/Havoc/Cobalt Strike/Meterpreter C2, LockBit/Akira/WannaCry ransomware, PHP/ASPX/JSP webshells, Chisel/Ligolo-ng, Cloud/SSH stealers, Log4Shell).
  - **15** multi-stage Correlation rules, **18** MITRE ATT&CK Threat Actor profiles, **8** zero-API-key Public Threat Feeds (honest `ioc_count=0` until synced), and **16** cross-platform Threat Hunting templates (alongside **102** Sigma rules and **10+** JA3 fingerprints).
  - **12** SOAR Playbook templates and **16** cloud/VPS Firewall hardening baselines seeded **disabled by default** (`enabled=false`) so nothing blocks traffic or isolates hosts until explicitly enabled.
- **56-Page `?` Help Menu & Actionable Empty States:** Added a central `pageGuide.ts` covering all 56 console routes with a top-bar **`?`** popover explaining what each module does, where its data comes from, and direct links to docs and setup steps; upgraded `EmptyState`, `DataTable`, `MetricCard`, and date/time utilities to eliminate `null`, `NaN`, and zero-timestamp renders.
- **Offline Self-Hosted Password Reset CLI:** Added `sudo xcloak-setup reset-password <username>` to mint a one-time 1-hour reset link directly in the server terminal when SMTP is not configured.

### Fixed
- **SMTP `From:` Header Double-Wrapping & Email Branding:** Fixed `sendMultipart` in `email_service.go` to preserve named `From` addresses without double-wrapping angle brackets and standardized `Xcloak` casing across email subjects, templates, and headers.

---

## [1.1.1] — 2026-12-20

### Added
- **Native Windows ARM64 Agent (`windows/arm64`):** Built, signed, and published `xcloak-agent-windows-arm64.exe` alongside `windows/amd64` with automatic architecture detection in `xcloak-agent-install.ps1` (including WOW64 detection on Windows ARM64).
- **Live Windows & macOS E2E Installer CI:** Added automated end-to-end installer, enrollment, private CA TLS, token scrubbing, live OS collector telemetry, and uninstall verification on GitHub `windows-latest` and `macos-latest` runners.

### Fixed
- **Broken Logo on `/setup` & `/login`:** Excluded static public assets (`/xcloak-logo.svg`, `/icon.svg`, and image/icon files) from Next.js auth redirects in `middleware.ts` and standardized `Xcloak` brand casing across setup, auth, and onboarding pages.
- **Linux `services` & `startup` Collectors under systemd:** Switched `xcloak-agent-install` from ephemeral `DynamicUser=yes` (which failed D-Bus peer auth with `Transport endpoint is not connected` on `dbus-daemon`) to a dedicated static unprivileged `xcloak-agent` system user while preserving full unit hardening and automatic state migration.
- **First-Boot `auth_logs` Upload Timeout:** Chunked agent auth-log uploads into 250-event batches, eliminated redundant per-log `GetTenantIDByAgentID` queries in the Sigma engine, and moved post-commit `DetectThreats` evaluation out of the HTTP ingest response path.
- **Installer Setup Code & Local TLS UX:** Always print the one-time setup code on fresh installs and pending-setup re-runs, guard `update-ca-certificates`/`update-ca-trust` against `set -e` exits, trust the local CA in Chromium/Brave NSS stores when `certutil` is present, quote paths containing spaces in macOS `agent.env`, and cleanly stop running Windows agent processes before `-Uninstall`/upgrade.

---

## [1.1.0] — 2026-12-20

### Added
- **Native macOS Desktop Agent (`darwin/arm64` & `darwin/amd64`):** Full single-binary macOS endpoint support with native collectors for processes (`ps`), TCP/UDP sockets (`lsof -F`), services & persistence (`launchctl`, `LaunchDaemons`, `LaunchAgents`, crontabs), local accounts (`dscl` / `dseditgroup`), software inventory (`/Applications/*.app` Info.plist, Homebrew formulae & casks, `pkgutil`, `pip`), Unified Auth Logs (`log show --style ndjson`), security posture (FileVault, Gatekeeper, SIP, macOS Application Firewall, Stealth Mode), disk usage, kernel extensions (`kmutil`/`kextstat`), USB inventory (`system_profiler`), and reversible `pfctl` firewall & host isolation anchors (`com.xcloak`).
- **One-Line macOS & Windows Service Installers:** Added signed `xcloak-agent-install-macos.sh` (LaunchDaemon, SHA-256 + Ed25519 verification, `--ca`, `--replace-token`, `--uninstall`) and upgraded `xcloak-agent-install.ps1` (persistent `SYSTEM` Scheduled Task, SHA-256 verification, `-CaCertPath`, enrollment confirmation, token scrubbing, `-Uninstall`) alongside Linux `xcloak-agent-install`.
- **Guided Multi-OS Onboarding Wizard (`/agents/onwards`):** Replaced stacked desktop commands with clean **Linux | Windows | macOS** OS selector tabs with numbered 1-2-3 setup steps, 1-click copy-paste commands, private CA hints, and log verification tips.
- **Unified Brand Logo & iOS Groundwork:** Rolled out the unified Xcloak shield logo across the SOC console, added `ios-v1:<64 hex>` identity support in backend MDM self-enrollment, and added Xcode/Swift CI build verification (iOS App Store release remains marked *Not supported yet*).

---

## [1.0.3] — 2026-12-19

### Added
- **Ubuntu OSV Vulnerability Scanning:** Full support for Ubuntu LTS and non-LTS ecosystems (`Ubuntu:<ver>:LTS` / `Ubuntu:<ver>`) alongside Debian in the package advisory scanner — with 6-hour advisory caching, single-query CISA KEV preloading, `USN`/`DSA`/`DLA` prioritization, and Ubuntu severity/details extraction.
- **Zero-Dependency Pure-Go YARA Fallback:** Desktop agents now run built-in pure-Go YARA scanning automatically when the external `yara` CLI is not installed on Linux/Windows hosts, with full quarantine reporting back to `/api/agents/quarantine`.
- **Android In-App Camera QR Scanner & Android 15/16 Support:** Added live camera QR enrollment (`mobile_scanner` with torch toggle and permission fallback) and switched the Android background monitoring service to `specialUse` to prevent Android 15/16's 6-hour `dataSync` timeout crash.
- **Day-1 Tenant Seeding & Live MDM Fleet Sync:** Newly provisioned tenants now automatically receive all built-in Sigma rules, baseline YARA signatures, and a default **Mobile Security Baseline** MDM compliance policy; enrolled mobile devices mirror automatically into `/mdm` Fleet Dashboard, Inventory, and Compliance views.

### Fixed
- **Live Data & Detail Views:** Fixed silent `a.ip` column and nullable scan bugs in `/api/vm/*` (Vulnerabilities) and `/api/ace/*` (CMDB Assets), added live fallback metrics on `/soc-metrics`, `/executive`, and `/script-runner` before the first daily snapshot, and made Prometheus `RefreshMetrics()` RLS-safe across all active tenants.
- **DFIR, Incidents & Correlation:** Fixed `BuildForensicTimeline` stale `endpoint_connections` columns, alphabetical `MAX(severity)` in alert grouping, missing hostnames on `GET /api/incidents`, and direct auto-incident → alert links in Incident Deep-Dive.
- **Approvals, RBAC & Licensing:** Enforced license `MaxAgentsLimit` server-side and in Settings, supported solo-admin self-approval while keeping strict four-eyes dual control for multi-admin tenants, restricted `execute_script` Live Response to desktop Linux/Windows agents, mirrored endpoint task approvals into `aq_*` audit/analytics tables, and fixed `403` handling on `Settings → Backup & Recovery` for non-platform admins.
- **Web Console UI & Stability:** Wrapped `globals.css` primitives in `@layer components` to fix input icon/placeholder overlap across all 70 routes, fixed `/hunt-workbench` async run polling, eliminated `/network-map` `forwardRef` console warnings, deduplicated time-window dropdowns and MDM device labels, and rounded `/attack-path` risk scores.

---

## [1.0.2] — 2026-12-19

### Added
- **Enterprise Precision Web Console Redesign:** Flat high-contrast Crisp Dark (default) and Crisp Light dual theme across all 70 routes — collapsible accordion sidebar with hover-star pinned favorites, sticky header with breadcrumbs & UTC/Local clock, `⌘K` Command Palette indexing all pages & live entities, unified underline tabs (`.xc-tabs`), toolbars (`.xc-toolbar`), tables (`.g-table`), and shared `Modal` confirmations (zero glassmorphism blur or native `window.confirm` dialogs).
- **1-Command Self-Hosted Upgrades & Auto-Updates:** `sudo xcloak-setup upgrade [--version vX.Y.Z] [--if-available]`, opt-in systemd timer (`sudo xcloak-setup auto-update enable|disable|status`), idempotent `install.sh` re-runs, and live GitHub Release checks in `Settings → System → Updates`.
- **Encrypted Offsite Backups (S3 / R2 / MinIO, GCS, Azure Blob):** Container-native TCP `pg_dump`, optional AES-256-GCM encryption, real SigV4/SAS cloud upload, `Test Connection`, and direct backup downloads in `Settings → System → Backup & Recovery`.

### Fixed
- **Frontend Audit & Reliability:** Fixed DPI infinite-spinner bug when lazy tab fetches reject, wired header Refresh on Log Sources, fixed full-page reloads on Agent Onboarding links, and stabilized Playwright & Go `testenv` CI deadlocks.
- **Release Pipeline:** Fixed `publish-agent-releases` to always upload `.sig` files to GitHub Releases and cleanly skip unreachable SaaS endpoints.

---

## [1.0.1] — 2026-12-18

### Fixed
- **46-Page Web Console & Android Audit:** Added Android `xcloak://enroll` QR deep-linking and user CA trust store support (`AndroidCAStore`), LLM provider auto-resolution, Prometheus/Grafana metrics & dashboard fixes, and billing/licensing sidebar visibility.

---

## [1.0.0] — 2026-12-18

### Added
- **Commercial Licensing & Billing:** Offline-verifiable Ed25519-signed commercial license keys (`xlk_v1.*`) with `LICENSE_PUBLIC_KEY` baked into release builds, persistent 30-day grace window, tier enforcement, Stripe & Paddle checkout/portal/webhook integration, and optional license-key input on first-run `/setup`.
- **Self-Hosted Installer & Helm Chart:** Hardened `install.sh`, `docker-compose.quickstart.yml`, and Helm chart `1.0.0` with pinned images and production security defaults.
- **Unified Design System (Web & Android):** Single "Obsidian & Electric Cyan" theme with synced Dark/Light mode across all 70 web routes (shared `<AuthShell>`, fixed Tailwind tokens, uniform `MetricCard` grids, fixed light/dark contrast) and all Android screens (Agent Mode + Admin Console).
- **Signed Android Release Builds:** Production PKCS12 release signing in Gradle & GitHub Actions (`app-release.apk`).

### Fixed
- **Backend Real Execution Bridges:** Wired `PostQEAction`/`PostQECollectEvidence`, `PostFWEBlock`, and `PostDFIRCollect` to real agent/firewall task dispatchers; replaced fake local-DB-only remediation responses with honest `501 Not Implemented` where external integrations are unconfigured.
- **Web Frontend Quality Pass:** Wired Vulnerability Exception submission form, removed hardcoded asset/investigation sample data from live mode, fixed Playbooks HITL approval button and silent mutation error swallowing, fixed `/hunt-workbench` & `/timeline` URL query pivots, and deduplicated legacy routes.
- **Android App Quality Pass:** Fixed `TimelineScreen`, `UEBAScreen`, `FirewallScreen`, `NBAScreen`/`ClustersScreen` empty-state triggers, `str()` em-dash bugs across edit forms/AI Chat/API Keys/Script Runner, and Agent Mode `Force Sync` + pending MDM command visibility.

---

## [0.4.0] — 2026-08-08

### Fixed

**CI/CD**
- `deploy.yml`, `release.yml`: job-level `if:` conditions referenced the `secrets` context, which GitHub Actions does not permit there (only `github`/`inputs`/`needs`/`vars` are valid) — this broke workflow *parsing* entirely, failing every push and every release instantly with zero jobs run. Replaced with a guard job that evaluates secret presence in a step and exposes it via `needs.*.outputs`.
- `build.yml`: the "Backend (Go)" job was a stripped-down duplicate of `backend-ci.yml` missing the Postgres/Redis service containers — caused a real failure in `TestRequireAuth_RejectsHashRevokedSession`, which needs Redis for the session-blacklist check. Now mirrors `backend-ci.yml`'s services/env.
- `frontend-ci.yml`: the Playwright job was written for a 3-file stub-based smoke suite ("no backend needed"), but the suite grew to 59 spec files, 56 of which are live-integration tests requiring a real backend + seeded DB. Scoped CI to the 3 stub-based smoke specs and added `PLAYWRIGHT_SKIP_LOGIN` so `global-setup.ts` skips its live login when no running spec needs it.
- `release.yml`: `helm/chart-releaser-action` commits the generated `index.yaml` directly to `gh-pages`, which fails with "empty ident name" without a configured git identity — added one. Also required creating the `gh-pages` branch (never existed) and raising the default workflow token permission to read+write.

**Security**
- Bumped `golang.org/x/text` v0.37.0 → v0.39.0, fixing `GO-2026-5970` (reachable via the Shodan IP-enrichment service).

**Agent (desktop)**
- `hexToAddr()`'s IPv6 branch was an unfinished stub (`// return raw hex for now`) — every `tcp6`/`udp6` connection showed as unreadable raw hex instead of a real address. Implemented the little-endian word-reversal decode; added regression tests for IPv4/IPv6/loopback/malformed input.

**Frontend**
- Agent detail page: Live Response Console dispatched `execute_script` tasks with payload `{command}`, but the agent's `ExecuteScriptPayload` struct only recognizes `{script, shell, label}` — every dispatched command silently ran as an empty no-op.
- Agents list: OS filter matched `os.includes('linux')` etc. on the raw self-reported OS string — Ubuntu's `/etc/os-release` `PRETTY_NAME` is literally `"Ubuntu 26.04 LTS"` with no "Linux" substring, so the Linux filter returned zero agents even with real online Linux agents present. Switched to the backend's own normalized `platform_category` field.
- Agents list: 4 icon-only buttons (isolate, bulk-select checkbox, modal close, remove-task) rendered as empty/invisible because `lib/icon-stubs.ts` nulls out every icon app-wide. Added text/symbol fallbacks.
- `icon-stubs.ts`: `Smartphone` was missing entirely (not even null-stubbed) — would have crashed at render.

### Added

- Mobile enrollment token generation wired into the Deploy Agent onboarding wizard (`/agents/onwards`) via a Desktop/Mobile platform toggle. The correct API (`mdmAPI.createToken`, `POST /api/mdm/enrollment-tokens`) already existed but no page ever called it — there was no way to enroll a phone from the web UI at all before this release.
- `docs/TECHNICAL_AUDIT_2026-08-08.md` — full independent technical audit (architecture, security, enterprise readiness, competitive comparison, 6.6/10 overall).

---

## [0.3.1] — 2026-07-08

### Added
- `xcloak-agent` Docker image published to GHCR.

### Fixed
- gosec SAST check run with `-no-fail` so findings surface without failing the build.

---

## [0.3.0] — 2026-07-08

### Fixed
- Resolved CI failures across 5 GitHub Actions workflows.
- Signup form validation and middleware auth redirect for `/signup`.
- Playwright e2e test selectors and middleware public-path handling.
- Backend migration `NOT NULL` constraint issue.
- Frontend build-artifact upload in CI.
- Route registration order affecting the signup-success test.

### Added

**Enterprise Firewall (migration 000063)**
- 9 new rule fields: `direction` (in/out/both), `port_range` (e.g. `8000-9000`, `80,443`), `log_enabled`, `log_prefix`, `expires_at`, `tags`, `created_by`, `updated_by`, `updated_at`
- `firewall_policy` table: per-tenant default-action (allow/deny) + mode (enforcing/audit/disabled)
- 8 new API endpoints: `GET/PUT /api/firewall/policy`, `POST /api/firewall/rules/bulk`, `POST /api/firewall/rules/import`, `GET /api/firewall/templates`, `GET/DELETE /api/firewall/expired`, `GET /api/firewall/conflicts/v2`
- 12 built-in rule templates (SSH allowlist, HTTPS egress, DNS allow, SMB block, etc.)
- CIDR overlap conflict detection using `net.IPNet.Contains`; port-range interval overlap via `ParsePortRange`
- `StartExpiredRuleReaper()` goroutine prunes expired rules every hour
- Agent Linux: atomic `iptables-restore --noflush` apply; incremental fallback; LOG target for `log_enabled`
- Agent Windows: direction-aware `netsh` rules (`-in`/`-out` suffixes when `direction=both`); `localport=` for port ranges
- Frontend: direction badge, bulk select toolbar, template picker modal, default policy toggle, JSON import, per-rule expiry indicator, tags display, full enterprise form
- `firewall_validators.go` fully rewritten: 21 tests pass (CIDR, direction enum, port-range, action enum)

**Deep Packet Inspection / Advanced Detection (migration 000064)**
- `dpi_findings` table: `finding_type`, `severity`, `score`, `indicator`, `description`, `mitre_technique`, `raw_context` (JSONB), `alert_fired`, `detected_at`
- 9 DPI columns on `network_connect_events`: `sni`, `http_host`, `http_method`, `http_path`, `http_user_agent`, `tls_version`, `tls_cipher`, `dpi_proto`, `entropy_score`
- `services/payload_entropy.go`: `ShannonEntropy`, `EntropyScore` (0–100), multi-factor `DGAScore` (entropy + English bigrams + digit ratio + consonant clusters + label length), `URLPathEntropy`, `IsBase64Encoded`
- `services/dga_detector.go`: 25 suspicious TLD bonuses; 3 DGA family matchers (Conficker/Necurs/Mirai-variant); NXDOMAIN storm detection; 30+ domain allowlist; 30-min sweep + real-time DNS pipeline hook; T1568.002
- `services/tls_anomaly_detector.go`: 12 weak cipher patterns; deprecated TLS version detection (SSLv3/1.0/1.1); self-signed cert detection; TLS on non-standard ports; SNI/Host domain fronting; 1-hour dedup; 15-min sweep; T1040/T1553/T1571/T1090.004
- `services/http_inspection_service.go`: 35+ malicious User-Agent signatures (RATs, C2 frameworks, scanners); webshell path detection (20+ patterns); path traversal/null-byte injection; suspicious HTTP methods (PROPFIND, TRACK, TRACE, DEBUG); high-entropy UA detection; 10-min sweep; T1071.001/T1505.003/T1190/T1595
- `services/protocol_anomaly_detector.go`: DNS tunneling (long labels + query rate); protocol-on-wrong-port for 9 protocols; ICMP tunnel (large payload); HTTP CONNECT to RFC 1918 addresses; DNS-over-TCP volume; SMTP on non-standard ports; 10-min sweep; T1071.004/T1571/T1095/T1572/T1048.002
- `dns_security.go` `AnalyzeDNSLogEntry` now delegates DGA scoring to `ScoreDomainDGA()` instead of single-entropy threshold
- `GET /api/dpi/findings` — paginated, filterable by agent/type/severity/alert-only
- `GET /api/dpi/summary` — 24-hour breakdown by finding type + severity
- Agent: `ConnectEvent` model extended with 9 DPI fields; `passive_dpi_linux.go` extracts SNI from TLS ClientHello + HTTP headers from `/proc/<pid>/fd` sockets (80ms timeout goroutine); `passive_dpi_other.go` no-op stub
- Frontend: `/dpi` Deep Inspection page — summary cards, breakdown pills, filterable table with score bars, expand-to-raw-context, MITRE links; Sidebar entry added

> The Firewall/DPI work above was written up by the maintainer before a version number was assigned to it; grouped under 0.3.0 here as the next tag after 0.2.0's changelog entry, since it was already shipped and live well before v0.4.0.

---

## [0.2.0] — 2026-07-07

### Added

**Backend — Security Hardening (Phases 4–6)**
- httpOnly cookie session auth (`access_token` + `refresh_token`); refresh token issued on every login, revoked on each rotation
- Atomic Lua sliding-window rate limiter (TOCTOU race closed): `ZREMRANGEBYSCORE + ZCARD + ZADD` in one Redis `EVAL`
- PostgreSQL RLS now load-bearing for every query: migration `000057` grants `xcloak_app` DML on all tables; app pool connects as `xcloak_app`
- Kafka event bus wired end-to-end: 5 publish functions + 6 consumer groups + 7 new consumer files (`fim_consumer`, `yara_consumer`, `incident_consumer`, `audit_consumer`, `ws_broadcast_consumer`, `ioc_match_consumer`)
- `FireIncidentWebhook` wired into `incident_consumer` — webhooks now fire on every new incident
- Real-time WebSocket notifications for incidents and task completions via `PublishEventBroadcast`
- FIM critical-path violations auto-create `quarantine_file` tasks in pending-approval queue
- YARA matches auto-create `quarantine_file` tasks in pending-approval queue
- High-risk audit events streamed to Splunk HEC in real time (13 action codes)
- Splunk config cached in-process (2-min TTL) — removes per-event DB round-trip
- Webhook retry with exponential backoff (immediate → 5 s → 30 s) for all integrations
- `xcloak_webhook_deliveries_total` Prometheus counter (by integration + outcome)
- `APP_BASE_URL` env var replaces hardcoded localhost in password-reset/invite emails
- `logRecover()` replaces all silent `recover()` calls — panics now emit `slog.Error`
- Full structured slog migration: zero `fmt.Printf`/`fmt.Println` in any backend file
- Audit logging for `LOG_RETENTION_CHANGE` and `SECURITY_POLICY_UPDATE`

**Go Agent — Enterprise Upgrade (Phase 7)**
- `log/slog` migration: zero unstructured log lines; `LOG_FORMAT=json` / `LOG_LEVEL` env controls
- Connection enrichment: `/proc/net/tcp*` inode→PID mapping (Linux); `netstat -ano` + `tasklist` (Windows) — every socket now has PID, process name, process path
- User inventory expanded: groups (`/etc/group`), sudo access (sudoers + wheel/sudo/admin), SSH authorized_keys, last login (`last`), account locked status (`/etc/shadow`), home directory, GID
- Package collection: dpkg → rpm → pacman → snap → flatpak → pip3 simultaneously (Linux); WMIC → registry → winget (Windows); `source` field added
- FIM extended: `mode`, `uid`, `gid`, `mod_time` per file via `syscall.Stat_t` (Linux); extended watch paths (`/etc/ld.so.preload`, `/etc/pam.d`, `/etc/systemd/system`)
- New collectors: cron jobs (Linux: `/etc/crontab` + `/etc/cron.d/*` + user crontabs; Windows: `schtasks`), kernel modules (`lsmod`/`driverquery`), SUID/SGID binary scan, disk usage (`/proc/mounts` + `syscall.Statfs`)
- Heartbeat enriched: Linux adds `load_avg_1m/5m/15m`, `logged_in_users`, `open_fds`; Windows adds `logged_in_users`, `cpu_load_pct`
- 4 new server-dispatched task types: `collect_cron_jobs`, `collect_kernel_modules`, `collect_suid_binaries`, `collect_disk_usage`

**Mobile Agent (Android) — Enterprise Upgrade (Phase 8)**
- `DevicePosture` expanded from 8 → 24 fields: battery level/charging, storage total/free, RAM, VPN detection, USB debugging, unknown sources, security patch level, manufacturer, hardware, network type, WiFi SSID, Android SDK version
- `PostureCollector` rewrite: battery via `dumpsys battery`, storage via `df /data`, RAM from `/proc/meminfo`, VPN via `NetworkInterface.list()`, Magisk socket check, USB debugging + unknown sources via `settings get global`
- `EnrollmentService` sends full posture snapshot + build fingerprint on enrollment
- 5 staggered background timers with ≤30 s jitter: check-in (5 min), command poll (2 min), log forward (10 min), app inventory (30 min), threat scan (15 min)
- `ApiClient` retry with exponential backoff (×3; 500 ms → 1 s → 2 s + jitter) for 5xx/429/SocketException/Timeout; 30 s timeout per request
- New MDM commands: `collect_posture`, `scan_threats`, `rotate_token`, `update_agent` — all fully implemented with result strings and acknowledgment
- `CommandService` stubs replaced: `collect_logs` calls `LogForwarder.forwardBatch()`, `sync` calls posture + apps
- `LogForwarder`: 11 security-relevant logcat tags; severity field per line; 200-line batches
- Consecutive check-in failure tracking → notification degrades to "Agent degraded" after 5 failures
- Pending message delivery: `message` MDM command stores text; shown as `AlertDialog` on next app open
- `agent_shell` Posture tab: 10 checks (added USB debugging, unknown sources, battery, storage, network, VPN), Hardware sub-score, Device Status card with progress bars, build fingerprint in device accordion

**Docs**
- `docs/security-audit-prep.md` — Phase 5, 6, 7, 8 entries (53 closed items total)
- `docs/user-guide.md` — MDM section with posture table, command reference, log-tag list
- `docs/deployment-guide.md` — Mobile agent deployment playbook (build → enroll → dispatch commands → unenroll)
- `README.md` — Mobile agent enterprise capabilities documented

### Fixed
- `GenerateRefreshToken` defined but never called — refresh tokens now issued on every login
- WebSocket auth used `?token=` query param leaking tokens into logs — replaced with short-lived WS ticket
- Silent `recover()` in goroutines swallowed panics — all replaced with `logRecover()`
- `stringVal()` in sessions audit call referenced non-existent helper — fixed to `fmt.Sprintf`
- Partition `DROP` in `pruneEmptyEndpointLogsPartitions` validated against regex before DDL
- `atoiSafe()` in `processes_windows.go` used `fmt.Sscanf` instead of `strconv.Atoi`

---

## [0.1.0] — 2026-06-30

### Added

**Core Platform**
- Go 1.25 / Gin backend with 56 database migrations (PostgreSQL 16)
- Multi-tenant architecture with PostgreSQL Row-Level Security
- JWT access tokens (8h) + Redis-backed revocation list
- TOTP 2FA via HashiCorp Vault transit
- OIDC/SSO per-tenant single sign-on
- Fine-grained RBAC: 19 permissions, custom roles

**Detection**
- Sigma rule engine with 43 production-ready rules seeded on first run
- YARA rule malware scanning
- IOC engine (IP, domain, hash, URL, email)
- 12 behavioral detectors: C2 beacon, DNS security, port scan, exfiltration, TLS/JA3 fingerprinting, credential attacks, privilege escalation, ransomware, LotL, impossible travel, NBA, UEBA
- Kafka-backed async IOC matching off the request path
- AD/LDAP alert enrichment with 3-tier cache

**Go Agent (Linux / Windows)**
- Single binary, no runtime dependencies
- 15 autonomous collectors (processes, connections, users, packages, FIM, services, auth logs, auditd, file hashes, registry, cron jobs, kernel modules, SUID scan, disk usage, firewall stats)
- eBPF TCP event capture (Linux kernel 5.8+, optional)
- ed25519-signed self-update with SHA-256 integrity verification
- Server-dispatched tasks: kill process, isolate host, quarantine file, run script, FIM scan

**SOAR**
- Automated playbooks with human-in-the-loop approval gate
- AI playbook recommender (Claude/Ollama)
- FIM + YARA auto-quarantine with pending-approval workflow
- Webhook delivery with SSRF protection

**Mobile Agent (Android)**
- Flutter 3.24 Android app with dual mode: Agent + Admin Console
- 53-section SOC admin console
- Foreground service, MDM check-in, app inventory, command handling

**Integrations**
- Slack, Email, PagerDuty, Microsoft Teams, Jira, ServiceNow, Webhook
- Elasticsearch dual-write, Splunk HEC, MinIO Object Lock audit export
- Prometheus metrics, Grafana dashboards, Kafka event bus

**Infrastructure**
- Docker Compose for local development
- Helm chart for Kubernetes (v0.1.0)
- PostgreSQL, Redis bundled via Bitnami charts (Kafka + MinIO BYO)

---

*[xcloak.tech](https://xcloak.tech) · [blog.xcloak.tech](https://blog.xcloak.tech) · [docs.xcloak.tech](https://docs.xcloak.tech)*
