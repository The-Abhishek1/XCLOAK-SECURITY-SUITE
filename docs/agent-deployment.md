# Xcloak Agent Deployment & Enrollment Guide

Step-by-step instructions for installing, enrolling, and managing Xcloak endpoint agents across **Linux, Windows, macOS, and Android**.

---

## Table of Contents

1. [Overview](#overview)
2. [Supported Platforms](#supported-platforms)
3. [Step 1 — Generate an Enrollment Token](#generating-an-install-token)
4. [Step 2 — Install & Enroll by OS](#installation)
   - [Linux (systemd one-liner)](#linux)
   - [Windows (PowerShell one-liner)](#windows)
   - [macOS (LaunchDaemon one-liner)](#macos)
   - [Android (QR Code / APK)](#android)
   - [iOS Status](#ios)
5. [Configuration](#configuration)
6. [What the Agent Collects](#what-the-agent-collects)
7. [File Integrity Monitoring](#file-integrity-monitoring)
8. [Self-Update](#self-update)
9. [Firewall Requirements](#firewall-requirements)
10. [Running at Scale](#running-at-scale)
11. [Uninstalling](#uninstalling)
12. [Troubleshooting](#troubleshooting)
13. [Android Mobile Agent](#android-mobile-agent)

---

## Overview

Every Xcloak endpoint agent follows the same simple 3-step lifecycle:
1. Generate a single-use token in the Xcloak Web Console (**Agents → Enroll Agent**).
2. Run the platform installer on the target endpoint (or scan the QR code on Android).
3. The installer verifies integrity, exchanges the one-time token for a per-device Bearer credential (stored with `0600` / SYSTEM-only permissions), scrubs the one-time token from disk, and starts the background service.

Install tokens are single-use and expire after 24 hours.

---

## Supported Platforms

| Platform | Architectures / Version | Enrollment Method | Service / Persistence |
|---|---|---|---|
| **Linux** | `amd64`, `arm64` | One-line `xcloak-agent-install` (Ed25519 verified) | Hardened `systemd` (`xcloak-agent.service`) |
| **Windows** | `amd64`, `arm64` (Windows 10/11, Server) | One-line `xcloak-agent-install.ps1` (auto-detects x64/ARM64, SHA-256 verified) | Persistent `SYSTEM` Scheduled Task (`XcloakSecurityAgent`) |
| **macOS** | `arm64` (Apple Silicon), `amd64` (Intel) | One-line `xcloak-agent-install-macos.sh` (SHA-256 + Ed25519) | `LaunchDaemon` (`com.xcloak.agent`) |
| **Android** | Android 10–16 | Signed `app-release.apk` + QR Code scan (`xcloak://enroll`) | Foreground Security Service |
| **iOS** | — | **Not supported yet** (planned for a future App Store release) | — |

Real-time eBPF TCP connection events are available on Linux `amd64` with kernel 5.8+ and elevated privileges. Linux `arm64`, macOS, and Windows collect periodic connection snapshots.

---

## Generating an Install Token

Before installing on any endpoint, generate a fresh token in the Xcloak Web Console:

1. Sign in as an administrator and open **Agents → Enroll Agent** (`/agents/onwards`).
2. Select **Desktop (Linux / Windows / macOS)** or **Mobile (Android)**.
3. Enter a label (e.g. `prod-web-01`) and click **Generate Install Token**.
4. In Step 3, pick your endpoint OS tab and click **Copy** — the command already includes your server URL and token.

---

## Installation

### Linux

**Recommended one-line `systemd` installer** (automatically selects `amd64` or `arm64`, verifies the Ed25519 release signature, registers the agent, confirms `GET /api/agents/me`, and scrubs the one-time token):

```bash
curl -fsSL https://github.com/The-Abhishek1/XCLOAK-SECURITY-SUITE/releases/latest/download/xcloak-agent-install -o /tmp/xcloak-agent-install && \
printf '%s\n' '<64-hex-token>' | sudo bash /tmp/xcloak-agent-install \
  --server https://xcloak.yourdomain.com \
  --mode active \
  --auth-log-source journal
```

- Using a private / self-signed CA? Add `--ca /path/to/ca.crt` (on the server itself: `--ca /opt/xcloak/ca.crt`).
- Prefer telemetry-only without remote response tasks? Use `--mode monitor-only`.
- Check status & logs:
  ```bash
  sudo systemctl status xcloak-agent
  sudo journalctl -u xcloak-agent -n 50 --no-pager
  ```

### Windows

**Recommended PowerShell installer** (open **PowerShell as Administrator** — auto-detects `amd64` vs `arm64`, verifies SHA-256 checksum, installs `C:\Program Files\XcloakAgent`, registers a persistent `SYSTEM` Scheduled Task, confirms enrollment, and scrubs the one-time token):

```powershell
irm https://github.com/The-Abhishek1/XCLOAK-SECURITY-SUITE/releases/latest/download/xcloak-agent-install.ps1 -OutFile $env:TEMP\xcloak-agent-install.ps1
& $env:TEMP\xcloak-agent-install.ps1 -ServerUrl 'https://xcloak.yourdomain.com' -InstallToken '<64-hex-token>' -Mode active
```

- Using a private / self-signed CA? Append `-CaCertPath C:\path\to\ca.crt`.
- Verify status: `Get-ScheduledTask XcloakSecurityAgent`
- Uninstall: `& $env:TEMP\xcloak-agent-install.ps1 -Uninstall`

### macOS

**Recommended Terminal installer** (Apple Silicon `arm64` & Intel `x86_64` — verifies SHA-256 plus Ed25519 when OpenSSL 3 is installed, installs `/Library/LaunchDaemons/com.xcloak.agent.plist`, confirms enrollment, and scrubs the one-time token):

```bash
curl -fsSL https://github.com/The-Abhishek1/XCLOAK-SECURITY-SUITE/releases/latest/download/xcloak-agent-install-macos.sh -o /tmp/xcloak-agent-install-macos.sh && \
printf '%s\n' '<64-hex-token>' | sudo bash /tmp/xcloak-agent-install-macos.sh \
  --server https://xcloak.yourdomain.com \
  --mode active
```

- Using a private / self-signed CA? Add `--ca /path/to/ca.crt`.
- Check status & logs:
  ```bash
  sudo launchctl print system/com.xcloak.agent
  tail -f /Library/Logs/Xcloak/agent.log
  ```
- Uninstall: `sudo bash /tmp/xcloak-agent-install-macos.sh --uninstall`

### Android

1. In the Web Console, open **Agents → Enroll Agent → Mobile (Android)** and generate an enrollment token (a live QR code appears).
2. Download and install the signed **`app-release.apk`** from the matching GitHub Release (or tap the download button in the console).
3. *(Private/self-signed CA only)* Install `/opt/xcloak/ca.crt` once under **Settings → Security → Encryption & credentials → Install a certificate → CA certificate**.
4. Open the **Xcloak** app, tap **Scan QR Code**, point the camera at the console QR code, and tap **Enroll Device**.
5. Grant notification permission when prompted. The device appears immediately under **Mobile (MDM)** and lets you switch between **Agent Mode** and the **Mobile SOC Admin Console**.

### iOS

**Not supported yet.** Desktop endpoints (Linux, Windows, macOS) and Android (10–16) are supported today.

---

## Configuration

The agent reads configuration from environment variables. The only required variable after initial registration is `SERVER_URL`.

| Variable | Default | Description |
|----------|---------|-------------|
| `SERVER_URL` | `http://localhost:8080` | XCloak backend URL |
| `XCLOAK_INSTALL_TOKEN` | _(required on first run only)_ | Single-use registration token |
| `XCLOAK_CA_CERT_PATH` | _(empty)_ | Path to CA certificate for TLS verification |
| `XCLOAK_INSECURE_SKIP_VERIFY` | `false` | Skip TLS certificate verification (dev only) |
| `XCLOAK_DISABLE_SELF_UPDATE` | `false` | Set `true` to disable self-update checks |
| `XCLOAK_MONITOR_ONLY` | `false` | Set `true` for heartbeat and autonomous telemetry with remote task polling and automatic binary replacement disabled |
| `XCLOAK_AGENT_LABEL` | hostname | Custom label shown in the UI agent list |

Store environment variables on Linux in `/etc/xcloak/agent.env` (referenced by the systemd `EnvironmentFile`). On Windows use the service environment settings.

### Token storage

The desktop agent stores its device token under `$XDG_CONFIG_HOME/xcloak-agent-desktop/token`, or under `.config/xcloak-agent-desktop/token` in the running user’s home directory. The Linux bundle service sets a private configuration directory. Run enrollment and subsequent foreground starts under the same account.

Keep the local token file private and use each token only on its enrolled endpoint. The server retains a SHA-256 digest of the endpoint bearer token. Existing agents use the same local token after the server upgrade.

When you re-enroll a desktop endpoint with a fresh install token and the same machine ID, XCloak keeps the endpoint record and issues a replacement credential. The previous credential stops working. If the enrollment response is lost or the agent cannot save its credential, fix local storage and use a fresh install token to retry.

### Replace a desktop agent credential

Upgrade the server and agent to matching releases before rotating. In **Agents → [endpoint]**, select **Rotate endpoint token**. XCloak invalidates the current credential immediately and shows the replacement once. Confirm you can access the endpoint before rotating.

For the signed Linux bundle, run this on the endpoint and paste the replacement at the prompt. Use the agent ID shown in the console.

```bash
sudo bash xcloak-agent-install --replace-token AGENT_ID
```

For a standalone Linux or Windows installation, run the installed agent binary with `replace-token AGENT_ID` under the same account, server URL, CA configuration, and configuration directory as the running agent. The helper checks the endpoint ID and machine identity before saving the credential. The current desktop agent derives its machine identity from the hostname. Restart the agent afterward. The Linux bundle helper handles the restart.

**Awaiting reconnect** clears after the endpoint sends a fresh heartbeat. If a replacement is lost, use the console to rotate again and install the latest credential.

---

## What the Agent Collects

The agent sends telemetry to the backend configured in `SERVER_URL`. Collector availability depends on operating system, local privileges, and deployment profile.

| Data | Interval | Notes |
|------|----------|-------|
| Heartbeat | 30s | Agent status and version |
| Desktop security posture | 10 min | Read-only checks reported with their original measurement age |
| Process list | 5 min | Running processes with PID and parent PID. Command line, owner, executable path, and resource metrics depend on the operating system and service permissions. |
| Network connections | 5 min | TCP and UDP socket snapshots, including listeners. Process ownership is reported when visible to the agent. |
| Linux auth logs | 2 min | Reads a distribution auth file or the local systemd journal. Each poll handles up to 2,000 records and sends at most 1 MiB of message text before JSON encoding. |
| Windows Security log | 2 min | Reads logon and logoff records after a local checkpoint. The first poll reads up to 500 recent events. |
| Installed packages | 6 h | Source-aware package inventory with architecture where available |
| Local users | 30 min | User account list |
| Services | 15 min | Linux systemd service state or Windows service state and start mode |
| Startup programs | 1 h | Enabled systemd system service units and machine-wide XDG autostart on Linux. CIM logon programs visible to the agent on Windows. |
| Drivers and kernel modules | 30 min | Linux loaded modules or Windows system drivers visible through CIM |
| Endpoint scheduled tasks | 1 h | Readable Linux cron entries or Windows Task Scheduler entries visible to the service account |
| File hashes | 1 h | SHA-256 of configured or default paths when file access is available |
| File integrity scans | On demand or by a scheduled scan task | Linux SHA-256, mode, UID, and GID for configured paths |
| YARA matches | On file access | Malware signatures from enabled YARA rules |
| Registry entries | On demand (Windows) | Registry key values |

**On-demand collections** are triggered by tasks dispatched from the XCloak UI or by scheduled tasks.

### Check endpoint security status

Open **Agents → [endpoint] → Security Status**. The check-in time shows when the server last heard from the endpoint. The measurement time shows when the security checks were made. Desktop measurements become stale after 12 minutes. Delayed or disconnected endpoints and endpoints awaiting credential reconnection also show previous measurements as stale.

| Platform | Measurements |
|----------|--------------|
| Linux | UEFI Secure Boot when the firmware variable is readable, an OS-visible TPM, and dm-crypt evidence for the block devices backing the agent's root filesystem |
| Windows | UEFI Secure Boot, TPM presence, effective Windows Firewall profile settings, BitLocker protection on the OS volume, and Microsoft Defender antivirus, real-time, and tamper settings |
| Android | The latest enrolled-device report for encryption, secure screen lock, root signal, developer options, USB debugging, VPN, and security patch level |

Linux reports root filesystem block encryption when it can trace the backing devices through cryptsetup. Inaccessible or unsupported measurements appear as unavailable. Windows checks depend on installed modules and the service account's access. The Android patch date identifies the reported security patch level. Android measurements become stale after six minutes.

The desktop agent takes the measurements in a separate collector and includes the latest sample in a heartbeat. Upgrade the server and dashboard together, then update the desktop agent. On a pilot endpoint, compare the reported values with local OS settings under the service account.

**Latest Network Isolation Request** shows the request type, task ID, and result status. Approval, execution, and result evidence are recorded in Task History. Verify current network isolation separately before relying on it during a response.

### Verify endpoint control evidence

Use **Agents → [endpoint] → Compliance** after enrolling a Linux or Windows pilot. The server evaluates selected controls from samples already received. Linux checks use native package surveys up to six hours and one minute old, service snapshots up to 16 minutes old, and account snapshots up to 31 minutes old. Service results describe observed systemd unit activity. Package absence requires a complete native package survey. Firewall enforcement requires policy evidence beyond the presence of a Linux firewall service.

The desktop posture collector reads local policy every ten minutes. Windows observations include merged account security settings, effective firewall profiles, local Guest account state, UAC and sign-in policy settings, and available RDP listener settings. Access depends on the service account and the components installed. The agent sends the selected settings from the policy export. [Windows security policy export](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/secedit-export) [Windows Firewall policy stores](https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallprofile)

Linux policy measurements include UID_MIN and an empty-password-field result where the agent can establish it. Only the empty-field result is sent for password evidence. Use a fresh assessment after an upgrade or recovery to replace older findings whose evidence rules have changed.

### Check scheduled collector health

Open **Agents → Performance → Scheduled collectors** on a desktop endpoint. Updated agents report the status, expected interval, and last successful run for authentication logs, processes, network connections, services, startup programs, drivers, endpoint scheduled tasks, local users, and packages. The server estimates the last successful run time from the agent's elapsed time and the heartbeat receipt. A failed upload preserves that estimate. An authentication poll with zero new records can succeed after checking the source. For inventory that produces no usable records, the dashboard reports that reason when the collector returns it.

**Overdue** means the endpoint is still checking in, but a collector has waited over 90 seconds for its first run, has been running for over two minutes, or has gone one collection interval plus one minute without another result. **Stale report** means the dashboard has lost a current heartbeat or could not refresh the endpoint. The panel refreshes about every 30 seconds while visible and keeps the last successful run available for comparison. Use **Task History** for the results of manually dispatched collections. If the panel has received no report, check that the desktop agent was upgraded and has sent another heartbeat.

### Inspect services, startup, and drivers

Open **Agents → [endpoint] → Software** on a Linux or Windows desktop agent. Each section searches its entire stored inventory and displays up to 50 rows per page. Use **Collect Services**, **Collect Startup Programs**, or **Collect Drivers** with agent management permission. **Task History** records the outcome. The receipt time shows when PostgreSQL accepted a collection. An empty current result means the endpoint reported zero records in the stated scope. **Stale** means no fresh receipt has arrived in 16 minutes for services, 61 minutes for startup, or 31 minutes for drivers.

| Platform | Services | Startup programs | Drivers |
|----------|----------|------------------|---------|
| Linux | System service units known to the local systemd manager and their activity | Enabled systemd system service units and desktop entries under `/etc/xdg/autostart`, including configured, hidden, and conditional entries | Modules currently listed in `/proc/modules`, including state, size, and dependent modules when reported |
| Windows | CIM `Win32_Service` names, display names, state, and start mode | CIM `Win32_StartupCommand` entry names and locations visible to the Windows service account | CIM `Win32_SystemDriver` names, display names, state, and start mode |

Startup inventory covers the sources in the table. A partial survey shows health by source and keeps the last accepted rows for each source that could not be read. Startup telemetry contains entry names, locations, and states. Linux kernel module telemetry includes sizes and dependencies. Searches and views use the most recent accepted records, so compare timestamps before using them as current evidence.

### Inspect endpoint scheduled tasks

Open **Agents → [endpoint] → Software → Endpoint Scheduled Tasks**. Use **Collect Endpoint Scheduled Tasks** with agent management permission and check **Task History** for the result. The table searches across the stored snapshot. The receipt becomes stale after 61 minutes. A partial survey retains the previous rows for any source it could not read. The console shows each source's last check and last successful read.

On Linux, the agent reads the system crontab, standard entries in `/etc/cron.d`, and user crontabs in readable directories under `/var/spool/cron`. It reports the account, cron expression, source file and physical line number. This describes configuration in those files. Systemd timers and other scheduling systems are outside this inventory. [Linux crontab format](https://man7.org/linux/man-pages/man5/crontab.5.html)

On Windows, the agent reads Task Scheduler names, folders, states, and trigger types visible to its service account. Trigger types describe categories such as Daily or Logon. The survey sends schedule metadata and excludes task actions, command lines, and cron environment values. [Windows Task Scheduler inventory command](https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/get-scheduledtask)

Open **Scheduled Tasks** in the sidebar to work with automation schedules administered through XCloak.

### Inspect installed packages

Open **Agents → Software → Installed Packages** to search the inventory by name, version, source, or architecture, with 50 rows per page. **Collection sources** shows the last check for each collector and keeps the last successful time visible when a source fails. A successful source replaces its own rows, including when it finds zero packages. If another source fails, the console marks the inventory partial and retains that source's last successful rows. **Collect Packages** refreshes the inventory after the task finishes, including after a partial result.

On Linux, the agent reads installed records from the package managers available to its service account. Supported sources are dpkg, RPM, pacman, Snap, Flatpak, and pip. On Windows, it reads the machine and service account's Uninstall registry entries and enumerates AppX packages visible to the running account. Source and architecture can be unknown for legacy rows or when the system source does not report an architecture.

Upgrade the API and dashboard before updating agents that submit source-aware surveys. During recovery, verify a fresh package survey and review any retained rows before using the inventory as current evidence.

### Check Debian package advisories

On a Debian 11, 12, or 13 endpoint, open **Agents → Software → Collect Packages**. Confirm the dpkg source collected successfully. Then open **Vulnerabilities → Check Package Advisories**. The server uses the saved dpkg inventory, including the Debian source package name and version reported by the updated agent. An on-demand advisory check needs inventory from the last six hours and one minute. Refresh package inventory if the source failed, aged out, or lacks source metadata.

The server sends Debian release, source package names, and source package versions over HTTPS to `api.osv.dev`. It retrieves advisory details by identifier. The OSV requests omit hostnames, IP addresses, enrollment credentials, and endpoint IDs. Check your organization's external data policy before using this action. The check covers dpkg entries on those Debian releases. Windows, other Linux distributions, and packages from other sources are outside its coverage.

The tab shows the latest attempt, the inventory used by the last completed check, and whether that inventory has become outdated. A completed check with zero matches means OSV returned no advisory matches for the checked dpkg entries. When OSV fails or the inventory changes during the check, the server keeps the last committed findings. Imported scanner results stay visible. CVSS is unavailable when there is no usable cached rating. Follow the linked advisory for Debian release-specific remediation.

A package collection task refreshes inventory. Existing scheduled tasks named `vulnerability_scan` also refresh inventory. Start the advisory check separately from the Vulnerabilities tab.

### Inspect process snapshots

Open **Agents → Processes** to see the latest process snapshot and when the server received it. Search spans the snapshot, with 50 results per page. All authorized readers can search process names and PIDs. Analysts can also search owners, command lines, and executable paths. **View details** expands the command line and executable path when available. The desktop agent marks command-line previews truncated at 32 KiB. An em dash in the CPU or memory column means the agent did not report a value. A numeric zero is a measured value.

Linux snapshots report the process owner and CPU and memory metrics from `ps`, with command line and executable details from `/proc` when readable. Windows snapshots report PID, parent PID, name, and the command line and executable path when the collector can read those fields.

**Collect Processes** queues a fresh inventory. A failed or empty collection leaves the last successful snapshot in place. The tab marks snapshots older than six minutes as stale. Process search and paging use the latest accepted snapshot. If a new upload arrives during paging, the console returns to page one and preserves the search term.

### Inspect socket snapshots

Open **Agents → Network** to see when the server received the latest desktop socket snapshot. The tab distinguishes an endpoint that has never sent a snapshot, a successful scan with zero sockets, and a snapshot older than six minutes. **Search sockets** searches all records in the current snapshot by address, protocol, state, PID, process name, or executable path. Results show 50 rows per page and include the total number of matches. The tab refreshes about every 30 seconds while visible. If a new upload replaces the snapshot during paging, the console returns to page one and keeps the search term. **Collect Connections** queues a new scan and opens the latest snapshot after the task completes.

The server keeps the previous snapshot if a required socket table cannot be read or parsed, or if it rejects an upload. On Linux, the agent reads the TCP and UDP tables in its network namespace. On Windows, it reads the numeric `netstat` table. PID, process name, and executable path depend on operating system support and service permissions. A socket shared by multiple Linux processes can show one visible owner. The server accepts up to 16 MiB per snapshot. Upgrade the server before distributing agents that confirm empty snapshots.

### Linux authentication source

The authentication collectors advance their upload checkpoints after the server acknowledges delivery. Acknowledgments report how many records were received, newly stored, or skipped as duplicates. Updated servers recognize retries for identified Linux file and journal records and Windows records with a record number and creation time. Receipts follow the tenant's log retention policy. Upgrade the server before enabling journal collection.

The bundled installer defaults to `auto`. The agent prefers the first readable file from `/var/log/auth.log` and `/var/log/secure`, then tries the system journal. Use the matching signed installer with `--auth-log-source journal` to select the journal and grant the service read access through the `systemd-journal` group. For a standalone systemd service, set `XCLOAK_AUTH_LOG_SOURCE=journal` and add `SupplementaryGroups=systemd-journal` to the service. The group can read the system journal. XCloak collects auth and authpriv entries and entries from selected authentication processes, including SSH, sudo, login, logind, and polkit.

Journal polling uses the last acknowledged journal cursor. The first poll starts up to 15 minutes before collection begins. The server records the source as `journal.auth` and preserves the journal event timestamp. XCloak keeps multiline messages and marks messages truncated at 256 KiB. Entries removed by the journal's retention settings before collection cannot be recovered.

Use `--auth-log-source file` for file-only collection. The service account needs access to the active log and any readable, uncompressed rotated copy in the same directory. The file collector can detect truncation when the file shrinks or the bytes preceding the checkpoint change. Compression or removal before collection can lose unread records. A complete line longer than 256 KiB is shortened and marked in the uploaded message. Switching sources may repeat recent events that appear in both the file and journal.

### Verify the events in the console

In **Agents → User Activity → Login History**, **Event time (UTC)** shows the timestamp reported by the event when it includes a date and time zone. **Received (UTC)** shows when XCloak stored the record. Login History lists the most recently received records first. Older syslog messages can appear with an unknown event time.

Analysts and administrators can expand **View message** in Login History to see up to 2,048 characters of an event message. Viewers can see event outcomes and timestamps. Authentication messages and identifying account, terminal, and network fields require analyst access.

### What the agent does NOT collect

- File contents (only hashes and metadata)
- Keystrokes or clipboard
- Screenshots
- Personal documents or user data

---

## File Integrity Monitoring

Open **Agents → [endpoint] → File Monitoring → Run FIM Scan** on a Linux endpoint. The task compares file state at scan time. It reads common account, authentication, resolver, and startup configuration files, selected system binaries, and the systemd unit directories under `/etc/systemd/system` and `/usr/lib/systemd/system`. A `fim_scan` task can supply an explicit `watch_paths` list of absolute paths. The agent sends file paths, hashes, and metadata. Stored alerts and configured alert integrations can include paths and hashes.

**Last scan received** shows the time, files observed, roots checked, and any paths excluded. The service account may lack permission to read files such as `/etc/shadow`. An unreadable or excluded file stays in the baseline. A complete scope may confirm an empty directory or a missing watched file. Agents that report hashes without verified scope can identify observed changes. Deletion checks need a report from the updated agent. Scan limits bound how much the agent can inspect in one run.

The first scan establishes a baseline from the files it can read. Later observations report content changes, changes to mode or ownership, new files, and verified deletions. Expand a change to compare the recorded evidence. A user with `manage_detection_rules` can choose **Accept Into Baseline** and confirm the exact observation. A restored file clears its pending change when a scan sees it back at baseline. A newer observation or an unverified path invalidates the earlier review. Acceptance records the analyst and change ID in the audit log.

**Collect Hashes** gathers separate file hash inventory used for IOC matching. The hash inventory includes previously indexed paths and their receipt times.

---

## Self-Update

The agent checks for new releases every 6 hours by polling `GET /api/agent-releases/<platform>`.

When a newer version is available:
1. The agent downloads the new binary to a temporary path.
2. Verifies the SHA-256 checksum matches the published value.
3. If the binary was built with an embedded public key, verifies the ed25519 signature. If verification fails, the update is rejected and the current binary continues running.
4. Replaces the running binary and restarts.

**Disable self-update** — set `XCLOAK_DISABLE_SELF_UPDATE=true` if you manage agent versions through your own deployment pipeline.

Builds without an embedded trusted release key require manual updates. Tagged GitHub releases require `AGENT_SIGNING_KEY` and include Ed25519 signatures for the desktop binaries. Android tagged releases use `XCLOAK_ANDROID_KEYSTORE_BASE64`, `XCLOAK_ANDROID_STORE_PASSWORD`, `XCLOAK_ANDROID_KEY_ALIAS`, and `XCLOAK_ANDROID_KEY_PASSWORD`. Keep the signing keys in your release secrets and verify upgrade and rollback on a disposable endpoint before enrolling customer systems.

**Rollback** — the old binary is kept as a backup at the same path with a `.bak` extension for manual rollback if needed.

---

## Firewall Requirements

The agent makes outbound connections only — no inbound ports need to be opened.

| Direction | Protocol | Port | Destination | Purpose |
|-----------|----------|------|-------------|---------|
| Outbound | HTTPS | 443 | XCloak backend | All agent communication |
| Outbound | HTTPS | 443 | Release server | Self-update binary downloads |

If the agent is behind an HTTP proxy, set the standard `HTTPS_PROXY` environment variable.

The agent does **not** require DNS resolution beyond the backend hostname. If deploying in restricted environments, you can use an IP address as `SERVER_URL`.

---

## Running at Scale

Enroll and verify one endpoint before automating a rollout. Use the [versioned Linux bundle installer](self-hosted.md#enroll-endpoints) from your configuration management system. Pass the server URL through `--server` and a unique desktop token through standard input. Fetch tokens from your provisioning environment and suppress token values in automation logs.

---

## Uninstalling

### Linux

Stop and disable the unit used by that endpoint. The bundle installer uses `xcloak-agent.service`. The manual example above uses `xcloak-agent-desktop.service`. Remove the matching unit, binary, and configured token state when you decommission the endpoint. Then remove the enrollment under **Agents**.

### Windows

Stop the foreground agent with Ctrl+C. Remove the binary and the endpoint's private token state once you have decommissioned the enrollment in the console.

---

## Troubleshooting

### Agent registers but shows as offline immediately

The backend marks agents offline after 5 minutes without a heartbeat. Check:
1. `SERVER_URL` points to the correct backend address and is reachable from the endpoint.
2. TLS certificate is valid. If using a private CA, set `XCLOAK_CA_CERT_PATH`.
3. No firewall between the endpoint and backend is blocking outbound HTTPS.

Test connectivity:

```bash
curl -v https://xcloak.yourdomain.com/api/health
```

### Registration fails with `invalid install token`

- The token was already used — generate a new one.
- The token expired (24 hours) — generate a new one.
- The token was generated for a different tenant — ensure you are using a token from the correct tenant.

### Self-update fails with `signature verification failed`

The agent binary has an embedded public key and the release uploaded to the backend was signed with a different key, or was not signed at all.

- Check that `AGENT_RELEASE_SIGNING_KEY` on the backend matches the private key used to sign the release.
- If you want to skip signature verification for this release, build a new agent binary without `-ldflags` embedding the public key.

### Agent consuming too much CPU/memory

The desktop agent normally collects processes and connections every five minutes. Scheduled or manually queued file integrity scans can add disk I/O when they walk large directories.

Use targeted watch paths for scheduled file integrity scans. Each scan hashes readable files before comparing them with the baseline.

### Logs show `task execution failed: permission denied`

The agent must run as root (Linux) or SYSTEM/Administrator (Windows) to execute certain tasks like isolating the host (iptables manipulation) or reading process memory. Check the service user configuration.

### Agent token lost / host reimaged

If the device token is lost, generate a fresh install token and enroll again. Review the new heartbeat in **Agents** before removing the old enrollment.

---

## Android Mobile Agent

The XCloak Android app offers **Agent Mode** for the enrolled device’s monitoring and **Admin Console** for operators who sign in with administrative access.

### Requirements

| Requirement | Version |
|-------------|---------|
| Flutter SDK | Stable channel used by release CI |
| Java (build only) | 21 |
| Android SDK and NDK | SDK Platform 36 and NDK 27.0.12077973 |

The Android project uses the Flutter SDK’s minimum device API level. Check the signed APK against the Android versions your company supports.

### Building the APK

```bash
cd xcloak-agent-mobile
flutter pub get

# Debug build (for development / sideloading)
flutter run -d <device-id>
flutter build apk --debug

# Release build (for distribution)
flutter build apk --release
# Output: build/app/outputs/flutter-apk/app-release.apk
```

### Sideloading onto a Device

1. Enable **Settings → Developer Options → USB Debugging** on the device.
2. Connect via USB and verify: `adb devices`
3. Install: `adb install build/app/outputs/flutter-apk/app-debug.apk`
4. Or use `flutter run -d <device-id>` for a live debug session.

For distribution without the Play Store, host the APK on an internal file server or MDM and allow installation from unknown sources in device policy.

### Enrollment

1. Open the XCloak app on the device.
2. Tap **Enroll Device**.
3. Enter:
   - **Server URL** — your XCloak backend (e.g. `https://xcloak.yourdomain.com`)
   - **Enrollment Token** — Android token from **Agents → Enroll Agent → Mobile (Android)** in the web console
   - **Email** *(optional)* — associates the device with a user account
4. Tap **Enroll Device**. The app registers with the backend and stores the credential using Android encrypted storage. Allow the notification permission when prompted so the monitoring service can run.

Android enrollment sends a purpose-specific hash of the Android device identifier. After an app update, an existing endpoint binds the new identity during its next check-in with the current agent credential. Devices that previously shared a build-based record can have inseparable history. The phone with the current credential can keep that record. Enroll other affected phones individually.

### Agent Mode — What It Monitors

| Check | Details |
|-------|---------|
| **Root Detection** | Checks for `su`, Magisk, known root binaries, and superuser apps |
| **Developer Options** | Reads `Settings.Global.DEVELOPMENT_SETTINGS_ENABLED` |
| **Sideloaded Apps** | Lists packages not installed via `com.android.vending` (Play Store) |
| **OS Version** | Reports Android API level and build string |
| **Build fingerprint** | Reports the Android build fingerprint for software inventory |
| **Secure screen lock** | Reports whether Android has a PIN, pattern, or password configured for the current user |
| **Storage encryption** | Reports Android’s observed storage encryption state when available |
| **MDM Check-in** | Reports posture to `PUT /api/mdm/devices/:id/checkin` approximately every five minutes |

The Android foreground service displays a monitoring notification. Verify enrollment and check-in time in **MDM → Devices** and confirm heartbeat freshness in **Agents**. Use **MDM → Compliance** to verify the policy result and evidence after a check-in while the app is in the background. Older app builds may have missing observations. [Mobile compliance workflow](user-guide.md#evaluate-mobile-compliance)

### Admin Console and unenrollment

Choose **Admin Console** from the mode selector and sign in with separate operator credentials. To return to device monitoring, open the mode selector and choose **Agent Mode**.

To revoke this device’s enrollment from the app, open **Agent Mode → ⋮ → Unenroll Device**. The server retains registration and command history. After the server confirms revocation, the app clears enrollment details from encrypted storage and stops monitoring. If an administrator revoked the enrollment from the console, open Agent Mode for recovery instructions and use the recovery grant issued from the existing record in **MDM → Devices**.

### Permissions Required

| Permission | Why |
|------------|-----|
| `FOREGROUND_SERVICE` | Background monitoring service |
| `RECEIVE_BOOT_COMPLETED` | Restart service after device reboot |
| `INTERNET` | Backend communication |
| `QUERY_ALL_PACKAGES` | Sideloaded app detection |
| `POST_NOTIFICATIONS` | Foreground service notification (Android 13+) |
