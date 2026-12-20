# Xcloak User Guide

For SOC analysts and security engineers using the Xcloak platform day-to-day.

---

## Table of Contents

1. [Logging In](#logging-in)
2. [Dashboard](#dashboard)
3. [Alerts](#alerts)
4. [Incidents](#incidents)
5. [Cases](#cases)
6. [Threat Hunting](#threat-hunting)
7. [Log Sources](#log-sources)
8. [Log Search](#log-search)
9. [Agents & Endpoints](#agents--endpoints)
10. [Vulnerabilities](#vulnerabilities)
11. [Detection Rules](#detection-rules)
12. [UEBA & Insider Threat](#ueba--insider-threat)
13. [Deception Technology](#deception-technology)
14. [AI Tools](#ai-tools)
15. [Compliance & Reporting](#compliance--reporting)
16. [Mobile Device Management (MDM)](#mobile-device-management-mdm)
17. [Integrations & Notifications](#integrations--notifications)
18. [Account & Profile](#account--profile)

---

## Logging In

Navigate to your XCloak URL (e.g. `https://xcloak.yourdomain.com`).

**Standard login** — enter your email and password. If you enrolled an authenticator, sign-in also asks for its six-digit code.

**SSO login** — if your tenant is configured for single sign-on, click **Sign in with SSO**. You will be redirected to your identity provider (Okta, Azure AD, Google Workspace, etc.) and returned to XCloak after authentication. If your organization requires MFA, XCloak also asks for the code from the authenticator you enrolled in XCloak.

**Forgot password** — click **Forgot password** on the login page and enter your email. When SMTP is configured (**Settings → Notifications**), Xcloak delivers a one-hour password-reset link. If your self-hosted server does not have SMTP configured yet, run `sudo xcloak-setup reset-password <username>` on the server to generate a one-time reset link directly in the terminal. A password reset preserves your authenticator requirement.

### First-Run Onboarding, Starter Packs & Page Help (`?`)

After completing `/setup`, sign in to land on the **Dashboard** with:

- **1-Minute Onboarding Tour** — highlights **Deploy Agent**, preloaded detection libraries, **Alerts / Approval Queue**, **Settings (SMTP & AI)**, and the **`?` Page Help** button. Replay anytime from the **`?`** header button or **Settings → Organization → Built-in Starter Security Packs**.
- **Getting Started Checklist** — tracks live setup progress (first endpoint enrolled, starter packs loaded, SMTP relay configured, optional AI Copilot / Log Sources).
- **Preloaded Safe Starter Packs** — new installs automatically seed Sigma rules, YARA malware signatures, Correlation rules, MITRE Threat Actors, public Threat Feeds, and Threat Hunting templates, plus **disabled** draft SOAR Playbooks and Firewall baseline templates (never blocking traffic or isolating hosts until explicitly enabled). Existing installs can load or sync them anytime via **Settings → Load / Sync Starter Packs**.
- **`?` Page Guide on every screen** — click **`?`** in the top header of any console page to see what the page does, where its data comes from (agents, starter libraries, optional sensors, or operator actions), and jump straight to the matching setup step.

### Setting up TOTP 2FA

Go to **Settings → Security → Authentication → Your Account MFA** and click **Set Up MFA**. Scan the QR code with your authenticator app and enter its six-digit code within 10 minutes. Each accepted code can be used once. Wait for the next code if the app still shows one you just used.

Save the recovery codes shown after setup in a secure place. If you enrolled before this feature was available, enter a fresh authenticator code under **Your Account MFA** and select **Replace recovery codes** while you still have the device. Replacing the set invalidates the old codes and other sign-ins.

### Recovering a lost authenticator

Complete the password or SSO step, choose **Use a recovery code**, and enter one saved code. Set up a replacement authenticator and confirm it with the six-digit code on the new device. XCloak invalidates the old authenticator, remaining old recovery codes, and existing sign-ins after confirmation. Save the new recovery codes, then sign in again with a fresh code from the new device.

If you lose the device and every recovery code, this self-service flow is unavailable. For a factor registered with your SSO provider, follow that provider's recovery process.

---

## Dashboard

The Dashboard shows your tenant's recorded activity and current queue. It refreshes every 30 seconds. Use **Refresh** to update it on demand.

- **Current queue** shows unsnoozed open alerts, snoozed alerts, unsnoozed open critical alerts, active incidents and cases, and recorded critical vulnerability findings. These counts cover all dates. Open and investigating incidents are active. Cases stay active until resolved or closed.
- **Alert activity** groups alerts by severity over the last hour, 24 hours, 7 days, or 30 days. **View counts** opens the bucket counts in UTC. The time range also controls the alert preview, incidents created, and observed MITRE tactics.
- **Alert preview** shows the 10 newest matches and the total match count. Enter text from a rule, log message, MITRE technique, or endpoint hostname. Choose severity or status as needed, then click **Apply filters**. Use **Clear filters** to restore the full preview for that range.
- **Endpoint check-ins** marks endpoints delayed after 2 minutes without a heartbeat, or after 6 minutes for Android. At 8 minutes, or with no heartbeat recorded, the endpoint is offline. Storage and battery warnings use telemetry from current endpoints. **View agents** opens the fleet page.
- **Detection rules** shows enabled and total Sigma and YARA rules. **Threat feeds** shows configuration status and the last recorded sync time, where available.
- **Platform checks** reports the backend health response and PostgreSQL probe. An unavailable check is shown separately from a measured result.

The hosted demo labels its sample date. Endpoint check-ins and platform checks require a live backend.

---

## Alerts

Alerts are the primary signal from all detection engines (Sigma rules, IOC matches, behavioral detectors, YARA, correlation engine).

### Alert list

Go to **Alerts** to see the open queue, newest first. Use the **Snoozed**, **Acknowledged**, **Resolved**, or **All** views to see other states.

Search matches the rule name, log message, or MITRE technique across the selected status, severity, agent, and date range. **Other** includes informational alerts and severities outside the four named levels. **From (UTC)** and **Through (UTC)** include both selected days. **Export page** downloads the displayed rows.

Select alerts on the current page and choose **Acknowledge selected** or **Resolve selected**. The confirmation reports how many rows changed. A resolved alert keeps its original acknowledgment in History.

### Alert detail

Click any alert to open the detail panel.

**Header** — severity badge, MITRE technique, source agent, timestamp.

**Description** — what was detected and why it matters.

**Nearby logs** — click **Load nearby logs** to view records from the alert's source in the 15 minutes before and after the alert. The panel shows up to 25 records on either side and flags when more are available. Use Log Search for a wider time range or the full message.

**Investigation context** under the **AI** tab queries recorded IOC matches, recent alerts with the same rule, suggested cases, and recent correlation rule matches for the endpoint. It runs when you select **Run Investigation**.

**AI Triage** — click **Run AI Triage** to get a Claude/Ollama-powered analysis: what the alert likely represents, false-positive likelihood, and recommended next steps. This requires `run_ai_analysis` permission.

**Playbook recommendations** under the **AI** tab shows matching playbooks. Requesting execution requires the `manage_playbooks` permission.

### Responding to an alert

| Action | When to use |
|--------|-------------|
| **Acknowledge** | You are aware of the alert and handling it. It moves to the Acknowledged view. |
| **Snooze / Resume alert** | Pause an open alert for a selected duration or return it to the open queue early. |
| **Resolve** | Investigation complete, no further action needed |
| **Dispatch Response** | Triggers a response action (kill process, isolate host, etc.) directly from the alert |
| **Link to Case** | Adds this alert to an open incident case for tracking |

**Suppression** — if an alert is a known false positive, go to **Settings → Suppression** and create a suppression rule matching the same conditions so it doesn't alert again.

---

## Incidents

Incidents are created automatically by the correlation engine when multiple alerts match a correlation rule, or manually by an analyst. When a new incident is created, the platform immediately:
- Sends a webhook/Slack notification to all configured integrations
- Pushes a real-time notification to all connected dashboards (bell icon in the top bar)

### Incident list

Go to **Incidents** and choose a status or severity. Search matches the title or description across all pages for the selected filters. **MTTR** measures stored resolutions from the last 30 days. **Alert to incident** measures the time from the earliest linked alert to incident creation over the same period.

### Incident detail

- **Status** can be set to Open, Investigating, Resolved, or Closed by an operator with write access.
- **Timeline** shows saved incident events and analyst notes. **Linked evidence timeline** includes alerts explicitly associated through clustering or correlation, with any recorded MITRE mapping.
- **Task Checklist** lets an operator add a task, mark it complete, or reopen it.
- **AI Summary** and **Root Cause** run on demand through the configured AI provider.
- **Export tenant CSV** downloads incidents for the current tenant.

---

## Cases

Cases give you a full IR lifecycle for complex investigations that span multiple incidents or require extended tracking.

**Create a case** from **Cases → New Case**. Set its title, severity, and owner. New cases start open.

The **Cases** tab searches titles, descriptions, and owners across all pages. Select a case to change its status. Status changes appear in its timeline.

**Link alerts** — open the alert drawer and choose **Link to case**. Select a case in the **Cases** tab to review its linked alerts or unlink one. Changes appear in the case timeline.

**Comments** — use the comments thread to document investigation steps, analyst handoffs, and findings.

**Evidence** records artifact metadata, including a title, type, collector, and any supplied hash or notes.

---

## Threat Hunting

Go to **Threat Hunt** to run ad-hoc queries across endpoint telemetry.

### Running a hunt

1. Select a **query type**: process events, network connections, file events, auth events, registry events, or raw endpoint logs.
2. Set filters: agent(s), date range, and field-level conditions.
3. Click **Run Hunt**.

Results are returned in a table you can sort and export. Click any row to see the full raw event.

**Saved hunts** — click **Save** after running a query to store it for future use. Saved hunts appear in **Hunt → Saved Queries**.

### Hunt Workbench

The Workbench is for structured hunting with hypothesis tracking.

1. Go to **Hunt → Workbench → New Run**.
2. Pick a **Hunt Template** (pre-built hypotheses for common techniques) or create a custom one.
3. Write your hypothesis, select the template, and click **Execute**.
4. Add notes to document what you found and whether the hypothesis was confirmed.

Past hunt runs with notes are saved in **Hunt → Runs** for audit and knowledge sharing.

---

## Log Sources

Open **Log Sources → Add Source** to register an external sender. Users with the **Manage Agents** permission can create, edit, enable, disable, and delete sources. Marketplace templates prefill source settings. Configure forwarding on the device or its collector.

- **HTTP push** uses `POST /api/ingest` and the `X-Api-Key` header. Save the source key when it is displayed. Send a JSON object, a JSON array of objects, NDJSON, or one event per line with `text/plain`. A request supports up to 5,000 events and 10 MiB. The response reports the number of stored events. Invalid or oversized batches are rejected in full.
- **Syslog** accepts UDP datagrams and newline-delimited TCP. Use the IP address seen by the receiver. The backend defaults to port 514 and uses `SYSLOG_UDP_ADDR` and `SYSLOG_TCP_ADDR` for overrides. The Quickstart Compose configuration requires publishing the receiver port to accept syslog from outside its Docker network. Use a trusted network or a TLS-terminating collector. A single wildcard can receive unmatched senders, while ambiguous matches are rejected.

Send a sample from the configured sender, then open **Test → Check receipts**. This checks stored receipts from that source. **Stats** shows stored events during the last minute and last 24 hours, with events per second averaged over the last minute. **Parser** shows the formats observed in the latest 50 stored events. The configured format is a label and the parser chooses the format from each message.

Deleting a source stops ingestion and preserves already stored events under the deployment’s retention policy.

## Log Search

Go to **Logs → Search** to search across all endpoint logs ingested by XCloak (from agents and agentless log sources).

### Basic search

| Field | What it does |
|-------|-------------|
| **Query** | Search raw messages or match structured fields. Use quotes, `AND`, `OR`, `NOT`, parentheses, or `*` wildcards. |
| **Agent** | Filter to a specific endpoint. |
| **Log source** | Filter by stored source label, such as `auth.log`. |
| **Time range** | Choose a receipt time window. Today and Yesterday use UTC. |

For example, an analyst can run `log_source:auth.log AND ("session opened" OR user:"service account")`. Viewers can use source labels and the permitted metadata in **Fields**, such as `log_source:auth.log AND severity:warning`. A bare viewer search matches source labels. Raw messages and restricted parsed fields require analyst access.

XCloak searches stored PostgreSQL receipts. The event list shows 100 records per page, newest first. Page navigation and exports reuse the receipt boundary and time window from the applied search. Run a fresh search to see newly ingested events. Retention can remove older results. The histogram, Stats, Viz and IOC views use the current page. The IOC view checks parsed indicators against the tenant’s active IOC list.

### Saved and scheduled searches

Use **Saved → Save** to store the query, time range, agent, and source filters. Saved searches are available to the organization’s analysts by default. Select **Share with viewers** when saving, or use **Share** on a saved search, to publish its name, query and filters. A shared query uses explicit viewer-accessible fields, such as `severity:warning AND log_source:auth.log`. Run shared searches to see metadata results. Use **Shared** on the saved search to stop sharing it.

Opening a saved search restores its scope and records a run. The Android console also lets operators save a first search, open saved searches, and page through results. Analyst accounts can use **Schedule** to record match counts hourly, daily, or weekly. **Scheduled → Run now** records a count immediately.

### Export

Use **Export matches** to download up to the first 1,000 matches from the applied search as CSV, JSON, NDJSON, or a search snapshot. The download applies the same field permissions and filters as the search. XCloak displays the exported and matching counts.

---

## Agents & Endpoints

Go to **Agents** to see all enrolled endpoints.

### Agent list

**Fleet health** summarizes endpoint check-ins and the versions currently in use. A desktop check-in is delayed after two minutes. Android check-ins are delayed after six minutes to allow for their five-minute reporting interval. Endpoints are offline after eight minutes. A recent heartbeat flags storage at 10% free or below and an unplugged battery at 15% or below. The attention list opens the affected endpoint's details.

**Agent groups** filter the endpoint cards by saved membership. With endpoint management permission, use **New group** to choose a name and endpoints, or select a group and choose **Edit group** to change its membership. Deleting a group keeps its endpoints enrolled.

Filter endpoint cards by heartbeat status, operating system, risk, group, or search text. Endpoints without a risk score appear under **Unscored**. **Refresh** reloads the latest stored scores and heartbeat readings.

Task requests show whether they are queued or awaiting approval. An isolation request shows its latest task status. For example, **Isolation · pending approval** means an operator still needs to approve it.

### Agent detail

Click any agent to open its detail view.

**Summary** shows endpoint identity, its latest check-in, risk score and the counts in its stored inventory. **Refresh** reloads the summary and the selected tab.

| Tab | What you see or do |
|-----|--------------------|
| Alerts, Timeline | Alerts and recorded events for this endpoint. The alert filter runs on the server. |
| Vulnerabilities | Stored findings and the latest check status for Debian 11–13 dpkg inventory. Imported results and the last completed advisory findings stay visible after provider failures. |
| File Monitoring | Linux scan receipt and coverage, trusted baseline, change review, and separately collected file hashes. |
| Processes, Network | The stored process and connection snapshots, including socket owners when reported. |
| User Activity | Collected local accounts and the latest 100 stored authentication receipts. The table shows when the server received each record. |
| Device Control | USB storage attachments observed by Linux, Windows, and macOS agents, with the time of the latest successful scan. |
| Performance | The latest reported metrics and mobile storage readings. |
| Software, Registry | Search desktop packages, services, startup programs, drivers and endpoint scheduled tasks. Review receipt times and source coverage. Registry records come from Windows agents. |
| Security Status | Check-in time, available platform security measurements, and the latest network isolation request. |
| Compliance | Selected Linux, Windows, and macOS control checks, their supporting evidence, and verified coverage. |
| Remote Actions, Task History, Audit History | Request a fresh inventory snapshot, then track the exact task and its result. Audit History records registrations and attributed collection requests. |
| Policies | Requested desktop policy revision, who changed it, and the endpoint’s latest report. Windows supports removable-disk write protection. |

In **Software**, startup and endpoint scheduled-task source status lists the parts of a survey that refreshed successfully. A failed source retains its last accepted rows. Agent managers can run a new read and check **Task History** for the outcome. [Software inventory scope and freshness](agent-deployment.md#inspect-services-startup-and-drivers)

The endpoint inventory lists local cron or Windows Task Scheduler entries. The **Scheduled Tasks** sidebar page manages XCloak automation schedules. [Endpoint scheduled-task collection](agent-deployment.md#inspect-endpoint-scheduled-tasks)

The onboarding wizard uses the generated token to verify that specific enrollment. Use the server URL reachable from the endpoint. The desktop configuration uses `SERVER_URL`.

### Schedule inventory collections

Open **Scheduled Tasks → New Task** with the `manage_scheduler` permission. Select an inventory collector and choose all enrolled desktop endpoints, one endpoint, or selected endpoints. For cron schedules, use five fields in UTC. For a one-time run, enter the date and time shown in your browser's local timezone.

Use **Task Library → Run** to queue a manual run. When approval is required, both manual and timed runs appear under **Approvals** before any endpoint job is queued. A different scheduler manager approves a manual request. A pending approval expires after 24 hours. Repeated requests reuse the current pending approval for that schedule.

**Exec History** shows the outcome of each run and the number of agent tasks that succeeded or failed. A run waits for its linked agent tasks to finish. Pausing a schedule stops new timed runs. Runs already dispatched continue through the endpoint task queue. Existing schedules with an unavailable inventory collector stay in history and pause when their next timed run is evaluated.

Each Scheduled Tasks tab loads independently. If a refresh fails, retry that section. A section with previously loaded data identifies it as the last successful response. Scheduler managers can mark notifications as read for the tenant. **Analytics** calculates the completion rate from completed and failed runs and shows the elapsed time of completed runs.

In **Scheduled Tasks → Reports**, generate a current schedule inventory or select the last 7, 30, or 90 days in UTC for execution, failure, timed automation, audit, and approval evidence. Failure reports show the error message the scheduler recorded. Approval reports use the request date and show the decision recorded when the report was generated. Scheduler Audit Reports require `export_audit_logs`.

**Download JSON** saves the structured report shown on screen, including its scope and up to 100 detail rows. Totals describe the full scope. A success rate appears when the period includes a completed or failed run. A failed read shows an error, and the page identifies the last generated report if one is still visible. Report generation uses the scheduler database and requires no AI provider.

### Remote actions

The **Remote Actions** tab offers process, connection, user, authentication-log, package, and service collection for Linux, Windows, and macOS endpoints. Requesting collection requires `manage_agents`. **Task History** shows the assigned task ID and the server-recorded outcome.

### Security Status

Open **Security Status** to see the check-in time, measurement time, and platform-specific checks. A stale result shows a previous measurement. Use the latest isolation request to look up its task outcome in **Task History**. [Supported checks and measurement timing](agent-deployment.md#check-endpoint-security-status)

### Desktop policy and USB storage

On a Windows endpoint, go to **Policies**, select **Deny removable disk writes**, then save. The Windows agent applies only this built-in removable disk setting and reports what it can read back. Local opt-in requires setting `XCLOAK_MANAGE_REMOVABLE_DISKS=true` in the Windows agent service environment and connecting over verified HTTPS. Keep the same setting under one policy authority per endpoint. Test the policy using a disposable removable disk before rolling it out. To withdraw the setting, save **Monitor only** and wait for the endpoint report before disabling the local opt-in. Existing Windows policy remains under its own administrator. [Microsoft removable disk policy](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-storage)

Linux, Windows, and macOS agents report USB storage snapshots every minute. **Device Control** shows when storage first appears or disappears from those snapshots. Plug and unplug activity between snapshots may be missed. Linux and macOS support monitoring in this release.

**Live Response** requests require both agent management and script permissions. A different signed-in operator with approval permission must review the request before delivery.

### Replace a desktop endpoint token

In **Agents → [endpoint]**, select **Rotate endpoint token**. Have access to the endpoint first because the current token stops working immediately. Copy the new token when it appears and install it on the original endpoint. The page shows **Awaiting reconnect** until the server records a fresh heartbeat. [Endpoint credential replacement](agent-deployment.md#replace-a-desktop-agent-credential)

Desktop re-enrollment uses a new install token for the same machine. Android recovery uses a grant issued from the existing device record. A mobile grant use is counted when enrollment succeeds. Operators with **Manage Agents** can create and revoke mobile grants. Copy the grant when it is issued.

### File Integrity Monitoring (FIM)

Open **File Monitoring** to run a Linux file integrity scan, inspect its coverage, and search the trusted baseline. Expand a pending change to compare the recorded hashes and permissions. Use **Accept Into Baseline** and confirm after reviewing the evidence. The server requires `manage_detection_rules` and rejects outdated reviews. [Scan coverage and baseline review](agent-deployment.md#file-integrity-monitoring)

---

## Vulnerabilities

Go to **Vulnerabilities** to see the prioritised CVE queue across your fleet.

### Priority queue

Vulnerabilities are scored and ranked using three signals:
- **EPSS** — probability of exploitation in the next 30 days (FIRST.org)
- **CVSS** — severity score
- **KEV** — whether this CVE is in CISA's Known Exploited Vulnerabilities catalogue

The queue sorts by composite risk. Filter by severity, EPSS threshold, KEV status, or specific CVE IDs.

**Patch status** — mark CVEs as Patched / Accepted Risk / In Progress. These states are per-CVE per-agent.

### Importing scanner results

Go to **Vulnerabilities → Import**. Upload a Nessus XML (`.nessus`), Qualys XML, or Tenable.sc export. XCloak merges the results into the priority queue.

### Per-agent vulnerabilities

The agent's **Vulnerabilities** tab shows imported findings for that endpoint and Debian package advisory matches. Endpoint managers can refresh packages under **Software** and run **Check Package Advisories**. Review the last completed check and its inventory time before using the result. [Debian package coverage and data handling](agent-deployment.md#check-debian-package-advisories)

---

## Detection Rules

### Sigma Rules

Go to **Detection → Sigma Rules**.

Sigma rules are the primary custom detection layer. Each rule matches against parsed log fields.

**Create a rule** — click **New Rule** and fill in:
- `title` and `description`
- `logsource` — the log category (`windows`, `linux`, `network`, etc.)
- `detection` — field-level conditions using Sigma syntax
- `severity` — Critical / High / Medium / Low / Informational
- `tags` — MITRE ATT&CK technique IDs (e.g. `attack.t1059.001`)
- `falsepositives` — known benign conditions to document

**Test a rule** — click **Test** to run the rule against recent logs and see how many events it would match before enabling it.

**Enable / Disable** — use the toggle to turn rules on or off without deleting them.

**Import** — click **Import YAML** to bulk-import Sigma rules from the community (e.g. SigmaHQ). Drag and drop one or more `.yml` files.

**Replay** — open **Behavioral Detection → Testing → Sigma replay**. Pick a saved rule, including a disabled rule, or run all enabled rules against recent logs. The table reports eligible events, matches, and match rate for each rule. It shows when a run reaches the limit of 500 recent events or 256 rules, and it reports oversized events that were skipped.

Choose **Labeled events** to check one rule against a JSON array of examples. Each entry has a `message`, an optional `source`, and a boolean `expected_match`. Replay reports missed matches and unexpected matches against those labels. It evaluates the same Sigma filters and rule logic as ingestion. Live alert counts and rule settings stay untouched.

### IOC Rules

Go to **Detection → IOCs**.

An IOC (Indicator of Compromise) can be an IP address, CIDR range, domain, file hash (MD5/SHA256), URL, or email address.

**Add an IOC** — click **New IOC**. Set the type, value, severity, and optional expiry date.

**Import** — click **Import** to paste a list or upload a CSV with columns `type,value,severity`.

**Bulk import** — `POST /api/iocs/bulk` accepts a JSON array for programmatic ingestion from threat intel pipelines.

**IOC sharing** — go to **Settings → IOC Sharing** to share your anonymised IOC hits with other XCloak tenants (opt-in). You receive their shared IOCs in return.

### YARA Rules

Go to **Detection → YARA Rules**.

YARA rules scan files on endpoints for malware signatures. The agent fetches enabled rules on each startup and applies them during file scans.

**Create / import** — write rule text directly or click **Import** to upload `.yar` / `.yara` files.

**Matches** — go to **Detection → YARA Matches** to see files that triggered a match, with the path, agent, and matching rule.

**Auto-quarantine** — when a YARA match is reported, the platform automatically creates a `quarantine_file` task in **pending approval** for the matched file path. Review at **Tasks → Pending Approval**. Requires `approve_soar_actions` permission to approve or reject.

### Correlation Rules

Go to **Detection → Correlation Rules**.

Correlation rules combine multiple alerts into a higher-fidelity incident signal.

**Conditions:** one or more of:
- `severity` — minimum alert severity
- `rule_name` — Sigma/YARA/IOC rule name substring
- `mitre` — MITRE technique tag
- `agent_id` — specific agent

**Logic** — AND / OR across conditions. Temporal ordering option for kill-chain sequencing.

**Action** — when the rule fires, it creates an incident automatically.

### JA3 / TLS Fingerprints

Go to **Detection → JA3 Fingerprints** to manage the TLS Client Hello blocklist. Matches generate alerts tagged T1071.001.

### Alert Suppression

Go to **Detection → Suppression Rules** to suppress known false positives. A suppression rule matches on any combination of: rule name, agent, source IP, destination IP, or username. Matching alerts are dropped silently and not stored.

### Threat Feeds

Go to **Threat Intel → Feeds**.

XCloak supports four feed types:
- **STIX/TAXII** — connect to any TAXII 2.x server
- **MISP** — connect to a MISP instance via API key
- **AlienVault OTX** — connect with your OTX API key
- **Flat file** — a line-per-indicator text file served over HTTP

Click **Sync** to force an immediate pull. Synced IOCs are added to the IOC database and matched against live traffic.

**Sync log** — click the feed name → **Sync Log** to see past sync results, counts, and errors.

---

## UEBA & Insider Threat

### UEBA

Go to **UEBA** to see user-level behavioral scores.

XCloak scores each user across:
- Failed authentication attempts
- Off-hours activity (logins and file access outside business hours)
- Privilege escalation events
- Volume of data transferred

**Users** — list of all users observed, sorted by risk score. Click a user to see their event history.

**Trigger analysis** — click **Analyze** (requires `run_ai_analysis`) to run the behavioral scorer immediately for a specific user.

### Insider Threat

Go to **Insider Threat** for a summary dashboard and ranked list of high-risk users. Scores are recalculated by the background scorer every cycle.

---

## Deception Technology

### Canary Tokens

Go to **Deception → Canary Tokens**.

A canary token is a URL embedded in a document, spreadsheet, or email. When it is accessed, XCloak generates an alert (technique T1204).

**Create a token** — set a name, description, and type (URL/document/email). Copy the generated URL and embed it in the file or message you want to protect.

**Trips** — go to **Deception → Trips** to see all canary token accesses, with the accessing IP, user-agent, and timestamp.

### Honeyports

Go to **Deception → Honeyports** to define listening ports that should never receive legitimate traffic. Any connection to a honeyport generates an alert.

---

## AI Tools

XCloak integrates AI (Claude or Ollama, configured by your admin) in several places.

| Feature | Where | Permission |
|---------|-------|-----------|
| Alert AI Triage | Alert detail → Run AI Triage | `run_ai_analysis` |
| Incident Summary | Incident detail → Summarize | Any auth user |
| Incident Deep Dive | Incident detail → Deep Dive | Any auth user |
| Endpoint AI Analysis | Agents → [endpoint] → AI Analysis → Run AI Assessment | `run_ai_analysis` |
| Playbook Recommendations | Alert detail → Get Recommendations | Any auth user |
| AI Chat | AI → Chat | Any auth user |
| NBA Analysis | Network → NBA → Analyze | `run_ai_analysis` |
| UEBA Analysis | UEBA → Analyze | `run_ai_analysis` |

**AI Chat** — go to **AI → Chat** for a conversational interface. Ask about alerts, hunting queries, MITRE techniques, or incident context. Chat history is persisted per-user and can be cleared from **AI → Chat → Clear History**.

### Endpoint AI Analysis

Open **Agents → [endpoint] → AI Analysis**. For an endpoint with fresh inventory, choose **Run AI Assessment**. This requires `run_ai_analysis` and a configured Anthropic or Ollama instance. The assessment uses stored inventory. Use **Processes**, **Network**, or **User Activity** to refresh inventory if needed.

Each attempt shows the inventory receipt times, which sources were fresh, and how many evidence entries were submitted. Process and socket snapshots must be no older than six minutes. Local account inventory must be no older than 31 minutes. The model receives a sample of process names, socket states and remote ports with address classes, and local account counts. Command lines, file paths, raw IP addresses, usernames, and credentials are excluded from the outbound inventory fields.

Review the cited evidence before acting on a finding. A completed assessment with zero findings means the model flagged nothing in the reviewed sample. If the provider fails, the tab keeps the last completed assessment and identifies the failed attempt. Prior findings remain in history. [Provider setup](deployment-guide.md#ai)

---

## Compliance & Reporting

### Framework Compliance

Open **Framework & Compliance → Frameworks** to create or activate a framework. In **Controls**, search by name, ID, description, or requirement across your tenant. You can combine the framework, status, and risk filters. Use **Previous controls** and **Next controls** to browse the filtered results.

Choose **Add Control** and enter the control ID, name, requirement, and risk level. Open **Requirement** on a control to read the saved text. Record **Passed**, **Failed**, **Not assessed**, or **Not applicable**. The status column shows the last recorded review time and reviewer when available. Use **Notes** to document the basis for the rating. Editing notes preserves the last recorded review.

From **Assessments**, choose **Record Assessment**, select an active framework, and save the current control statuses. At least one applicable control needs a passed or failed result. The score is passed controls divided by all applicable controls, including unreviewed controls. The dashboard averages the latest recorded scores for active frameworks. These scores describe the recorded reviews. Scores and assessment counts reflect the saved review.

Creating controls, changing ratings, and recording assessments require `manage_compliance`. Deactivate a framework to retain its controls and assessment history.

In **Evidence**, choose **Add Evidence** to upload a file up to 8 MiB or save a source reference. Select a framework and optionally link the evidence to a control ID. Start typing an ID to see suggestions from the selected framework. References display the recorded source for your team, and older reference records remain visible. Use **Load older evidence** to browse the framework's history.

Uploaded files are stored in PostgreSQL with their original bytes and a SHA-256 checksum. Signed-in members of the tenant can download the file. Users with `manage_compliance` can record or clear verification and delete evidence. The Audit Trail records those changes. The Controls and Gap Analysis tabs count linked evidence that has yet to expire. Database backups contain the uploaded files.

From **Gap Analysis**, use **Remediate** to create a task for a control. In **Remediation**, set the assignee, priority, due date, and notes. Start work, submit the task for review, record verification, then close it. The server records the signed-in verifier and the time of verification. Use **Move to in progress** to return a reviewed task for more work, or reopen a closed or cancelled task. Reopening clears the current review and closure dates while retaining the audit trail. Recording verification leaves the control's assessment status unchanged.

Due dates are calendar dates in UTC. An open task becomes overdue the day after its due date. Cancelled tasks are excluded from the closure rate. Users with `manage_compliance` can create tasks and change their details or status.

**Notifications** lists recorded assessments and remediation status changes. The unread count covers your entire inbox. Use **Mark read** on one notification or **Mark page read** for the unread items on the displayed page. Use **Older notifications** and **Newer notifications** to browse. Your changes apply to your account. Notifications already marked read by earlier releases retain that historical state.

### Compliance Reports

Open **Compliance → Dashboard** to review active reports and schedules, generation outcomes over the past 24 hours, and the count and size of saved export payloads. **Quick Exports** downloads current open, unsnoozed alerts, incidents, and detected vulnerabilities as CSV. Users with `export_audit_logs` can also download up to 200 recent audit entries as JSON.

Open **Compliance → Report Builder** or select **New Report** in the **Report Library**. Choose and order sections for alerts, incidents, vulnerabilities, and assessed framework scores. The optional executive summary uses the selected sections. The last 7, 30, or 90 days applies to alert activity and resolved incidents. Open incident and vulnerability counts describe the current backlog. Framework scores are unavailable until the server has assessment data.

**Preview with current data** shows the same fields and section order used for exports. Add a company name and a PDF accent color if needed. **Save Report** adds the definition to the library. **Save as Template** keeps a reusable layout. Applying a template copies its settings into the draft. Changing or deleting the template later leaves saved reports with their copied layout. Older definitions continue producing the default 30-day summary until a manager saves a layout for them.

From the library, choose PDF, CSV, JSON, or text and select **Run**. Open the download link or find the artifact in **History**. Manual runs and scheduled deliveries use the saved layout that exists when generation starts. Editing a layout affects future runs, and prior exports stay in History. Deleting a report pauses its active schedules. Previewing, creating, editing, running, and deleting definitions require `manage_compliance`. Read access to saved reports and their exports follows the signed-in tenant.

### Endpoint control assessment

Open **Agents → [endpoint] → Compliance → Run Assessment**. The action requires `manage_agents` and evaluates a selected set of CIS-aligned controls from stored Linux or Windows evidence. The tab shows when the server evaluated the endpoint, which evidence it used, and the result for each control. Use **Filter findings** to review failed, unknown, or unresolved checks.

The pass rate is passing checks divided by checks with a verified pass or fail. Coverage is verified checks divided by all controls in the assessment. A warning needs operator review. Missing, stale, or insufficient evidence appears as **Unknown**. The pass rate is unavailable when there are no verified checks. Fleet summaries use assessments from the last seven hours. Use the controls and coverage as evidence for your review of the applicable CIS Benchmark. [CIS Benchmark catalog](https://www.cisecurity.org/cis-benchmarks)

If evidence is out of date, refresh Linux packages, services, or local accounts from Agent Details. Local policy settings arrive with the desktop agent's periodic security measurements. Run the assessment after the relevant evidence has been received. [Endpoint evidence sources](agent-deployment.md#verify-endpoint-control-evidence)

### SOC Metrics

Go to **Compliance → SOC Metrics** to track:
- Alert volume by severity
- Mean Time to Detect (MTTD)
- Mean Time to Respond (MTTR)
- Analyst performance (acknowledgement and resolution rates)

### Executive Report

Open **Executive → Reports → Download Current PDF** to download a security summary of cases, linked alert-to-case timing, SLA outcomes, assets, online enrolled agents, 30-day alert volume, and recorded MITRE tactics. Timing and SLA tiles display **Unavailable** when there is no qualifying evidence. The SLA rate uses the deadlines recorded for closed cases.

Open **New Email Schedule** in the same tab to email the PDF. Set a five-field UTC cron expression and up to 25 recipients. Creating, editing, pausing, resuming, and deleting schedules requires `manage_notifications`. The next scheduled time appears in the browser's timezone. New schedules default to paused if the worker is disabled, an SMTP relay is missing, or its configuration cannot be checked. The configuration check uses the same tenant relay and server fallback as the worker. The initial migration pauses earlier Executive email schedules. Verify the recipient list, SMTP connectivity, and UTC timing before resuming one.

Use **Latest Attempt** to review the status, timestamp, and PDF the worker prepared for delivery. An SMTP acceptance confirms that the relay accepted the message. If delivery is unconfirmed, search the relay log using the displayed message ID before sending the file again. For older runs without a message ID, use the timestamp and recipient list. Pause or delete prevents future claims. An already claimed run can finish, and saved PDFs remain in **Compliance → History**. [Configure the SMTP relay](self-hosted.md#configure-scheduled-report-delivery)

Open **Compliance → History → Delivery attempts** for earlier Executive and Compliance runs, including attempts that failed before a file was generated. The list retains the attempt after its schedule is deleted and provides a download when the export is still available.

Use **History → Exports** to find generated files. A run can remain listed after its file is removed. It displays a download link while the file is available. If history cannot load, use **Retry** to reload the list.

After downtime or a restore, an overdue Executive schedule can produce one catch-up email when the worker runs again. Keep the worker on hold while reviewing restored schedules. Use **Skip overdue run** to advance an active Executive schedule to the next future UTC occurrence. The skip is recorded in the report audit trail and preserves delivery history. [Recovery hold](self-hosted.md#back-up-upgrade-and-recover)

### Scheduled Reports

Open **Compliance → Scheduled → New Schedule** and select a saved report. Creating, editing, pausing, resuming, and deleting schedules require `manage_notifications`. Choose PDF, CSV, JSON, or text. The **Download portal** keeps the file in the tenant's **History** tab. To send an attachment, select **Email** and enter up to 25 comma-separated addresses. [Configure the SMTP relay](self-hosted.md#configure-scheduled-report-delivery)

New schedules default to paused while the worker is disabled. Email schedules also default to paused when the SMTP relay is missing or its configuration check is unavailable. Portal schedules use the worker without SMTP. You can change **Enabled** before saving.

A one-time schedule uses the selected future date and time from your browser. Cron expressions use five fields in UTC. The list displays run times in your browser's timezone. Workers combine missed recurring occurrences into one run when they catch up.

Use **Skip overdue run** during recovery to advance a recurring schedule to its next future occurrence while keeping its cadence. Skipping a one-time schedule closes it with status **skipped**. The action records an audit entry and leaves existing exports available.

- **Available** means the portal export is ready. **SMTP accepted** means the relay accepted the message. Check the relay or receiving mailbox if you need to confirm delivery.
- **Failed** means the server could not generate the report or hand it to SMTP. If a file was generated, it remains available for download.
- **Unconfirmed** means the server could not determine whether SMTP accepted the message. Use the message ID and attempt time in **Latest Run** to search the relay log before sending the file again. The worker only attempts an occurrence once.

After a worker interruption, Compliance shows a saved portal export as **Available**. An email interrupted before the worker records its SMTP attempt shows **Failed**. An interrupted SMTP attempt shows **Unconfirmed**. Older attempts with incomplete evidence may also show **Unconfirmed**.

Pause to prevent future claims. A run that the worker already claimed can finish. Delete to remove the schedule and keep its exports in History. Recipient addresses are visible to users with `manage_notifications`. The upgrade pauses existing email schedules so a manager can review their stored recipients before resuming them.

Open **Compliance → Audit Trail** to trace report and schedule changes. Search by action, actor, report name, schedule ID, or text from the recorded details. Rows show the event’s timestamp and full details. Use **Next** to page through older matching events.

**Compliance → Analytics** calculates generation success from completed and failed report runs and averages recorded durations for completed runs. The reports list groups successful runs by report ID. Export totals and payload size count files that are still available. Review SMTP outcomes in **History → Delivery attempts**.

Open **Compliance → Notifications** for recent report activity. **Mark shown as read** acknowledges the events displayed for your account. Other operators and new arrivals retain their read state. Notifications already marked read before the upgrade keep that status.

Scheduled Executive and Compliance runs generate an outcome notification when a portal export is available, SMTP accepts the message, a run fails, or acceptance is unconfirmed. This includes outcomes recovered after a worker interruption. Choose **View delivery attempt** in the notification for the exact attempt time, Message-ID, and any saved export. The link can be opened by signed-in users in the same tenant.

### Audit Log

Go to **Audit → Logs** to see all platform actions (logins, rule changes, user management, task dispatches, etc.).

Audit logs are immutable — they are batch-exported to MinIO under Object Lock (WORM) and cannot be altered or deleted even by an admin. To verify exports, go to **Audit → Export Status**.

---

## Mobile Device Management (MDM)

The Android agent reports device posture and app inventory through its XCloak enrollment. Operators with **Manage Agents** can suspend or revoke that enrollment.

### Enroll and verify an Android device

1. Open **Agents → Enroll Agent → Mobile (Android)** and generate an enrollment token.
2. On the Android device, install the signed XCloak Agent APK for your release. Open the app and enter the server URL and enrollment token.
3. Allow the monitoring notification if Android prompts for permission. Use an Android app release that supports the server’s device-identity workflow.
4. Open **MDM → Devices**. Select the device and check its enrollment state and most recent check-in time. **Agents** shows heartbeat freshness separately.

The agent reports Android version, security patch, root indicators, developer options, USB debugging, battery, storage, and network status where Android makes them available. The agent reports posture on an approximately five-minute schedule and refreshes app inventory on an approximately thirty-minute schedule. Android package visibility and device permissions limit what the agent can observe.

Open **MDM → Devices** and check the **Android app inventory** column. It shows when the server last received a package snapshot. An enrolled device is marked **Overdue** after one hour without a new snapshot. An Android device can check in while the console still shows **Awaiting snapshot**.

Select a device and look under **Android apps** for its latest stored packages, versions, and installer package names when Android makes them available. Search by app or package name. **Unknown** means the agent supplied no installer evidence. Use the installer value as attribution only. Older agents can also submit a count-only summary, which updates **Last reported app scan** independently of the package snapshot.

In Android **Agent Mode**, select **Upload Apps** to report the packages visible to the agent. The app displays the package count after the server acknowledges the snapshot. A failed collection or a rejected upload preserves the last accepted snapshot in the console.

Operators with **Manage Agents** can also select **Request app inventory** on an enrolled Android device linked to an agent. The agent uploads the package list when it polls for commands. Select **Reload device data** to see the command result, the updated snapshot, and its receipt time.

App inventory and posture refreshes stay active while queued or awaiting acknowledgement. After ten minutes without acknowledgement, the server can deliver the same request again when the agent next polls. After three unacknowledged deliveries and a final ten-minute window, the next poll records **timed_out**. If a device stays offline, an operator with **Manage Agents** can find the active refresh at the top of command history and select **Cancel request**. Cancellation stops further delivery and lets the operator submit a fresh request. If the agent already received the request, collection may still finish. XCloak records the cancellation and operator in the audit log.

### Evaluate mobile compliance

Open **MDM → Policies** to review policies. Operators with **Manage Agents** can create, edit, and delete policies. Select Android or the platforms you intend to evaluate, add rules, and save the policy as active. The evaluator can check minimum OS version, storage encryption, secure screen lock, root indicators, developer options, firewall, supervision, and enrollment type where evidence is available. A policy controls how XCloak reports compliance. Device settings are changed on the device.

Open **MDM → Compliance**, then select a device to see the applicable policies and the observation behind each result.

| Result | Meaning |
| --- | --- |
| Compliant | At least one active rule applies, and every applicable rule passed. |
| Non-compliant | At least one applicable rule failed. |
| Unknown | No rule applies, an observation is unavailable, or the device has no linked agent or recent posture. The dashboard uses a 15-minute posture window. |

The summary includes enrolled devices. Open the tab or refresh it to evaluate the latest stored posture and active policies. Android storage encryption and secure screen lock reflect observations from the OS. Root checks reflect indicators visible to the app. Older Android builds may leave some controls Unknown.

### Manage access

In **MDM → Devices**, select the registered endpoint.

| Action | Effect |
| --- | --- |
| **Block access** | Suspends the device’s access to XCloak and cancels its pending and sent MDM commands. The device keeps its credential. |
| **Unblock access** | Restores access with the existing credential. Wait for a new check-in to confirm the device is reporting. Cancelled commands remain cancelled. |
| **Unenroll** | Revokes the existing credential and cancels pending and sent MDM commands. The device record and history remain visible. Issue a recovery grant from this record to reconnect it. |

These actions manage access to the XCloak server. A command that the agent already fetched may have started on the device. An Android user can also open **Agent Mode → ⋮ → Unenroll Device**. The app clears its enrollment details after the server confirms revocation and keeps its separate admin session.

### Recover an Android enrollment

1. Open **MDM → Devices** and select the existing record. If it is currently enrolled, select **Unenroll** to revoke its credential. If it is blocked, review its access state before changing it.
2. On the unenrolled record, select **Issue recovery grant**. Copy the grant and share it with the authorized device user. It expires after 15 minutes, can be used once, and supersedes any earlier recovery grant for that record.
3. In the current Android app, enter the server address and the recovery grant. Verify that the same device record shows a new check-in and retains its command history.

A normal Android grant from **Agents → Enroll Agent** is for new devices. Once an upgraded Android app checks in with its existing credential, the server can bind its new identity to the existing record automatically. If two phones previously shared a build-based enrollment, the phone holding the current credential can migrate that record. Register the other phone separately. Historical activity previously stored under the shared record stays there.

### Command history

The device detail shows the live mobile command queue. **Pending** means waiting for a poll. **Sent** means the server assigned the command to a poll. **Acknowledged** and **Failed** reflect a result reported by the agent. **Cancelled** means access changed while the command was outstanding. If a poll response or result is lost, a command may remain **Sent** until an operator changes enrollment. The scheduler does not deliver commands through FCM or APNs.

On an enrolled Android device with an agent, operators with **Manage Agents** can select **Request posture refresh**. The agent polls about every two minutes while monitoring is running and submits fresh posture when it claims the request. Use **Reload device data** to check the result and the device's latest check-in. The **Remote Actions** tab displays historical extended MDM records and their originally recorded statuses.

**Extended Devices → Inventory** shows records from the extended MDM inventory. Search by name, owner, IMEI, or serial number, or filter by platform, enrollment, or compliance. Select a device name to see its recorded details, timeline, and applications. Security fields with no stored value appear as **Unknown**.

**Extended policies** displays stored configuration. **Extended compliance** shows recorded device statuses and observed control coverage separately. Missing observations count as **Unknown**. An OS version can be evaluated when the device has a numeric version and an enabled minimum applies to its platform or to all platforms. The check uses the highest applicable minimum. Use **Devices**, **Policies**, and **Compliance** for the enrolled Android agent workflow.

**Applications** lists app groups recorded in the extended inventory. Search by name or package ID and filter by recorded status across the full inventory. Each row counts distinct devices in that group and shows the latest recorded installation date when available. The summary counts distinct known package IDs for each status across the organization. One package can appear in several groups and statuses.

**Dashboard** summarizes extended fleet records, including unknown compliance and how many devices contributed to the average risk. **Recent Check-ins** lists only devices with a recorded check-in. **Analytics** shows enrollment dates by UTC calendar month for devices currently in the inventory. Its app rankings count distinct extended devices with each recorded app.

**Threats** shows recorded findings, including root indicators reported during enrolled Android check-ins. The first positive observation opens a finding. Repeated or missing observations preserve the current episode. After an explicit negative observation and resolution of the old finding, a later positive report can open a new finding. Analysts and other users with write access can investigate or resolve it. The audit trail records each status change. App inventories and counts appear under the enrolled device.

---

Go to **Settings → Integrations** to configure outbound alerting.

| Integration | What it does |
|-------------|-------------|
| **Slack** | Posts alert cards to a Slack channel |
| **Email** | Sends alert emails (configure SMTP rules per severity in Notifications → Email) |
| **Webhook** | POSTs JSON alert payloads to a permitted destination URL |
| **PagerDuty** | Creates PagerDuty incidents from critical/high alerts |
| **Microsoft Teams** | Posts adaptive cards to a Teams channel |
| **Jira** | Auto-creates Jira issues from alerts |
| **ServiceNow** | Creates ServiceNow incidents via Table API |
| **Splunk** | Sends alerts and high-risk audit events to HTTP Event Collector |

**Queue Test Event** submits a synthetic event to the selected enabled integration. Generic webhook and Slack deliveries can retry transient network and server errors. Splunk audit deliveries also retry transient failures. The Splunk connection test reports the collector response from a single attempt.

### Splunk audit forwarding

Open **Settings → Integrations → Splunk HTTP Event Collector**. Enter a reachable HTTPS HEC URL, its token, and an optional index. Leave the index blank to use the token's default. Enable the integration and save it. A stored token stays hidden and leaving the token field blank keeps it when you edit the URL or index.

Click **Test saved connection** to send one synthetic HEC event. The result shows whether HEC accepted it. **Recent Splunk Deliveries** shows the latest 50 test, alert, and audit results for your organization, including the final HTTP status and failure message.

Real-time audit forwarding uses Kafka. It sends high-risk events such as role changes, password resets, credential revocations, and security policy changes to the HEC destination belonging to the affected organization. See [Splunk HEC deployment settings](deployment-guide.md#splunk-audit-forwarding).

### Email notification rules

Go to **Notifications → Email Rules** to configure which alert severities trigger email, and to which addresses. Each rule can filter by severity and/or rule name pattern.

### Network Behavior Analytics (NBA)

Go to **Network → NBA** to see anomalies detected by the network behavioral detector:
- Baseline deviation from normal connection patterns
- Anomalous protocols or ports
- Unusual bandwidth volumes

Click **Acknowledge** to mark an anomaly as reviewed.

---

## Account & Profile

### Profile

Go to **Account → Profile** to update your display name and email. Click **Change Password** to set a new password (requires your current password).

### Sessions

Go to **Settings → Security → Authentication → Active Sessions** to review recorded sign-ins. **Revoke** ends the selected sign-in and blocks renewal, including after its access token was refreshed. Other sign-ins on the same account stay active. **Sign out** ends the current browser sign-in.

Changing a user's role or password, deactivating or deleting their account, or suspending their organization invalidates that user's existing sign-in credentials. A reactivated user signs in again to obtain credentials with current access.

After upgrading from a version that did not link refresh credentials to individual sign-ins, older refresh credentials require a new sign-in. Older access credentials can still expire normally unless their recorded session is revoked.

Live Logs and real-time notifications recheck their session while the stream is open. Revoking the session or losing account access closes the stream. The console requests a fresh ticket when it reconnects. Notifications are routed to the organization that owns each event.

### API Keys

Go to **Settings → System → API Management**. Signed-in administrators can generate a key. Choose a role with the access the integration needs and an expiry. The console defaults to 90 days. Select **Never** only when you intend to manage rotation yourself.

Copy the key while it is displayed and store it in your integration's secrets manager. Send it as `Authorization: Bearer <key>`. The inventory shows the masked prefix, creator, last use, expiry, and status. Last-use timestamps are updated at most once per minute. Administrators and roles granted **Manage API Keys** can list and revoke keys.

To rotate a key, create the replacement, update the integration, verify it works, then revoke the old key. Revocation blocks subsequent requests. If a custom role is removed, its keys lose access. Creating a role with the same name leaves those keys disabled.

### 2FA

Use **Settings → Security → Authentication → Your Account MFA**. Disabling requires a fresh code from your current authenticator. Enabling or disabling MFA ends other sign-ins on your account. Administrators can enable **Require MFA for interactive sign-ins** in the same Authentication section. With the policy on, users must enroll an authenticator and verify it to use the console, APIs, and live streams. Existing sign-ins without MFA proof are sent to enrollment or asked to sign in again. Users can disable their authenticator only when the policy is off. The policy applies to password and SSO accounts. Agent and API-key credentials are managed separately. For Android admin access, enroll through the web console first.

### Custom Roles (admin only)

Go to **Settings → Roles** to define granular custom roles. Each role is a named set of permissions from the full permission set:

`manage_firewall`, `manage_agents`, `manage_detection_rules`, `manage_threat_intel`, `manage_playbooks`, `manage_suppression`, `manage_compliance`, `manage_notifications`, `manage_integrations`, `manage_scheduler`, `manage_incidents`, `manage_quarantine`, `manage_users`, `manage_api_keys`, `manage_correlation_rules`, `export_audit_logs`, `run_scripts`, `approve_soar_actions`, `run_ai_analysis`, `sync_firewall`

Assign custom roles to users from **Settings → Users & RBAC**.

### Invite team members

An administrator opens **Settings → Users & RBAC**, enters the new team member's username and email, chooses a role, and clicks **Create Invitation**. When email delivery succeeds, Settings shows a confirmation. If the server has no SMTP configuration or delivery fails, Settings shows a one-time link and its expiry. Copy the link before dismissing it and share it privately with the intended recipient.

The recipient opens the link, sets a password that meets the organization's policy, and signs in. Links expire after seven days when SMTP is unavailable, or after 24 hours when SMTP is configured. Redeeming a link consumes it.

The directory shows **Invitation pending** until the recipient sets a password or signs in through the organization's SSO. Before demoting, deactivating, or deleting the last active administrator, have a second administrator accept their invitation. Settings and account containment from deception alerts enforce this check. A custom role with `manage_users` can deactivate or delete ordinary users. Changes to administrator accounts require the administrator role.

For invitations issued before the directory tracked pending status, confirm the backup administrator can sign in before changing the current administrator's access. Older invitation and password-reset records used the same fields, so the directory may show an older invite as active. The server requires a prior sign-in or a cleared reset token before it counts such an account as a replacement.
