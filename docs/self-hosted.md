# Install XCloak on a company server

Use this guide when the release assets include a versioned self-hosted bundle. For releases without the bundle, follow the published Docker Compose guide. The bundle contains the installer, deployment settings, and immutable image references. The matching release also contains the agent downloads and corresponding source and build scripts. [Docker Compose deployment guide](https://github.com/The-Abhishek1/XCLOAK-SECURITY-SUITE/blob/main/docs/deployment-guide.md#production-docker-compose)

## Prepare the VM

- Use a Linux x86-64 VM with Docker Engine, the Docker Compose plugin, Bash, OpenSSL, curl, and standard Linux utilities including `flock`.
- Start with 4 vCPUs, 8 GiB of RAM, and at least 40 GiB of disk for a small pilot. Measure ingest and storage growth before increasing retention or rolling out broadly.
- Create a DNS record such as `xcloak.example.com` pointing at the VM. Allow inbound TCP 80 and 443 for obtaining and renewing a public HTTPS certificate. Allow the VM to reach the registries listed in `release.env`. Distribute the HTTPS URL to the endpoint network and to administrators.
- Create the destination directory for the administrator who will run the installer. The default is `/opt/xcloak`. The installer creates it with mode 700 when the user has permissions. An administrator with Docker access can instead choose a dedicated directory through `XCLOAK_STATE_DIR`.

## Install and create your administrator

Download the release archive and its `.sha256` file into the same directory. Substitute your release version in the example below.

```bash
sha256sum -c xcloak-selfhost-vX.Y.Z.tar.gz.sha256
tar -xzf xcloak-selfhost-vX.Y.Z.tar.gz
cd xcloak-selfhost-vX.Y.Z
sudo ./xcloak-setup install --host xcloak.example.com
sudo ./xcloak-setup setup-code
```

Open the setup URL printed by the installer. Enter the setup code, your organization name, and your administrator details. Sign in and follow Agent Onboarding. XCloak records setup completion in the database. The setup code stays invalid for account creation even if the original administrator account is later removed. Add team members from the authenticated administration screens.

Use `./xcloak-setup status` to check service health and `./xcloak-setup logs backend gateway` to inspect startup errors. `start` and `stop` keep the existing database and credentials.

This bundle installs one company per server. PostgreSQL and Redis run on a private Docker network. The backend connects as the database owner so its schema migrations and table initialization can run.

### Local trial or private network

This example uses an isolated Compose project and loopback ports. Remote endpoints require a hostname and bind address they can reach.

```bash
export XCLOAK_STATE_DIR="$PWD/xcloak-state"
./xcloak-setup install --host localhost --tls internal --bind 127.0.0.1 \
  --http-port 18080 --https-port 18443 --project xcloak-trial
./xcloak-setup ca-cert > xcloak-ca.crt
./xcloak-setup setup-code
```

Import `xcloak-ca.crt` into the browser and endpoint trust stores through your IT process. The Linux installer also accepts `--ca xcloak-ca.crt`. Open `https://localhost:18443/setup` on the same machine. Preserve the gateway certificate data if you want endpoints to continue trusting the same private CA after a recovery.

## Enroll endpoints

Open **Agents → Add Agent** and generate a fresh desktop token for each endpoint. Tokens expire after 24 hours.

- On **Linux**, download `xcloak-agent-install` from the matching release. Run `sudo bash xcloak-agent-install` and enter your HTTPS URL and token when prompted. Use `--server https://xcloak.example.com` and a token passed through standard input for scripted deployment. The installer uses OpenSSL 3 to verify the downloaded binary against the release's Ed25519 public key. It creates a systemd service and checks the server can authenticate the enrolled agent. The service runs in monitor-only mode as an unprivileged user. Some privileged log and kernel collectors require a separate deployment configuration.
- On **Windows**, download `xcloak-agent-windows-amd64.exe` and follow the PowerShell and `.env` instructions in Agent Onboarding. The release includes a detached signature. This procedure runs the agent in the foreground.
- On **Android**, install the signed `app-release.apk`, then enter the server URL and a token issued by the **Mobile** tab of Agent Onboarding. Desktop and mobile generate separate tokens.

Select **Check Now** in Agent Onboarding to see the registered endpoint. Desktop onboarding shows whether the server received a heartbeat and process inventory. For Linux service diagnostics, run `sudo journalctl -u xcloak-agent -n 50`.

With updated server and desktop releases, open **Agents → Performance → Scheduled collectors** on a pilot endpoint. Check that completed collectors show an interval and a last successful run. Investigate failed or overdue collectors even when the endpoint heartbeat is current. After recovering a deployment, wait for the pilot's next heartbeat before using the restored health snapshot. [Collector health and failure states](agent-deployment.md#check-scheduled-collector-health)

Open **Agents → Processes**, run **Collect Processes**, and search for a known PID after the task completes. Check the snapshot timestamp and confirm an analyst can expand the process details. Check that viewers can see process metadata using the same endpoint. After recovery, wait for a fresh collection before using restored process inventory as current evidence. [Process snapshot interpretation](agent-deployment.md#inspect-process-snapshots)

For a pilot desktop, use **Agents → Software → Collect Packages** and search for a known installed package. Check its version and source, then open **Collection sources** and review any partial results. Apply the server upgrade before updating the agents. After restoring a backup, use a new survey to check which source rows were refreshed. [Package inventory and partial results](agent-deployment.md#inspect-installed-packages)

For service, startup, and driver inventory, upgrade the server and dashboard before deploying the matching desktop agent. From **Agents → Software**, run each collection on a pilot endpoint and compare the receipt, source status, and a known record against the host. After restoring a backup, refresh all three inventories and review the new per-source startup results before relying on recovered rows. [Software inventory scope and freshness](agent-deployment.md#inspect-services-startup-and-drivers)

For endpoint scheduled-task inventory, upgrade the API and dashboard before deploying the matching desktop agent. Open **Agents → Software → Endpoint Scheduled Tasks** on a pilot and collect a new survey. Confirm that a known job appears with its schedule metadata and that each source shows its read status. After restoring a backup, recollect so operators can distinguish recovered rows from new observations. [Endpoint scheduled-task collection](agent-deployment.md#inspect-endpoint-scheduled-tasks)

Upgrade all API replicas together for the Scheduled Tasks dispatch change. The database migration preserves existing schedules and history. In staging, create an inventory schedule with approval enabled and verify that the due run requests approval before any agent task is queued. After restoring a backup, review overdue schedules and pending approvals on the isolated recovery instance before reconnecting endpoints. If a scheduler section reports an unavailable response, check the API logs and confirm that the scheduler tables and application role grants were restored. Generate a scheduler report on the recovery instance to verify the selected period and compare its totals with known restored executions. Reports use the restored scheduler database, and new scheduler history uses UTC defaults. If an older installation used a different database timezone, compare historical report dates with the original records. [Scheduling inventory collections](user-guide.md#schedule-inventory-collections)

Open **Agents → Network** and choose **Collect Connections** on a pilot desktop. After the task succeeds, check the snapshot receipt time, socket count, and search for a known local port. Upgrade the API and dashboard together to enable search across the full snapshot. After restoring a backup, wait for a new successful collection before using the restored socket inventory as current evidence. [Socket snapshot interpretation](agent-deployment.md#inspect-socket-snapshots)

To verify authentication collection, generate a test sign-in on a pilot desktop. Open **Agents → User Activity**, select **Collect Auth Logs**, and check the task result. Confirm the event appears in Login History and Log Search. The agent service account needs access to the operating system's authentication records. [Supported sources and permissions](agent-deployment.md#what-the-agent-collects)

For Linux hosts that keep authentication records in the systemd journal, upgrade the server first. Run the matching release's `sudo bash xcloak-agent-install --auth-log-source journal`. The installer remembers that choice on later upgrades and grants journal read access through the `systemd-journal` group. In Log Search, use `log_source:journal.auth` while checking the pilot event. To remove the bundled service's journal group grant, rerun the installer with `--auth-log-source file` or `--auth-log-source auto`.

For an installed Linux or macOS endpoint, use `sudo bash xcloak-agent-install --replace-token AGENT_ID` (Linux) or `sudo bash xcloak-agent-install-macos.sh --replace-token AGENT_ID` (macOS) after rotating in Agent Details. The helper prompts for the replacement and restarts the service after validation. Check for a fresh heartbeat. [Standalone Linux, Windows, and macOS instructions](agent-deployment.md#replace-a-desktop-agent-credential)

For a Security Status pilot, upgrade the API and dashboard first. Install the matching desktop agent, then compare its measurements with the endpoint's settings. After an isolated restore, wait for a fresh check-in and new security measurements before relying on restored posture. [Endpoint posture and evidence](agent-deployment.md#check-endpoint-security-status)

For endpoint Compliance, upgrade the API and dashboard and install the matching desktop agent. Run an assessment after the pilot has sent current evidence. Check the verified coverage alongside the pass rate. After recovery, run the assessment again after fresh endpoint inventory and policy measurements arrive. [Endpoint control verification](agent-deployment.md#verify-endpoint-control-evidence)

## Configure endpoint AI analysis

In the state directory, edit the protected `settings.env` file. For Ollama, set `XCLOAK_AI_PROVIDER=ollama`, `XCLOAK_OLLAMA_URL` to the provider URL reachable from the API container, and `XCLOAK_OLLAMA_MODEL` to the installed model. For Anthropic, set `XCLOAK_AI_PROVIDER=anthropic`, `XCLOAK_ANTHROPIC_API_KEY`, and optionally `XCLOAK_ANTHROPIC_MODEL`.

Run `sudo ./xcloak-setup start` from the extracted bundle to apply the settings. Then verify **Agents → [pilot endpoint] → AI Analysis → Run AI Assessment**. Backups of the state directory include the provider settings and any configured API key. [Model requirements and verification](deployment-guide.md#ai)

## Configure scheduled report delivery

The download portal works without email configuration. For email, use the approved SMTP relay. In the installation's protected `settings.env`, set `XCLOAK_SMTP_HOST`, `XCLOAK_SMTP_PORT`, and `XCLOAK_SMTP_FROM`. Set `XCLOAK_SMTP_USER` and `XCLOAK_SMTP_PASS` if the relay requires credentials. Leave `XCLOAK_SMTP_TLS=true` for STARTTLS on port 587 or implicit TLS on 465. Source-based Compose installations use the matching `SMTP_*` variables in `.env`. A tenant override saved through `PUT /api/settings/smtp` takes precedence over the server defaults. The server uses the default relay for an active tenant whose override has an empty host. A failed tenant settings lookup stops the send.

Upgrade the API and dashboard together for Report Builder. Preview a report with two sections in a chosen order, then compare a library export and a scheduled portal export with the preview. After restore, compare a newly generated export with the saved definition and confirm older exports are still downloadable. [Report layout and activity periods](user-guide.md#compliance-reports)

Framework Compliance evidence files are stored in PostgreSQL. On an isolated recovery instance, open **Framework & Compliance → Evidence**, download a known file, and compare its SHA-256 checksum with the original. On Linux, run `sha256sum downloaded-file` and compare the digest with the evidence details. Review access using an account in the appropriate tenant. Older filename-only records appear as references. [Framework evidence workflow](user-guide.md#framework-compliance)

Upgrade all API replicas and the dashboard together for the Framework Compliance remediation workflow. After restoring a database, verify that a known task shows its saved status, reviewer, and audit history. Compare the open task count with the Executive and SOC Metrics views while signed in to the same tenant. Check the same Framework Compliance notification with two accounts in that tenant to confirm that each account retained its read state. [Remediation workflow](user-guide.md#framework-compliance)

Upgrade all API replicas before enabling email. The first database migration pauses existing active email schedules and schedules with unsupported delivery types or formats. Review recipients and formats before resuming. For a pilot, create a one-time portal report and then a one-time email report to an approved test mailbox. Check the report contents, the status in **Compliance → Scheduled**, the SMTP relay log, and the delivered attachment. [Schedule security summaries](user-guide.md#scheduled-reports)

For the Executive scheduler upgrade, stop older API replicas before starting the upgraded API. Previously configured Executive schedules appear under **Executive → Reports** with their existing IDs, expressions, recipients, and last recorded send time. The migration pauses them and disables the old worker's rows. Review UTC timing and the tenant SMTP override before resuming. In staging, compare a scheduled attachment with **Download Run PDF** and confirm that two API replicas claim only one delivery for the occurrence. [Executive PDF schedules](user-guide.md#executive-report)

Upgrade all API replicas and the dashboard before verifying personal read status in **Compliance → Notifications**. Older API replicas still record tenant-wide acknowledgements. After the upgrade, sign in as two users in the same tenant and verify that one user's acknowledgement leaves the other user's unread count intact.

## Back up, upgrade, and recover

```bash
sudo ./xcloak-setup backup
sudo ./xcloak-setup status
```

Backups appear under `/opt/xcloak/backups`, or under your chosen state directory. They contain a PostgreSQL archive, deployment secrets, HTTPS certificate state, and integrity checksums. Copy the whole backup directory to restricted off-VM storage.

Verify and extract the new release, then run `sudo ./xcloak-setup upgrade` from that release directory. Use the same state directory. The installer takes a backup before selecting the new image digests. Watch `status` and `logs` while checking the dashboard and a pilot endpoint. If recovery is required, use the backup with the stored release images and credentials on a separate VM to recover the pre-upgrade state.

After upgrading to a release that links refresh credentials to individual sign-ins, users with older credentials may need to sign in again. Check that a test sign-in appears in **Settings → Security → Authentication → Active Sessions** and disappears after revocation.

After upgrading to a release with MFA recovery codes, users who already enrolled an authenticator can generate codes under **Settings → Security → Authentication → Your Account MFA**. They need a current authenticator code to do so. Include this step in the upgrade notice so users can save codes before replacing or losing their device.

After upgrading, an enabled **Require MFA for interactive sign-ins** policy takes effect automatically. Check its value under **Settings → Security → Authentication**, especially if you used the old General Organization field. Enrolled users may need to sign in again with a current code. Users without an authenticator are sent to enrollment before they can open the console. Verify password and SSO sign-in in staging before rolling out the change.

Upgrade all API replicas before generating keys for custom roles. After upgrading to a release that binds keys to custom role records, check **Settings → System → API Management** for keys marked **Role removed**. Issue replacements using a current role. If an automation job generates its own keys, move issuance to a signed-in administrator. Integrations can continue using active keys for regular API requests.

For deployments using Splunk, upgrade all API and audit-consumer replicas before resuming audit forwarding. Confirm the saved HEC URL uses HTTPS, then verify HEC acceptance and a regular audit delivery. [Splunk audit forwarding](deployment-guide.md#splunk-audit-forwarding)

If recovering to an API release that predates journal authentication receipts, keep journal-enabled agents pointed at a compatible API. On pilots with readable authentication files, file collection remains available as a temporary fallback. The endpoint keeps its last acknowledged journal cursor. Events acknowledged after the restored database backup can be missing from the recovered server because the agent resumes from its local cursor. Review the pilot's Login History and Log Search after reconnection.

For the release that switches endpoint credentials to digests, take a backup with the previous release and schedule a maintenance window. The migration rewrites the agent credential column and index. Stop older backend instances before migration and start only updated backends afterward. Verify an existing desktop and mobile endpoint can check in with the credentials already on the device.

To roll back, restore the pre-upgrade backup and matching backend release on an isolated instance. The digest migration has no in-place downgrade. Re-enroll endpoints that received new credentials after the backup was taken. Keep earlier database backups protected because they can still contain plaintext endpoint tokens.

For the Android enrollment lifecycle update, upgrade all API replicas together. The migration revokes credentials from previously unenrolled Android records and cancels outstanding commands for blocked and unenrolled devices. On a staging Android endpoint, verify that **Block access** pauses check-ins, **Unblock access** resumes with the same credential, and **Unenroll** requires a recovery grant for the existing device record. To roll back, restore a matching release and backup on the recovery VM. A pre-upgrade backup predates later access changes. Reapply those changes before reconnecting endpoints.

The mobile posture migration allows an observation to be unavailable. During rollout, upgrade the server and update the pilot Android app. In **MDM → Compliance**, verify that an applicable policy displays the reported OS version, secure screen lock, and encryption. Verify that missing evidence and stale posture appear as **Unknown**. A recovery release from before this migration cannot distinguish all missing observations from reported false values. Use the matching release with its tested backup on the recovery VM.

For the Android identity and grant-digest update, back up the database, stop older API replicas, and upgrade the server before distributing the new Android APK. Previously issued mobile grants retain their expiry and use limits. Existing Android agents can continue checking in. New enrollment and recovery require the updated app. Rehearse the upgrade with two Android devices on the same build and verify that each has a separate record. Upgrade an enrolled pilot device and verify that its next check-in preserves its record. Then test recovery from that record.

The grant-digest migration has no in-place downgrade. Restore a pre-upgrade backup with its matching API release in isolation to roll back. That backup can contain plaintext mobile grants and can predate later revocations or recoveries. Protect it and reconcile those access changes before reconnecting devices.

The saved log-search visibility update makes existing saved queries analyst-only. Upgrade the API and dashboard together. In staging, sign in as a viewer, run a shared metadata search, and check that its export contains only permitted fields. If recovering to an older release, keep the restore isolated while reviewing viewer access to saved query definitions and schedule results.

For Debian package advisory checks, upgrade the API and dashboard before installing the updated desktop agent. Collect fresh dpkg inventory from a Debian 11, 12, or 13 pilot endpoint and verify the **Vulnerabilities** tab. If policy allows the check, confirm that the server can reach `api.osv.dev` over HTTPS. After restoring a backup, refresh inventory and rerun the check before using restored advisory findings as current evidence. [Debian advisory verification](agent-deployment.md#check-debian-package-advisories)

For File Monitoring, upgrade the API and dashboard together, then deploy the matching Linux agent. Run a scan and confirm that the reported coverage and recorded changes match the pilot endpoint. After an isolated restore, review the restored trusted baseline, run a fresh scan, and reconcile any differences before accepting changes. Historical changes from earlier releases gain reviewable observations if a new scan confirms them. [File monitoring verification](agent-deployment.md#file-integrity-monitoring)

For Endpoint AI Analysis, deploy the matching API and dashboard. After an isolated restore, verify the most recent saved assessment, reapply the approved AI provider settings, and run a new assessment using fresh pilot inventory. [Provider setup and pilot verification](deployment-guide.md#ai)

On the recovery VM, make the recorded hostname and ports available, then restore into an empty state directory. The Compose project must be unused. Keep the recovery VM isolated from production endpoints until you intend to switch them.

```bash
sudo ./xcloak-setup restore /secure/path/to/backup-directory
```

After recovery, sign in with the original administrator. Check the enrolled endpoints and confirm an agent can authenticate before directing production DNS or traffic at the recovered VM.

Current release bundles start recovered instances with `XCLOAK_REPORT_DELIVERY_ENABLED=false` in `settings.env`. The hold covers both Compliance and Executive schedules. Existing exports remain downloadable. Before enabling the worker, reconcile restored schedules and runs against the original relay logs. A backup may predate emails accepted by the relay. Use **Skip overdue run** in **Executive → Reports** or **Compliance → Scheduled** to advance a recurring schedule without a catch-up delivery. Skipping a one-time Compliance schedule closes it. Set `XCLOAK_REPORT_DELIVERY_ENABLED=true` and run `sudo ./xcloak-setup start` when the recovered server is ready to deliver. For source Compose, set `RPE_REPORT_DELIVERY_ENABLED=false` before starting the recovery API. Helm exposes the same hold in the backend values. When restoring an older release without the hold, keep SMTP egress blocked until its schedules have been reviewed. [Helm recovery hold](deployment-guide.md#hold-scheduled-reports-during-helm-recovery)

If restore stops before the database and certificate imports finish, use `xcloak-setup logs` to inspect the recovery attempt. Retry with the original backup, a fresh state directory, and an unused Compose project.
