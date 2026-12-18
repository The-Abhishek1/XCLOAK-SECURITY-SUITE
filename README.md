# XCloak Security Suite

XCloak is an open-source, self-hosted console for endpoint monitoring, log search, and alert investigation. It brings endpoint telemetry, detection results, and related incidents together on infrastructure you operate.

[Explore the read-only demo](https://suite.xcloak.tech/demo) · [Published releases](https://github.com/The-Abhishek1/XCLOAK-SECURITY-SUITE/releases) · [Security policy](SECURITY.md)

![XCloak dashboard with endpoint status and recent alerts](docs/dashboard.png)

## What it does

- Enroll Linux and Windows agents to collect endpoint inventory and telemetry. Available collectors depend on the operating system and agent permissions.
- Review Linux authentication events from distribution log files or the systemd journal, and Windows Security logon and logoff events. Updated agents and servers use delivery receipts to prevent repeat ingestion after an upload response is lost. [Authentication collection and host requirements](docs/agent-deployment.md#what-the-agent-collects)
- Search ingested logs by endpoint, source, and time range. Share metadata searches with viewers and export results from the applied filters. Review related timelines, alerts, and incidents.
- Group related alerts and review the underlying evidence. Analysts can promote a cluster to an incident and follow its member alerts.
- Run detection rules against supported telemetry. Endpoint response and playbooks depend on the agent platform, deployment profile, and permissions. Validate these on a pilot endpoint before enabling them broadly.
- Enroll Android devices for posture and searchable app snapshots. Evaluate enrollment and posture against mobile policies, review missing evidence, manage device access, and recover an existing enrollment from the [mobile device inventory](docs/user-guide.md#mobile-device-management-mdm).

The core evaluation stack uses PostgreSQL and Redis. Kafka and Elasticsearch are separate deployment options. AI analysis requires a configured provider.

## Choose an installation path

| Path | Use it for |
| --- | --- |
| [Read-only demo](https://suite.xcloak.tech/demo) | Explore the interface with sample data. |
| [Local source evaluation](#evaluate-locally) | Build the stack and enroll a test endpoint on a trusted machine. |
| [Dedicated company deployment](docs/deployment-guide.md#production-docker-compose) | Run a released version with your own HTTPS configuration, retention, and backup procedures. |
| [Helm](docs/deployment-guide.md#kubernetes--helm) | Deploy into a Kubernetes environment you operate. |

The versioned self-hosted bundle described in the [bundle operator guide](docs/self-hosted.md) is tested locally. Check the release assets for `xcloak-selfhost-*.tar.gz` before following that guide. The latest verified published release, v0.4.0, uses the existing Docker Compose or Helm paths.

## Evaluate locally

Install Git, Bash, OpenSSL, `flock`, Docker Engine, and the Docker Compose plugin. Clone the repository and run the installer.

```bash
git clone --depth 1 https://github.com/The-Abhishek1/XCLOAK-SECURITY-SUITE.git
cd XCLOAK-SECURITY-SUITE
bash install.sh
```

Run `bash install.sh setup-code` to read your private setup code. Open the local setup page and create the first administrator. Sign in, open **Agents → Add Agent**, and enroll one endpoint. Verify the hostname, heartbeat, and a collector such as process inventory. [Local setup](http://localhost:3000/setup)

```bash
bash install.sh status
bash install.sh logs
bash install.sh stop
bash install.sh start
```

The evaluation installer builds from the current checkout. It keeps service credentials in `.env.quickstart` and the initial setup code in `.quickstart-setup-code`. The dashboard and API bind to loopback by default. A separate endpoint needs a reachable deployment URL.

## Operating boundaries

- Use a dedicated deployment and database for each company. Tenant filters and targeted PostgreSQL row-level security exist, and shared customer isolation remains under review.
- The default Linux bundle enrollment is monitor-only. Windows and Android require separate validation in the intended operating environment. The repository has no macOS or iOS agent.
- Security Policy can require authenticator enrollment and verification for password and SSO sign-ins. See the [console user guide](docs/user-guide.md#setting-up-totp-2fa) for enrollment and recovery.
- Administrators can issue expiring API keys for integrations and revoke them from [API Management](docs/user-guide.md#api-keys).
- Operators can rotate desktop endpoint credentials and check reconnection from Agent Details. [Endpoint credential replacement](docs/agent-deployment.md#replace-a-desktop-agent-credential)
- Agent Details reports scheduled desktop collector failures, overdue runs, and the last successful check separately from the heartbeat. [Scheduled collector health](docs/agent-deployment.md#check-scheduled-collector-health)
- The Network tab lets operators search and page through desktop socket snapshots, with receipt times, socket counts, and process details where available. [Socket snapshot interpretation](docs/agent-deployment.md#inspect-socket-snapshots)
- The Processes tab searches desktop process snapshots and shows command details according to console role. [Process snapshot interpretation](docs/agent-deployment.md#inspect-process-snapshots)
- The Software tab searches installed packages, services, startup programs, drivers, and endpoint scheduled tasks on Linux and Windows. The console shows receipt times and coverage for surveys with multiple sources. [Software inventory and platform coverage](docs/agent-deployment.md#inspect-services-startup-and-drivers)
- Scheduled Tasks runs supported desktop inventory collections on a schedule. Operators can require approval and see the outcomes reported by the exact agent tasks queued for each run. The Reports tab generates scoped JSON evidence for inventories, executions, failures, timed automation, audits, and approvals. [Scheduling inventory collections](docs/user-guide.md#schedule-inventory-collections)
- Framework Compliance records tenant-specific controls, assessment snapshots, and evidence. Operators can review references or download stored evidence files with recorded SHA-256 checksums. Operators can assign remediation tasks, record verification, and track closure. The dashboard summarizes recorded scores for active frameworks. [Framework compliance workflow](docs/user-guide.md#framework-compliance)
- Compliance Dashboard shows active reports and schedules, 24-hour generation outcomes, and retained export size. Quick Exports download current security records within the signed-in tenant. Audit JSON requires export permission. [Compliance reports and exports](docs/user-guide.md#compliance-reports)
- Compliance Report Builder uses tenant telemetry in previews and exports. Operators can select and reorder sections, set the activity period, save reusable templates, and schedule saved reports. [Build and run a report](docs/user-guide.md#compliance-reports)
- Compliance schedules generate security summaries as PDF, CSV, JSON, or text. Operators can make exports available in the console or email them through a configured SMTP relay and review the latest delivery outcome. [Schedule security summaries](docs/user-guide.md#scheduled-reports)
- Executive reports can be downloaded on demand or emailed on a UTC schedule. Executive and Compliance schedules share delivery safeguards and downloadable run artifacts. [Executive PDF schedules](docs/user-guide.md#executive-report)
- The Vulnerabilities tab checks fresh Debian 11–13 dpkg inventory against OSV and shows the last completed check, unavailable coverage, and imported findings. [Debian advisory checks and data sent to OSV](docs/agent-deployment.md#check-debian-package-advisories)
- Linux File Monitoring records scan coverage, compares hashes and ownership with a trusted baseline, and lets authorized operators review specific changes. [File monitoring and baseline review](docs/agent-deployment.md#file-integrity-monitoring)
- Security Status shows supported Linux, Windows, and Android posture checks with measurement times and the latest network isolation request. [Endpoint posture and evidence](docs/agent-deployment.md#check-endpoint-security-status)
- Endpoint Compliance evaluates selected CIS-aligned Linux and Windows controls. It shows the pass rate for verified checks, the coverage of the assessment, and the evidence for each finding. [Endpoint control assessment](docs/user-guide.md#endpoint-control-assessment)
- Endpoint AI Analysis reviews a limited sample of fresh inventory with the configured AI provider. It records coverage, completion, and evidence for analyst review. [Endpoint AI Analysis and data handling](docs/user-guide.md#endpoint-ai-analysis)
- Splunk can receive tenant-scoped alert and high-risk audit events. [HEC and Kafka setup](docs/deployment-guide.md#splunk-audit-forwarding)
- The server stores endpoint bearer-token digests. Already-enrolled agents keep their locally saved credentials when the server upgrades.
- Logs may contain personal information. Set retention and access controls before ingesting company data. A third-party penetration test is pending.
- Before expanding a pilot, test restore on an isolated instance and confirm that an enrolled endpoint can reconnect.

## Documentation

- [Deployment, configuration, and recovery](docs/deployment-guide.md)
- [Versioned self-hosted bundle](docs/self-hosted.md)
- [Agent deployment](docs/agent-deployment.md)
- [Console user guide](docs/user-guide.md)
- [Security reporting and supported versions](SECURITY.md)
- [Changelog](CHANGELOG.md), [roadmap](roadmap.md), and [contributing](CONTRIBUTING.md)

Licensed under [GNU AGPL v3](LICENSE).
