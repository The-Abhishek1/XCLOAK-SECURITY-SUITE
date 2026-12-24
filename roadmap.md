# XCloak Roadmap

**[xcloak.tech](https://xcloak.tech)** · [docs.xcloak.tech](https://docs.xcloak.tech) · [blog.xcloak.tech](https://blog.xcloak.tech)

This is a living document. Items are not promises — they represent current priorities and intentions. As a solo-maintained project, timelines shift.

---

## Status Legend

| Symbol | Meaning |
|--------|---------|
| ✅ | Done — shipped in current release |
| 🔄 | In progress |
| 📋 | Planned — next milestone |
| 💡 | Idea — not yet committed |

---

## Shipped

Items below are taken from [CHANGELOG.md](CHANGELOG.md) and tagged releases. Anything not listed in those sources is omitted rather than guessed.

**v1.2.0 — December 2026**
✅ First-run onboarding tour and Getting Started checklist
✅ Production starter packs, including 102 seeded Sigma rules
✅ 56-page `?` help menu and offline `xcloak-setup reset-password` CLI
✅ SMTP From-header fix and Xcloak branding cleanup

**v1.1.1 — December 2026**
✅ Native Windows ARM64 agent
✅ Live Windows and macOS installer E2E CI

**v1.1.0 — December 2026**
✅ Native macOS desktop agent and signed macOS/Windows installers
✅ Guided multi-OS onboarding wizard
✅ iOS identity groundwork; App Store release remains unsupported

**v1.0.3 — December 2026**
✅ Ubuntu OSV scanning, pure-Go YARA fallback, Android camera QR enrollment
✅ Day-1 tenant seeding and live MDM fleet sync

**v1.0.2 — December 2026**
✅ Enterprise console redesign, one-command upgrades, encrypted offsite backups

**v1.0.0 / v1.0.1 — December 2026**
✅ Offline Ed25519 commercial licensing and Helm chart packaging
✅ Self-hosted installer and signed Android release builds

**v0.4.0 — August 2026**
✅ 4 GitHub Actions workflows fixed (a job-level `if:` bug that broke every push and every prior release; missing test services; CI scoped to the right test suite)
✅ Helm chart published to GitHub Pages — `helm repo add xcloak https://the-abhishek1.github.io/XCLOAK-SECURITY-SUITE`
✅ GitHub Release binaries — Linux/Windows agent binaries + Android APK attached to the release tag
✅ Mobile enrollment token generation wired into the Deploy Agent UI (API existed, no page ever called it)
✅ Real IPv6 connection decoding in the desktop agent (was a raw-hex stub)
✅ `golang.org/x/text` CVE fix (GO-2026-5970)
✅ Independent technical audit published ([docs/TECHNICAL_AUDIT_2026-08-08.md](docs/TECHNICAL_AUDIT_2026-08-08.md))

**v0.3.0 / v0.3.1 — July 2026**
✅ Enterprise Firewall — direction-aware rules, port ranges, 12 built-in templates, CIDR conflict detection, atomic agent sync
✅ Deep Packet Inspection — DGA scoring, TLS anomaly detection, HTTP inspection, protocol anomaly detection (4 new detector services)
✅ CI stabilized across 5 workflows; `xcloak-agent` Docker image published to GHCR

**v0.2.0 — July 2026**
✅ Backend security hardening (Phases 4–6)
✅ Go agent enterprise upgrade — 15 collectors, slog, connection enrichment
✅ Mobile agent enterprise upgrade — enriched posture, retry backoff, and agent-polled command reporting
✅ Kafka event bus wired end-to-end (7 consumer groups)
✅ FIM + YARA auto-quarantine with approval queue
✅ Splunk HEC real-time streaming
✅ Atomic rate limiter (TOCTOU closed)
✅ httpOnly cookie auth + refresh token rotation
✅ Exponential retry on all webhook deliveries

See [CHANGELOG.md](CHANGELOG.md) for full per-release detail.

---

## Next

The product has already shipped v1.0.0 through v1.2.0. The checklist below is retained from the 2026-12-16 pilot notes; it is **not** a new v0.5.0 plan. Remaining items stay marked with their original status. Unverified pilot evidence is still required where the notes say so.

### Company pilot release checks

#### Local verification on 2026-12-16

| Gate | Verified locally | Pilot evidence still required |
| --- | --- | --- |
| Packaged release | The `v0.0.5-local` archive checksum and both local signatures matched. Installer fixtures covered install, backup, upgrade, restore, and the delivery hold. A disposable PostgreSQL database restored with 13 endpoint credential records, 124 stored log rows, and eight delivery records. The restored credential lookup worked under `xcloak_app`, and unscoped reads remained blocked. | Install the company release by image digest in a clean Linux VM. Enroll an endpoint, find its telemetry, upgrade, and recover into an isolated VM. Verify the same live endpoint reconnects over HTTPS. |
| Endpoints | Native Linux collector tests, Windows amd64 test compilation, and 12 Flutter payload tests passed. Backend fixtures covered USB policy state, Live Response approvals, and Android enrollment and compliance. A physical realme RMX3998 running Android 16 enrolled through USB and sent repeated posture check-ins to the laptop Quickstart. | Check the actual Windows service account and removable-disk policy with disposable media. Verify Android against the packaged HTTPS deployment and execute approved Live Response on a staging endpoint. |
| Integrations | PostgreSQL and Redis fixtures exercised MFA with a test identity provider. Local SMTP checked concurrent report claims and matching attachments. AI, OSV, and Splunk fixtures checked tenant scoping and provider responses. A fixed public Debian sample also received a live OSV response. | Verify the approved SMTP relay, identity provider, AI model, OSV egress, and Splunk/Kafka setup. Run one report occurrence against two deployed API replicas. |
| Console and security | All 55 subtests in the operator workflow suite passed, including Executive and Compliance delivery. PostgreSQL policies now cover tenant SMTP settings, email rules, case tasks, case notes, and case timeline rows. The restricted-role checks exercised missing tenant context and cross-tenant writes. | Finish the remaining console workflow review, verify the effective database role on the packaged deployment, and obtain independent penetration-test findings and retest evidence. [Audit scope](docs/security-audit-prep.md#evidence-to-collect-before-audit) |


- Quickstart preserves local credentials across restarts. Installer regression checks and Compose validation cover the current configuration.
- Quickstart and full Compose require a private code to create the first administrator. Setup completion is recorded in the database and survives account removal.
- Team invitations expose a one-time setup link when SMTP is unavailable. Settings and deception containment protect the last active administrator and exclude pending invitations from the replacement check.
- Account changes and individual sign-in revocation invalidate HTTP access and refresh credentials and close Live Logs and notification streams. Settings keeps the same sign-in record across refreshes. Real-time notifications are scoped to the event's tenant. Verify invitation delivery through the pilot organization's relay.
- Password sign-in uses one-time authenticator codes. Saved recovery codes can replace a lost authenticator after password verification. Completing replacement invalidates old codes and sign-ins. Organization MFA is enforced on console APIs and live streams for password and SSO sign-ins. Validate the exchange against a pilot identity provider and add configurable recovery-event delivery.
- API key inventory shows expiry, recent use, revocation, and removed roles. Keys stop authenticating when the organization is disabled or the assigned custom role is removed. Check key rotation with a pilot integration.
- Full-stack deployment binds management ports to loopback and requires explicit demo seeding. The release bundle checks backup integrity and stops incomplete restores from starting.
- Run a clean Linux VM rehearsal with the exact release bundle. Verify administrator setup, endpoint heartbeat and searchable telemetry, an upgrade, and an isolated restore with the same endpoint reconnecting.
- Record the tested Linux versions, release artifact digests, operator support scope, and memory use for the pilot. Publish after the rehearsal passes.
- Verify Windows Security log collection on a native Windows host. Fixture tests cover rejected uploads, repeated polls, and recovery after a log clear. Linux file fixtures cover partial lines, rename rotation, truncation, oversized lines, and upload retries. Native systemd journal files exercise authentication filters, cursor retention after a failed acknowledgment, and replacement when the checkpointed entry is gone. Verify the journal option in the signed installer on a clean Linux VM with a real service account.
- Agent Details reports scheduled collector results independently of connectivity. Desktop fixtures verify upload rejection, recovery, and heartbeat reporting. The PostgreSQL workflow verifies migration-backed persistence, tenant scope, overdue and stale states, and legacy heartbeat compatibility. Rehearse an actual collector failure on pilot Linux and Windows endpoints during a release upgrade.
- Verify socket snapshots on a Windows pilot service account. Linux loopback and parser fixtures cover listening sockets, empty tables, and partial read failures. PostgreSQL verifies tenant scope, receipt freshness, atomic replacement, and search beyond the first result page. The dashboard keeps the search term when a replacement invalidates paging.
- Verify process collection on a Windows pilot service account. Linux fixtures and a native process listing cover preservation of the first process and rejection of partial output. Windows parser fixtures cover CIM, UTF-16 WMIC output, and quoted commands. PostgreSQL checks process paging, stale snapshots, and viewer field masking.
- Validate CIM service, logon startup, and driver collection on native Windows with the pilot's deployed service account. Compare the inventory with local Windows records and verify the behavior when a source is unavailable.
- Rehearse endpoint scheduled-task collection with the packaged Linux service account and on native Windows. Compare visible scheduled entries and trigger types against Task Scheduler, and verify partial coverage when the service account lacks access. Systemd timer inventory remains outside current cron coverage.
- Compliance Dashboard distinguishes database failures from empty results and displays 24-hour outcomes, retained export sizes, and active schedules. PostgreSQL verified tenant scoping, UTC schedule instants, export headers and permissions, and a failed database read. Chromium verified retry, stale data, and all four Quick Export downloads against API fixtures.
- Framework Compliance supports creating tenant controls, recording review statuses, and saving an assessment with its score, audit event, and notification in one transaction. PostgreSQL verified the permissions, tenant scope, and rollback on audit-write failure. Chromium verified the control form, duplicate feedback, assessment history, and viewer restrictions.
- Framework Controls searches and filters the full tenant catalog with paginated results. PostgreSQL verified lookup beyond 500 records, legacy duplicate IDs, tenant scope, and preservation of the saved reviewer after a notes edit. Chromium verified paging, filters, review actions, and Evidence suggestions from the selected framework.
- Framework evidence stores uploaded files with SHA-256 checksums and retains older references. Control and gap counts use unexpired linked records. PostgreSQL tested tenant restrictions, file integrity, permissions, paging, and rollback. A disposable database restore preserved file bytes, checksum, and tenant access. Chromium tested upload, download, review, and deletion. Rehearse file downloads after restoring the packaged company release.
- Framework remediation validates the linked control, enforces the task lifecycle, and records the authenticated reviewer. PostgreSQL verified tenant permissions, stale edits, pagination, audit rollback, and shared task totals. A disposable restore retained reviewer, status, and timestamps. Verify the task lifecycle again in the packaged pilot.
- Framework notifications keep per-account read status and paginate history. PostgreSQL verified tenant and account isolation, exact acknowledgements, and failure responses. Chromium verified inbox actions and the unread count with API fixtures. A disposable database restore and migration reapply retained read receipts. Verify the inbox after restoring the packaged pilot.
- Review Framework Compliance Audit Trail history and error handling. The current console displays up to 100 events and a failed query can appear as an empty audit trail.
- Desktop enrollment returns a conflict when an install grant targets a machine ID owned by a different tenant. The restricted-role integration test verifies that the conflicting grant stays unused, the enrolled credential stays valid, and an authorized same-tenant replacement retains the endpoint ID.
- Updated Go builds and release images to Go 1.26.12 and patched the dependency versions reported by the Go vulnerability database. The Linux symbol scans reported zero reachable findings for the backend and desktop agent. Cross-builds produced an AArch64 Linux agent and an x86-64 Windows agent. Verify the rebuilt images and signed binaries during the next packaged-release rehearsal.
- Rehearse Compliance and Executive report delivery with the pilot SMTP relay and two deployed API replicas. Verify recipient review after upgrade, attachment equality with the portal export, the held worker after restore, and relay log lookup by message ID. PostgreSQL and a loopback SMTP fixture cover concurrent claims, tenant isolation, the recovery hold, and recovery from recorded delivery evidence. Helm exposes the hold in the API pod template. Both consoles show delivery evidence and support an audited skip of an overdue run. Compliance retains delivery attempts, including runs without exports, and notifies operators of each recorded outcome. Review imported schedules before enabling delivery in a pilot.
- Rehearse an XCloak automation-scheduler upgrade with two running API replicas and enrolled pilot endpoints. Verify inherited schedule timing, pending approvals, agent task results, and an isolated restore. PostgreSQL tests cover the atomic claim, task linkage, and rollback on a failed execution write. Verify direct navigation on the production dashboard build. Direct browser visits passed with a precompiled development route, including independent tab loading and recovery from failed responses. Compare a scheduler JSON report from the recovered instance with the original execution and approval records for the same UTC period.
- Validate the Windows Uninstall and AppX collectors under the pilot service account. Linux tests check native dpkg reads and exclusion of residual configuration. PostgreSQL verifies source provenance, architecture search, and preservation of prior rows after a source failure.

- Verify Debian 11–13 dpkg advisory coverage on a pilot that allows OSV egress. The PostgreSQL fixture covers release-specific source version matching, preservation of imported results, patch status, and retries during provider failure or inventory replacement.

- Rehearse Linux file integrity scanning under the deployed service account. PostgreSQL tests cover verified deletion scope, group-only changes, retry deduplication, review permissions, and rejection of stale acceptance.

- Verify Endpoint AI Analysis against the pilot organization’s configured model and approved egress. Loopback provider and PostgreSQL tests cover evidence minimization, tenant scope, concurrent requests, and run history after provider errors.

- Verify Security Status under the bundled Linux service account and a native Windows pilot account. Linux fixtures cover readable and missing evidence. PostgreSQL covers stale evidence, unknown states, and separation of isolation requests from network status. Confirm Windows Firewall, BitLocker, Defender, Secure Boot, and TPM values against local settings.

- Rehearse the endpoint control assessment on native Windows with the company’s service account and effective local/domain policy. Linux fixtures and database tests verify evidence scope, unknown states, calculated coverage, and atomic replacement.

### High Priority

✅ **Endpoint credential storage** — bearer tokens are stored as digests, existing endpoints keep their credentials, and desktop and Android re-enrollment issue replacements. Verify a release upgrade with physical pilot endpoints.
✅ **Audit forwarding tenant scope** — high-risk actions carry tenant identity, unscoped messages stay local, and the Splunk settings page reports HEC acceptance. Verify against a pilot organization’s Kafka and Splunk deployment.
📋 **Row-Level Security rollout** — expand database-level coverage and verify it under the deployed database role. Use dedicated instances and databases for company pilots. [Technical audit](docs/TECHNICAL_AUDIT_2026-08-08.md)
✅ **Android device identity and recovery** — per-device identity, authenticated migration of legacy records, and one-time grants for recovery. The server stores mobile grant digests. Verify the upgrade with two physical devices on the same Android build and reconcile any previously shared history.

✅ **Log search permissions and pagination** — explicit viewer sharing, analyst-only schedules, and an applied receipt boundary for paging and exports. Mobile operators can open and page through saved searches.

✅ **Mobile compliance evaluation** — active policies and per-rule evidence from live agent posture, with Unknown for missing or stale observations. The Android foreground service delivered live check-ins over USB on a physical test device. Verify it on pilot devices over HTTPS.

✅ **Android enrollment lifecycle** — live device inventory, reversible access blocking, permanent credential revocation on unenrollment, and consistent command history. A physical Android device verified initial enrollment and check-ins. Verify physical recovery and upgrades during the pilot.

🔄 **Android app inventory** — the agent submits one acknowledged app snapshot per scan. Operators with fleet management access can request an on-demand snapshot and check the result in command history. The device list shows snapshot receipt time and flags overdue snapshots for enrolled devices. Details show the package list, the last reported app count, and installer attribution where Android provides it. Collection failures preserve the previous snapshot. PostgreSQL and Flutter fixtures cover permission checks, delivery, receipt handling, tenant scope, rejected counts, and installer data. Verify a physical package upload through the packaged deployment.

🔄 **Extended device inventory** — PostgreSQL fixtures verify that stored devices, application records, and timeline entries appear for the right tenant even when optional telemetry is missing. A Chromium component test verified search, error recovery, and the detail drawer's timeline and apps.

🔄 **Extended compliance** — recorded device statuses and observed control coverage are displayed separately. Fixtures verified that missing telemetry remains unknown, enabled minimum OS rules apply across their configured platforms, and orphaned app records do not create device violations. Chromium verified configured policy labels and retry states. Verify against a packaged pilot deployment.

🔄 **Extended applications** — search and status filters apply before pagination, and the tab shows the latest recorded installation instead of implying a live sighting. PostgreSQL fixtures verified tenant scoping, nullable metadata, duplicate-installation handling, and storage errors. Verify the workflow against a packaged pilot deployment.

🔄 **Extended fleet reporting** — the dashboard shows unknown compliance and recorded risk coverage. Analytics counts the enrollment dates of current inventory records by month, and app rankings count distinct devices still in the inventory. PostgreSQL fixtures verified the totals, tenant scope, and missing data. Verify both tabs against the packaged pilot.

🔄 **Extended threat triage** — accepted Android posture check-ins can generate a root-indicator finding. Repeated positives preserve the existing episode, and investigation and resolution remain operator actions. Findings and audit records are covered by database tenant policies. Android app scan uploads still provide aggregate counts. Verify the full workflow in the packaged pilot.

🔄 **Mobile posture refresh** — operators can request a posture check-in from an enrolled Android device and track acknowledgement in the live command history. Android posture and inventory refreshes can be redelivered up to three times in total. Operators can cancel an active refresh with an audit record. PostgreSQL row-level security restricts command records to the tenant that owns the device. Extended MDM action history is read-only. Verify refresh and cancellation on a physical Android agent using the packaged HTTPS deployment.

✅ **Endpoint credential rotation** — confirmation and one-time token display in Agent Details, tenant audit, and heartbeat verification after replacement. Native Windows and Android runtime validation remain open.
📋 **PII masking** — configurable field-level masking on log ingest for email/IP/username fields
📋 **Alert suppression tuning** — false-positive rate tracking per rule + one-click suppress from alert
📋 **OpenAPI spec + generated TypeScript client** — closes the field-mismatch bug class found repeatedly during live testing (payload key mismatches, dead-code API endpoints with no caller)

### Medium Priority

📋 **Repository-layer test coverage** — currently 5% (3 of 56 files), vs. 18% for services/ — this is the layer where a missing `tenant_id` clause would land
📋 **gosec HIGH-severity findings promoted to a blocking CI gate** — currently advisory (`continue-on-error: true`); 22 HIGH findings identified in the technical audit need triage first
✅ **macOS agent** — shipped in v1.1.0 (heartbeat, packages, processes, connections, FIM, signed installer)
📋 **iOS mobile agent** — identity groundwork shipped in v1.1.0; App Store / full agent remains unsupported
📋 **Agent fleet health dashboard** — backend overview of agent version distribution, offline count, disk/battery critical

---

## Later

### Detection

💡 **Suricata integration** — ingest Suricata EVE JSON alerts as a log source  
💡 **PCAP capture on isolate** — when an agent isolates a host, optionally capture a PCAP for the forensics tab  
💡 **ML-based anomaly baseline** — replace heuristic NBA thresholds with per-tenant learned baselines  
💡 **Custom detection pipelines** — let operators chain field-extraction + enrichment + threshold logic without writing Go  

### Platform

💡 **Android Enterprise (Device Owner) support** — real MDM enforcement (force-wipe, app blocklisting) instead of the current monitor/request-only model
💡 **SOC shift handoff notes** — per-tenant case handoff screen with shift-change workflow  
💡 **Agent self-update via UI** — push new agent binaries to enrolled endpoints from the dashboard  
💡 **HashiCorp Vault auto-unseal** — automated Vault init + unseal for Kubernetes deployments  
💡 **External penetration test** — highest-leverage move for enterprise credibility per the technical audit; no third-party validation exists yet

### Integrations

💡 **Splunk app** — XCloak Splunk app for forwarding detections into existing Splunk deployments  
💡 **Microsoft Sentinel connector** — native Logic App connector  
💡 **CrowdStrike Falcon feed** — ingest CrowdStrike detections as XCloak alerts  
💡 **AWS Security Hub** — bidirectional sync  

---

## Longer Term / Ideas

💡 **Hosted SaaS launch** — SaaS/self-hosted mode toggle, subscription management, and license-authority detection already ship in the platform admin console; a publicly-signed-up hosted offering is the remaining step  
💡 **Agent for network devices** — SNMP + syslog collector on routers/switches with VLAN visibility  
💡 **Container/Kubernetes agent** — eBPF-based runtime threat detection in Kubernetes pods  
💡 **AI rule generation** — describe an attack, Claude generates a Sigma rule  
💡 **Community rule hub** — GitHub-hosted community Sigma rule library synced into XCloak on update  

---

## Known Limitations (Transparent)

These are the current honest limitations of the platform:

- **Single maintainer** — response times and release cadence reflect a one-person project
- **Targeted Row-Level Security** — shared customer isolation remains under review.
- **Android-only mobile** — iOS agent does not exist yet
- **No Android Enterprise (Device Owner) enforcement** — MDM today is monitor/request-based, not OS-enforced
- **Support scope** — agree on pilot support hours and responsibilities with the operator.
- **Screen lock detection requires Device Owner (DPC)** — BYOD Android mode cannot programmatically detect screen lock status
- **eBPF requires Linux kernel 5.8+** — degrades gracefully on older kernels
- **PII in logs not masked** — `parsed_fields` may contain emails/IPs from raw log lines
- **No third-party pentest yet** — all security work is internal; external audit is planned but not yet scheduled
- **Certificate pinning not enabled by default** — can be built in via ldflags for production deployments

---

*Last updated: 2026-12-24. Shipped sections follow CHANGELOG.md; remaining checklist items keep their earlier status and are not new commitments.*

*Maintainer: Abhishek N — abhishekn1003@gmail.com · [xcloak.tech](https://xcloak.tech)*
