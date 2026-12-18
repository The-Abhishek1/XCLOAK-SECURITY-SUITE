# Frontend page audit

**Reviewed:** 2026-12-18  
**Scope:** All 65 page components under `xcloak-platform/frontend/app`, using the production static-demo build.

## What this audit verifies

Every page route was visited for rendering and representative content. The tabs on NBA, DPI, Threat Detection, Correlation, Clusters, Threat Intel, Threat Actors, and Reports were also activated in a headless browser. This verifies the static demo's UI and response shapes, not the live backend's full write workflows.

The demo is intentionally read-only. It displays seeded/sample data; writes are rejected, and an attempted agent-token generation showed the expected demo-mode message. A visible `Demo` badge is present in the console header.

## Findings and changes made

- Several demo API routes returned `[]` for endpoints where pages require an object with named fields. This caused client-side crashes on `/nba`, `/dpi`, `/threat-detection`, `/correlation`, `/clusters`, `/threat-intel`, `/threat-actors`, and `/compliance`. Added contract-shaped demo responses, including the DPI Sessions/HTTP tabs and Cluster Graph data. Revisited and exercised all tabs on those pages after the changes; no client errors remained.
- The incident list had 21 seeded records while its counts and analytics endpoints were unimplemented. Those endpoints now derive from the same incident fixture. The page shows 21 total, 0 open, 14 investigating, 7 resolved, and 0 closed.
- Demo data is not uniformly fresh or complete: the Agents page reports four unavailable endpoints with old check-ins; Log Sources shows July 2026 sample activity; Framework Compliance has no assessments; and Executive, SOC Metrics, Assets, AI Assistant, Scheduled Tasks, and Firewall have missing/zero-valued sections. Treat these as demo-data gaps unless confirmed against a live backend.
- `/mfa/enroll` cannot load MFA status in the static demo. `/auth/oidc/complete` reports sign-in failure without an OIDC provider. Auth pages redirect to the dashboard when the demo auth cookie is present.

## Route inventory

### Entry, authentication, and access

| Route | What it shows / offers |
|---|---|
| `/` | Entry point; redirects an authenticated demo user to Dashboard. |
| `/demo` | Starts the seeded, read-only demo session. |
| `/login` | User sign-in form; demo cookie redirects to Dashboard. |
| `/signup` | Account registration form; demo cookie redirects to Dashboard. |
| `/reset-password` | Password-reset flow; demo cookie redirects to Dashboard. |
| `/setup` | Initial server setup instructions. |
| `/mfa/enroll` | MFA enrollment/status workflow; status is unavailable in the static demo. |
| `/auth/oidc/complete` | OIDC callback completion; requires a configured identity provider. |
| `/platform` | Platform/tenant access guard and administrative entry point. |

### Overview and monitoring

| Route | What it shows / offers |
|---|---|
| `/dashboard` | SOC overview, alerts, incidents, agent status, and operational metrics. |
| `/network-map` | Network topology graph with node and IP context. |
| `/attack-path` | Prioritized paths through exposed assets and attack relationships. |
| `/risk-posture` | Fleet risk scores and posture summaries. |
| `/agents` | Agent inventory, health, last check-in, and response controls. Demo agents are stale/unavailable. |
| `/agents/[id]` | Agent-specific status, telemetry, configuration, and investigation details. |
| `/agents/onwards` | Agent onboarding: select platform, generate token, configure, run, and verify. Token generation is disabled in demo mode. |
| `/timeline` | Chronological security events. |
| `/live-logs` | Live-log stream view; static demo uses sample events. |
| `/log-search` | Search, filter, save, and export log queries. |
| `/elastic-query` | Elasticsearch query interface. |
| `/log-sources` | Configured log sources and collection/health status; displayed sample data is old. |

### Detection, intelligence, and investigation

| Route | What it shows / offers |
|---|---|
| `/alerts` | Alert queue, filtering, triage, and response actions. |
| `/incidents` | Incident queue, counts, analytics, evidence, tasks, and response actions. Demo counts now match its list. |
| `/ueba` | User-behavior profiles, risk scores, and event history. |
| `/insider-threat` | Insider-risk scores, policies, and watchlist workflow. |
| `/nba` | Network-behavior overview, flows, beaconing, lateral movement, DNS/TLS, and analytics. |
| `/dpi` | Deep-inspection findings, sessions, HTTP/DNS/TLS, files, DLP, protocol anomalies, analytics, and performance. |
| `/threat-detection` | Detection overview, rules, coverage, correlation, behavioral findings, analytics, testing, and pipeline. |
| `/correlation` | Correlation rules, attack-chain builder, graph, grouping, simulation, and performance. |
| `/clusters` | Alert clusters, campaigns, sequence, graph, analytics, and AI analysis. |
| `/threat-intel` | IOC library, feeds, actors, campaigns, relationships, MITRE, watchlist, search, and analytics. |
| `/threat-actors` | Actor profiles, campaigns, malware/infrastructure, MITRE, exposure, detection coverage, hunts, and analytics. |
| `/sigma-rules` | Sigma rule library, filtering, enablement, and coverage views. |
| `/yara-rules` | YARA rule library, matches, and rule-management controls. |
| `/ja3-fingerprints` | JA3/TLS fingerprints, threat context, and behavioral views. |
| `/hunt-workbench` | Query-building and threat-hunting workbench. |
| `/hunt` | Threat-hunt creation, execution, and results. |
| `/dfir` | Digital-forensics investigations and evidence workflow. |
| `/deception` | Canary tokens, honeypots, and deception events. |

### Cloud and infrastructure security

| Route | What it shows / offers |
|---|---|
| `/cloud-security` | Multi-cloud inventory, findings, identity risk, and remediation views. |
| `/email-security` | Email threats, findings, and response views. |
| `/container-security` | Container/Kubernetes clusters, findings, and workload posture. |
| `/ad-attacks` | Active Directory attack detections and relationship views. |
| `/supply-chain` | Software dependency and supply-chain risk findings. |
| `/ot-ics` | OT/ICS assets, protocol activity, and industrial threat findings. |
| `/process-injection` | Process-injection detections and investigation context. |
| `/defense-evasion` | Defense-evasion activity and technique coverage. |

### Response and operations

| Route | What it shows / offers |
|---|---|
| `/cases` | Case queue and investigation details. |
| `/playbooks` | Response playbooks and execution history. |
| `/soar-approvals` | Approval queue for gated response actions. |
| `/vulnerabilities` | Vulnerability inventory, prioritization, and remediation workflow. |
| `/vuln-queue` | Vulnerability triage queue. |
| `/suppression` | Alert suppression rules and management. |
| `/quarantine` | Quarantined hosts/items and release workflow. |
| `/script-runner` | Script selection and execution workflow. |
| `/scheduled-tasks` | Scheduled operational tasks and run status; demo data is empty. |
| `/firewall` | Firewall/network response controls; demo metrics are empty. |

### Compliance, assets, and system

| Route | What it shows / offers |
|---|---|
| `/compliance` | Report dashboard, library, builder, schedules, history, analytics, audit, and notifications. |
| `/framework-compliance` | Framework assessments, controls, evidence, and remediation; no demo assessments are seeded. |
| `/executive` | Executive risk, case, and service-level metrics; several demo values are zero. |
| `/soc-metrics` | SOC workload and response metrics; several demo values are zero. |
| `/assets` | CMDB inventory and asset risk; demo metrics are incomplete. |
| `/mdm` | Mobile device inventory, compliance, commands, and enrollment tokens. |
| `/ai-assistant` | Security assistant/chat and analysis workflows; demo data is limited. |
| `/settings` | Profile, users, security policy, integrations, and tenant/system configuration. |

## Validation and remaining work

- `NEXT_PUBLIC_DEMO_ONLY=true npm run build` — passed; Next.js generated all 69 build routes. Existing React Hook dependency warnings remain.
- Headless Playwright route sweep: all 65 page components loaded without application errors or uncaught page exceptions. `/`, `/demo`, `/login`, `/signup`, and `/reset-password` redirected to Dashboard because the test context had an authenticated demo cookie.
- Headless Playwright: activated the available tabs on the eight previously crashing pages and confirmed no application error or page exception; verified incident counts against the rendered list.
- Authenticated live-browser sweep: listed routes rendered without uncaught browser exceptions. `/login`, `/signup`, `/reset-password`, and `/demo` redirected to Dashboard for the signed-in user; `/platform` correctly denied a non-platform admin. OIDC completion failed as expected without a configured provider.
- Before the backend rebuild, live DPI Sessions returned HTTP 500 (`driver: bad connection`); other DPI tabs returned 200. Framework Compliance GET endpoints returned 200 with empty data, and the earlier `integer = text` error was not reproduced. Live write workflows were not exercised.
- Source fixes made for live backend failures: detector queries now use `endpoint_logs.collected_at`; agent asset inserts match the partial unique-index predicate; the quarantine metric uses `quarantined_files`; and MFA-fatigue detection reads the text `audit_logs.username` column. Failed TOTP verification now emits the tenant audit event consumed by that detector.
- `cd xcloak-platform/backend && go test ./services ./repositories ./api` — passed.
- `docker compose -f docker-compose.quickstart.yml build backend` — passed after retrying a transient Go module proxy error.
- The new image was deployed by recreating only the active `xcloak-phone-pilot` backend container; `/api/health` returned HTTP 200 and reported healthy. The browser context is still at the login page after the restart, so authenticated endpoints and the earlier DPI Sessions failure have not yet been rechecked against the new image. Sign in again, then rerun the live endpoint checks.
