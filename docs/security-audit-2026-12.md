# Xcloak Security Suite — First-Party Security Audit & Remediation Report (December 2026)

> **Transparency & Independence Notice:** This document reports a **first-party internal security audit, manual source-code review, automated SAST/dependency scan, and full remediation pass** performed by the Xcloak engineering team against `v1.2.0` on **2026-12-22**. It is **not** an independent third-party penetration test. An external third-party penetration test is planned as commercial adoption scales (scope pre-published in [docs/security-audit-prep.md](security-audit-prep.md)). Every fix and verification check listed below is open-source and independently reproducible.

---

## Executive Summary

Following the `v1.2.0` launch, we conducted a systematic, four-track security audit covering the entire Xcloak stack:

1. **Go Backend API, AuthN/AuthZ, Multi-Tenant RLS, SSRF, OIDC & SOAR** (`xcloak-platform/backend`)
2. **Cross-Platform Desktop Go Agent & Flutter Android Agent** (`xcloak-agent-desktop`, `xcloak-agent-mobile`)
3. **Next.js Console Frontend, Docker Compose, Helm Chart, Installers & `.gosec.json`** (`xcloak-platform/frontend`, `deploy/`, `charts/`, `docker-compose*.yml`)
4. **Commercial License Fulfillment Worker & Web Infrastructure** (`xcloak-web`: Cloudflare Worker + `xcloak.tech` / `docs.xcloak.tech` / `blog.xcloak.tech`)

### Remediation Scorecard

| Severity | Identified | Remediated | Remaining Open |
|---|---:|---:|---:|
| **Critical** | 9 | 9 | 0 |
| **High** | 21 | 21 | 0 |
| **Medium** | 23 | 23 | 0 |
| **Low** | 13 | 13 | 0 |
| **Total** | **66** | **66** | **0** |

### Post-Remediation Verification Baseline

| Check | Scope | Result |
|---|---|---|
| `govulncheck ./...` | Backend & Go Desktop Agent | **0 reachable vulnerabilities** |
| `go vet ./...` | Backend + Desktop Agent (Linux, Windows, macOS) | **0 issues** |
| `go test -race -count=1 ./...` | Backend (10 packages, incl. 5 new security regression suites) | **483 tests/subtests passed, 0 failed** |
| `go test -race ./...` | Desktop Agent (incl. 2 new security regression suites) | **All tests passed** |
| `flutter analyze` & `flutter test` | Android Agent & Mobile SOC Console (incl. new security suite) | **0 analyzer issues, 102/102 unit tests passed** |
| `npm audit --omit=dev` | Next.js Frontend (upgraded to `Next.js 16.5.3`) | **0 production vulnerabilities** *(down from 7)* |
| `npm run build` | Next.js Frontend (71 routes) | **0 build/TypeScript errors** |
| `helm lint` & `helm template` | Kubernetes Helm Chart (`charts/xcloak`) | **0 errors** |
| `docker compose config` | All 5 Compose stacks (`prod`, `demo`, `ha`, `dev`, `quickstart`) | **5/5 valid** |
| `npm test` (Cloudflare Worker) | Creem + Dodo Ed25519 License Fulfillment Worker | **22/22 tests passed (deployed live)** |

---

## 1. Critical Findings (9/9 Remediated)

| ID | Component | Finding Summary | Remediation & Verification |
|---|---|---|---|
| **CRIT-01** | Backend (`api/file.go`) | Path traversal / arbitrary file write via unvalidated `upload.FileName` joined into `uploads/` with `0644` permissions and no body size cap. | Wrapped request body in `http.MaxBytesReader` (50 MiB), bound `AgentID` from agent auth context, rejected path separators/`..`/NUL, stored under server-generated UUID filename with `filepath.Rel` containment and `0600` mode. Verified in `api/security_audit_test.go`. |
| **CRIT-02** | Backend (`routes.go`, `api/script_runner_enterprise.go`) | Mutating Script Runner Enterprise routes (`/api/sr/*`) lacked `run_scripts` RBAC, `run_as="system"` bypassed approval, and `PostSRApprove` lacked 4-eyes checks. | Gated mutating `/api/sr/*` routes with `RequirePermission("run_scripts")` and `/api/sr/approvals/:id/decide` with `RequirePermission("approve_soar_actions")`; routed all `PostSRExecute` jobs through `sr_approvals`; enforced atomic SQL 4-eyes (`requested_by <> actor AND decision = 'pending'`). Verified in `routes/security_rbac_audit_test.go`. |
| **CRIT-03** | Backend (`api/dfir.go`, `services/dfir_service.go`) | `POST /api/dfir/collections` accepted arbitrary `artifact_types` directly into `CreateTask` without allowlisting, tenant check, or `manage_agents` RBAC, bypassing destructive task approvals. | Enforced strict read-only forensic artifact allowlist (`ValidateForensicArtifactTypes`), verified `agentBelongsToTenant`, and gated with `RequirePermission("manage_agents")`. Verified in `services/security_audit_test.go`. |
| **CRIT-04** | Backend (`routes.go`, `api/firewall_enterprise_v2.go`) | Mutating Firewall Enterprise V2 routes (`/api/fwe/*`) lacked `manage_firewall`/`sync_firewall` RBAC, enabling read-only `viewer` fleet-wide rule pushes. | Applied `RequirePermission("manage_firewall")`, `"sync_firewall"` on `/api/fwe/block`, and `"approve_soar_actions"` + atomic SQL 4-eyes on `/api/fwe/approvals/:id/decide`. Verified in `routes/security_rbac_audit_test.go`. |
| **CRIT-05** | Desktop Agent (`agent/apply_firewall_rules_linux.go`) | Unvalidated `AllowManage`, IPs, ports, and `LogPrefix` written into `iptables-restore` stdin and split via `strings.Fields`; `DefaultAction=="deny"` emitted `-A XCLOAK -j DROP` *before* allow rules. | Added strict shared IP/CIDR/protocol/port/log-prefix validators (`apply_firewall_rules_shared.go`), emitted tail `DROP` *after* `AllowManage` and `Rules`, and passed `[]string` args directly to `exec.Command` without `strings.Fields`. Verified in `agent/security_audit_regression_linux_test.go`. |
| **CRIT-06** | Desktop Agent (`agent/restore_file.go`) | `restore_file` trusted arbitrary `QuarantinePath` and `RestorePath` as `root`/`SYSTEM` without quarantine containment, symlink checks, or bounded copy. | Persisted root-owned SHA-256 quarantine manifest (`0600`), enforced `EvalSymlinks`+`filepath.Rel` containment, matched locally recorded `original_path`, blocked protected OS directories, and used bounded streaming copy (`0600`). Verified in `agent/security_audit_regression_test.go`. |
| **CRIT-07** | License Worker (`xcloak-web`) | Production Cloudflare Worker accepted test-mode webhook secrets (`*_TEST_WEBHOOK_SECRET`) and minted production-valid Ed25519 `xlk_v1.*` keys. | Blocked production key minting whenever `validTest`, `livemode === false`, or `testMode` is true (returns `200 { verified: true, test_mode: true, minted: false }`). Verified in `webhook.test.mjs` and deployed live. |
| **CRIT-08** | License Worker (`xcloak-web`) | Broken price fallback (`rawPrice < 10000` not divided by 100, currency unchecked) could mint Pro Annual/Monthly keys for low-dollar (`$99.90`/`$9.99`) or non-USD SKUs. | Removed price fallback heuristic completely; enforced strict `PRODUCT_MAP_JSON` product ID lookup + USD currency verification. Verified in `webhook.test.mjs`. |
| **CRIT-09** | Demo Infra (`docker-compose.demo.yml`) | Public demo stack bound Prometheus (`9090:9090`) to `0.0.0.0` with `--web.enable-lifecycle`, bound backend/frontend/Grafana to `0.0.0.0`, omitted Redis auth, and allowed empty `JWT_SECRET`. | Bound all ports strictly to `127.0.0.1:`, removed Prometheus host port and `--web.enable-lifecycle`, required all secrets via `${VAR:?}`, enabled Redis `--requirepass`, and isolated DB/Redis on internal network. |

---

## 2. High Findings (21/21 Remediated)

| ID | Component | Finding & Remediation |
|---|---|---|
| **HIGH-01 & HIGH-02** | Backend SSRF (`services/ssrf.go` & callers) | Added NAT64/6to4/Teredo CIDRs and implemented `services.NewSafeHTTPClient(timeout)` validating resolved IPs inside `Transport.DialContext` (defeating DNS rebinding) and validating every HTTP redirect hop. Wired across webhooks, playbooks, all threat feeds (flatfile/MISP/TAXII/OTX/Abuse.ch incl. `parsed.Next`), integrations (Teams/Jira/ServiceNow/Datadog/PagerDuty/OpsGenie), OIDC discovery, and non-Ollama custom LLM endpoints. |
| **HIGH-03** | Backend Ingestion (`api/file.go`, `yara.go`, `connect_events.go`, `quarantine.go`) | Overwrote `AgentID` (and `TenantID`) from authenticated agent context on all `RequireAgentAuth()` endpoints and enforced `agentOwnedBy404` on user `POST /api/quarantine`. |
| **HIGH-04** | Backend Enterprise RBAC (`routes/routes.go` & enterprise handlers) | Audited every mutating route in `routes.go` and enforced `RequirePermission(...)`, `RequireRole("admin")`, or `RequireWriteAccess()` across `/api/aq/*` (incl. break-glass emergency approval), `/api/sup/*`, `/api/pb/*`, `/api/aia/*`, `/api/nba/response-action`, `/api/hunt/response`, `/api/yara/matches/:id/respond`, `/api/dfir/investigations/*`, and all enterprise CRUD/response endpoints. Added automated RBAC route-audit test (`routes/security_rbac_audit_test.go`). |
| **HIGH-05** | Backend SOAR 4-Eyes (`repositories/task_repository.go`, `api/script_runner.go`) | Extended 4-eyes dual-control SQL enforcement across *all* destructive task types (removing the `execute_script`-only restriction) and routed `/api/scripts/run` and interactive response handlers through `QueueTaskForApproval`. |
| **HIGH-06** | Backend Licensing (`api/settings_enterprise.go`) | Restricted `POST /api/stte/license/activate` to `is_platform_admin` in multi-tenant SaaS mode (`SaasModeEnabled()`). |
| **HIGH-07** | Backend OIDC (`services/oidc_service.go`, `services/user_service.go`) | Added PKCE (`S256`), HttpOnly `SameSite=Lax` browser state cookie, single-use Redis `GetDel` state consumption, strict `HS256` + `type: "oidc_state"` + `exp` + `Nonce` checks, and fixed `InviteUserDirectly` so username collisions insert a unique username instead of renaming an existing user via `ON CONFLICT DO UPDATE`. |
| **HIGH-08** | Desktop Agent (`/tmp` LPE & symlink risks) | Moved Linux/macOS/Windows quarantine and isolation rollback files from `/tmp`/`%TEMP%` into dedicated `0700` state dirs (`/var/lib/xcloak`, `%ProgramData%\XCloak`), replaced `bash -c echo >` with direct `O_NOFOLLOW` `0700` file writes, and locked Windows ACLs before moving/writing files. |
| **HIGH-09** | Desktop Agent (`agent/kill_process.go`) | Rejected `PID <= 1`, `PID == os.Getpid()`, and Windows System `PID == 4` before `processAlive`/`Kill` (preventing `kill(-1, SIGKILL)`). |
| **HIGH-10** | Desktop Agent (`agent/self_update.go`) | Enforced strict semver monotonicity (`compareSemver > 0`), required `https://` + host allowlist on `DownloadURL`, capped downloads at 150 MiB with single-pass streaming SHA-256 + Ed25519 verification, and staged non-Linux updates in `0700` state dirs. |
| **HIGH-11** | Desktop Agent (`yara_purego.go`, `yara.go`, `collect_file.go`, `file_hashes.go`) | Added concurrency mutex, entry/byte/time budgets, `O_NOFOLLOW\|O_NONBLOCK`, regular-file `fstat`, and `io.LimitReader` pre-read caps; added `exec.CommandContext` + `--` terminator and removed the inverted `-z` (`--min-size`) flag in native `yara.go`. |
| **HIGH-12** | Desktop Agent (`config/config.go`) | Removed untrusted CWD `.env` autoloading; load only from fixed privileged paths (`/etc/xcloak/agent.env`, `%ProgramData%\XCloak\agent.env`, or `XCLOAK_ENV_FILE`) after rejecting symlinks and group/world-writable modes (`mode & 0022 != 0`). |
| **HIGH-13** | Mobile Agent (`lib/services/url_validator.dart`, `setup_screen.dart`, `enrollment_service.dart`) | Validated `xcloak://enroll` with strict `Uri.tryParse` (`scheme == 'xcloak' && host == 'enroll'`), enforced `https://` in `kReleaseMode` inside `EnrollmentService` and `AdminLoginScreen` (gating `http://10.0.2.2`/loopback to `!kReleaseMode`), and required explicit user confirmation showing the parsed server hostname. |
| **HIGH-14** | Frontend (`app/api/demo/start/route.ts`) | Gated route behind `NEXT_PUBLIC_DEMO_ONLY === 'true'` (`404` otherwise), disallowed `GET` (`405`), enforced Same-Origin `POST`, refused clobbering active non-demo sessions (`409`), and set `secure: true` in production. |
| **HIGH-15** | Frontend Dependencies (`package.json`) | Ran `npm audit fix` and upgraded `next` from `14.2.35` to `16.5.3`, reducing `npm audit --omit=dev` from **7 advisories (1 critical, 5 high, 1 moderate)** to **0 vulnerabilities** with all 71 routes building cleanly. |
| **HIGH-16** | License Worker (`src/creem.ts`, `src/webhook.ts`) | Removed untrusted `metadata.tier`/`metadata.days` overrides, disallowed `enterprise` from automated webhooks, and bounded `days` to `1..400`. |
| **HIGH-17** | License Worker (`src/creem.ts`, `src/index.ts`) | Added ±15-minute `created_at` replay freshness enforcement on Creem webhooks and switched KV idempotency to `pending` → `sent` (only marking `sent` *after* email delivery succeeds, clearing `pending` on transient 5xx so retries deliver cleanly). |
| **HIGH-18** | macOS & Windows Installers (`deploy/self-hosted/`) | Enforced fail-closed `SHA256SUMS.txt` and signature verification on both platforms (removed `|| true` and exception swallowing); added Authenticode + Ed25519 checks on Windows and OpenSSL 3 / `codesign` fail-closed checks on macOS. |
| **HIGH-19** | Server Upgrader & `xcloak.tech/install.sh` | Pinned `release-signing.pub` (`w1NeO95MlptoW6eCHteySWZ755_nMb6EEk2c_jAEO5s`) in both `deploy/self-hosted/xcloak-setup` and `xcloak.tech/public/install.sh`, verifying `.sig` via `openssl pkeyutl -verify` over HTTPS (`--proto '=https'`) before extraction or execution. |
| **HIGH-20** | Helm Chart (`charts/xcloak/templates/backend/`) | Removed `CREATEROLE BYPASSRLS` initContainer and `postgres-password` superuser mount from backend pod; added dedicated Helm `pre-install,pre-upgrade` migration Job provisioning least-privilege `xcloak_app` (`NOBYPASSRLS`, `NOCREATEROLE`). |
| **HIGH-21** | HA & Dev Compose (`docker-compose.ha.yml`, `patroni/`, `haproxy/`, `docker-compose.dev.yml`) | Enabled Patroni `restapi.authentication`, HAProxy `stats auth`, required secrets via `${VAR:?}`, isolated HA data services on internal network, and bound dev Redis/Kafka/Kafka-UI strictly to `127.0.0.1:`. |

---

## 3. Medium & Low Hardening Summary (36/36 Remediated)

- **Backend (MED-01–07, LOW-01–05):** Gated `/api/demo/start` and `claims.Demo` behind `DEMO_MODE=true || DEMO_ONLY=true`; blocked `save=true` on `GET /api/hunt/run` and applied viewer log redaction to hunt results; incremented `session_version` and revoked active sessions on `ChangePassword` & `ResetPassword`; enforced SaaS guard and nil-safe user checks on `xck_` API keys; enforced non-superuser `APP_DB_USER` in SaaS mode + added enterprise RLS migration `000134_enterprise_tables_rls.{up,down}.sql`; configured `router.SetTrustedProxies` (rejecting wildcards) + expanded `RateLimitAuth()` + randomized Redis ZSET members; applied CSV formula neutralization + `json.Marshal` STIX export; switched `X-Release-Token` to `subtle.ConstantTimeCompare`; restricted WebSocket `CheckOrigin` to allowlisted origins; added ±300s timestamp check to Paddle webhooks and same-origin Stripe redirects; validated GeoIP/NVD inputs; enforced local TOTP on OIDC unless IdP `amr` attests MFA.
- **Desktop & Mobile Agents (MED-08–14, LOW-06–07):** Enforced TLS 1.2+, 30s timeout, redirect downgrade protection, fail-closed `XCLOAK_CA_CERT_PATH`, and HTTPS-by-default on desktop `http_client.go`; fixed Windows `deleteXCloakRules()` prefix deletion; bounded `execute_script` output to 1 MiB with Unix process-group `SIGKILL` cleanup; switched desktop registration to `MachineID()`, `term.ReadPassword`, bounded task worker pool (max 4 + dedup), and `--` option terminators; gated Android user-CA trust behind explicit opt-in, encoded all mobile Admin API path/query segments (`Uri.encodeComponent`), validated `update_agent` `apk_url`, added Android 12+ `data_extraction_rules.xml`, enabled R8 `minifyEnabled`/`shrinkResources`, added `RECEIVE_BOOT_COMPLETED` permission to `BootReceiver`, and configured `KeychainAccessibility.first_unlock_this_device`.
- **Frontend, Infra & `xcloak-web` (MED-15–23, LOW-08–13):** Added `lib/safe-url.ts` scheme validation & `resolveSafeSsoError` allowlist + `encodeURIComponent` on dynamic links; replaced `dangerouslySetInnerHTML` in `YaraHighlight` with a safe React tokenizer; added HSTS, `Permissions-Policy`, and CSP across `next.config.js`, `Caddyfile`, and all 3 `xcloak-web` `netlify.toml` configs; hardened Helm pod/container `securityContext` (`runAsNonRoot`, `readOnlyRootFilesystem`, `drop: ["ALL"]`, `automountServiceAccountToken: false`) and fixed `NetworkPolicy` ingress `from:` selectors + PgBouncer port `6432`; hardened `docker-compose.yml` secrets/Redis auth/`scram-sha-256`/internal network; stripped untrusted `x-real-ip`/`forwarded` in Next.js proxy and Caddyfile; switched License Worker to streaming UTF-8 byte ceiling + native `crypto.subtle.verify` + `nosniff`/`no-store` + email CRLF validation; removed `G115` from `.gosec.json`; upgraded backend Dockerfiles to `alpine:3.21` with non-root seed users and pinned Patroni/Node tags; hardened onboarding commands (`mktemp`, `$env:XCLOAK_INSTALL_TOKEN`), Windows `.env` ACL ordering, `patroni/post_init.sh` `psql -v` identifier quoting, and `xcloak.tech/install.sh` (`--cacert` instead of `-k`, positional `USER_HOME`).

---

## 4. Reproducing Our Verification Locally

Anyone can independently verify these fixes from a clean checkout of `XCLOAK-SECURITY-SUITE`:

```bash
# 1. Go vulnerability & static checks
cd xcloak-platform/backend && govulncheck ./... && go vet ./... && go test -race -count=1 ./...
cd ../../xcloak-agent-desktop && govulncheck ./... && go vet ./... && go test -race ./...

# 2. Atomic Red Team (MITRE ATT&CK) detection suite (43/43 attacks, 0% FP)
cd ../xcloak-platform/backend && go test -v ./services -run TestAtomicRedTeam
cd ../../xcloak-agent-desktop && go test -v ./agent -run TestAtomicYara

# 3. Frontend dependency audit & production build
cd ../xcloak-platform/frontend && npm audit --omit=dev && npm run build

# 4. Kubernetes Helm chart lint & template check
cd ../.. && helm lint charts/xcloak

# 5. Release artifact Ed25519 signature verification
./scripts/verify-release.sh --tag v1.2.0 --file xcloak-agent-linux-amd64
```

---

## 5. Coordinated Vulnerability Disclosure

Found something we missed? Please report it privately to **security@xcloak.tech** (or via GitHub Private Vulnerability Reporting) — see [SECURITY.md](../SECURITY.md) and `https://xcloak.tech/.well-known/security.txt`. We acknowledge reports within **48 hours** and credit researchers in our release notes.
