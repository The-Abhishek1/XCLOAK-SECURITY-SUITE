# Security Policy

**[xcloak.tech](https://xcloak.tech)** · [docs.xcloak.tech](https://docs.xcloak.tech) · [GitHub](https://github.com/The-Abhishek1/XCLOAK-SECURITY-SUITE)

## Supported Versions

| Version | Supported |
|---------|-----------|
| v1.2.x | Current published release (active security updates) |
| Earlier releases | Upgrade to the current release for fixes |

---

## Release Integrity, Signed Checksums & SBOM

- **Ed25519 Release Signing Key:** Published in [release-signing.pub](release-signing.pub) (`w1NeO95MlptoW6eCHteySWZ755_nMb6EEk2c_jAEO5s`). Every agent binary, installer, self-hosted bundle, APK, Helm chart, SBOM, and `SHA256SUMS.txt` is signed with Ed25519.
- **Verification Script:** Run `./scripts/verify-release.sh --tag v1.2.0 --file <asset>` (pure OpenSSL + `sha256sum`) or `gh attestation verify` for GitHub Sigstore SLSA build provenance.
- **SBOMs:** CycloneDX 1.5 (`*.cdx.json`) and SPDX 2.3 (`*.spdx.json`) SBOMs are generated in CI and published on GitHub Releases alongside OCI container SBOMs.
- **Full Guide:** See [docs/supply-chain.md](docs/supply-chain.md).

---

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Email: **security@xcloak.tech** · RFC 9116: [xcloak.tech/.well-known/security.txt](https://xcloak.tech/.well-known/security.txt) · Trust Center: [xcloak.tech/security](https://xcloak.tech/security/)
Subject line: `[Xcloak Security] <brief description>`

Include:
- Component affected (backend, Go agent, mobile agent, Helm chart)
- Steps to reproduce
- Severity assessment (CVSS score if possible)
- Proof-of-concept (if available — please do not deploy exploits against systems you don't own)

**Response SLA:**
- Acknowledgement: within 48 hours
- Triage and severity assessment: within 5 business days
- Fix timeline communicated: within 10 business days

We credit reporters in the release notes unless you prefer to remain anonymous.

---

## Threat Model

### Trust Boundaries

```
[Internet / Untrusted]
        │
        ▼
[Ingress / TLS termination]
        │
        ▼
[Backend API — Port 8080]          ← Primary attack surface
        │
   ┌────┴────┐
   ▼         ▼
[PostgreSQL] [Redis]               ← Internal-only; never exposed to the internet
        │
   ┌────┴────┐
   ▼         ▼
[Kafka]  [MinIO]                   ← Internal-only; BYO in production

[Go Agent] → [Backend API]         ← Agent token auth (bearer), separate from user tokens
[Mobile Agent] → [Backend API]     ← Agent token auth; MDM endpoints scoped separately
```

### Assets

| Asset | Sensitivity | Protection |
|-------|-------------|------------|
| JWT secret | Critical | Env var / Vault; never logged |
| User passwords | Critical | bcrypt (cost 14); never stored plaintext |
| Agent tokens | High | SHA-256 hashed in DB; rotatable via API |
| Audit logs | High | MinIO Object Lock (WORM) — can't be deleted even by admin |
| Tenant data (alerts, rules, logs) | High | Tenant-scoped queries and targeted PostgreSQL RLS |
| Admin API keys | High | SHA-256 hashed, `xck_` prefix for log detection |
| TOTP secrets | High | HashiCorp Vault transit encryption at rest |

### Attack Scenarios Considered

| Scenario | Mitigation |
|----------|------------|
| Credential stuffing on `/api/auth/login` | Per-username 5-failure/15-min lockout + per-IP rate limit (10 req/min) |
| JWT forgery / algorithm confusion | HMAC-SHA256 only; `alg:none` rejected; `type` claim validated to prevent access↔refresh swap |
| Cross-tenant data access | Tenant-scoped queries and targeted PostgreSQL RLS. Use one deployment and database per customer. |
| Privilege escalation (analyst → admin) | `RequireRole()` middleware on every admin route; JWT role claim read-only after issue |
| SSRF via webhook/integration callbacks | All outbound URLs validated against RFC 3986; private/loopback ranges blocked |
| SQL injection via KQL search | Field names gated by `isSafeFieldName()` regex `[a-zA-Z0-9_]{1,60}`; all values parameterized |
| Agent token theft | Short-lived tokens; `/rotate-token` endpoint; audit-logged rotations |
| Replay attacks via WebSocket | Short-lived WS ticket (30s TTL); consumed on use |
| Session fixation | New session ID on every login; old refresh token revoked on rotation |
| Syslog injection (log forging) | Log lines parsed and stored as structured data; no shell interpolation |
| Rate-limit race condition | Atomic Lua script in Redis (ZREMRANGEBYSCORE + ZCARD + ZADD in one EVAL) |
| Rooted Android device | Detected heuristically; posture score penalised; operator alerted via MDM |

### Known Limitations (Be Transparent)

- **PII in logs** — `parsed_fields` may contain email addresses, usernames, IPs from raw log lines. No automatic masking. Operators should define a data-handling policy and potentially add a log sanitisation middleware before ingestion.
- **No certificate pinning** on the Go agent or mobile agent in the default build. Custom builds can embed a public key via ldflags.
- **Single-process consumers** — Kafka consumer goroutines run in the same process as the API server. A consumer panic is recovered and logged, but a severe OOM will affect both layers simultaneously.
- **Screen lock detection** on mobile requires Device Owner / DPC profile. In BYOD mode, `has_passcode` is always `null`.
- **eBPF TCP events** require Linux kernel 5.8+ and CAP_BPF. The feature degrades gracefully on older kernels (skipped with a log warning).

---

## Audit Status

| Phase | Date | Scope | Outcome |
|-------|------|-------|---------|
| Internal — Auth & Session | 2026-07-01 | JWT, refresh tokens, 2FA, rate limiting | All critical issues resolved (see `docs/security-audit-prep.md` Phase 1–5) |
| Internal — Injection & Authorization | 2026-07-02 | KQL injection, JSONB, RLS enforcement, RBAC | All critical issues resolved |
| Internal — Agent security | 2026-07-04 | Go agent token handling, FIM auto-quarantine, task approval flow | All critical issues resolved |
| Internal — Backend hardening | 2026-07-07 | Kafka consumer panics, webhook retry, Prometheus metrics, slog migration | All issues resolved |
| Internal — Mobile agent | 2026-07-07 | Android posture collection, MDM commands, retry backoff, credential storage | All issues resolved |
| **Internal — Full-Stack v1.2.0 Audit** | **2026-12-22** | Backend API/RBAC/SSRF/OIDC/RLS, Go Desktop Agent, Flutter Android Agent, Next.js Frontend (`16.5.3`), Docker/Helm/Installers, License Worker | **66/66 findings remediated & regression-tested** ([Full Report](docs/security-audit-2026-12.md)) |
| **Internal — 45-Page v1.2.1 E2E Audit** | **2026-12-27** | 45 console pages, AI Guardrails, Ollama/MCP, Script Runner, Firewall Approvals, CMDB, RBAC & CSP | **100% remediated & verified** ([PDF on xcloak.tech](https://xcloak.tech/reports/xcloak-v1.2.1-audit-2026-12.pdf)) |
| **Internal — Full 66-Page v1.2.3 Audit** | **2026-12-30** | All 66 console pages (1,359 UI elements & flows), Go handlers, PostgreSQL schemas, RBAC & destructive confirmations | **26/26 P0 critical findings remediated & verified** ([Full Report](docs/console-audit-v1.2.3-2026-12.md)) |
| **Third-party pentest** | Planned | Full platform | Not yet scheduled — see `docs/security-audit-prep.md` for scope |

---

## Disclosure Policy

Full security documentation is available at [docs.xcloak.tech](https://docs.xcloak.tech).

Xcloak follows **coordinated disclosure**:

1. Reporter contacts us privately
2. We confirm the vulnerability and agree on a timeline
3. We develop and test a fix
4. Reporter reviews the fix (optional)
5. We release the fix and publish a CVE if warranted
6. Reporter is credited in the release notes

We aim to release security patches within **30 days** of a confirmed critical vulnerability. Critical CVEs with active exploitation may be patched faster on an emergency timeline.
