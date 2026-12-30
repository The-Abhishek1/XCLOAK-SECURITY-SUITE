# Contributing to Xcloak

**[xcloak.tech](https://xcloak.tech)** · [docs.xcloak.tech](https://docs.xcloak.tech) · [blog.xcloak.tech](https://blog.xcloak.tech)

First off — thank you. Every contribution matters, whether it's a bug report, a new Sigma rule, or a full feature. Xcloak Security Suite is **free, unlimited, and open source under GNU AGPL-3.0** (see [`LICENSE`](LICENSE)), with optional commercial licensing under [`LICENSE-COMMERCIAL.md`](LICENSE-COMMERCIAL.md).

### Contributor License Agreement (CLA)

Because Xcloak Security Suite is dual-licensed (GNU AGPL-3.0 and Xcloak Commercial License), by submitting a Pull Request, patch, or other contribution to this repository you represent that you have the right to submit the work and grant **Xcloak** a perpetual, worldwide, non-exclusive, royalty-free, irrevocable license to use, modify, distribute, and sublicense your contribution under both **GNU AGPL-3.0** and the **Xcloak Commercial License** (including future editions). You retain full copyright ownership of your own code.

---

## Ways to Contribute

| Type | Where to start |
|------|---------------|
| **Bug reports** | [Bug report template](.github/ISSUE_TEMPLATE/bug_report.yml) |
| **Feature requests** | [Feature request template](.github/ISSUE_TEMPLATE/feature_request.yml) |
| **Detection rules** | Add a Sigma/YARA rule — see [Writing Detection Rules](#writing-detection-rules) below |
| **SOAR integrations** | Add a playbook action (Slack, Jira, PagerDuty, etc.) — see `xcloak-platform/backend/services/playbook_service.go` |
| **Code** | Issues tagged [`good first issue`](https://github.com/The-Abhishek1/XCLOAK-SECURITY-SUITE/labels/good%20first%20issue) or [`help wanted`](https://github.com/The-Abhishek1/XCLOAK-SECURITY-SUITE/labels/help%20wanted) |
| **Documentation** | Typos, examples, deployment guides at `docs/` or [docs.xcloak.tech](https://docs.xcloak.tech) |
| **Translations** | UI string translations in `xcloak-platform/frontend/` |
| **Security** | [SECURITY.md](SECURITY.md) — do not open a public issue for vulnerabilities |

### Good First Issues

If you're new to the codebase, these areas are well-scoped and documented:

- **Add a Sigma rule** — pick a MITRE technique not yet covered and add it to `backend/database/migrations/`
- **Demo data** — add realistic mock data for a page that shows "No data" in the demo
- **Frontend component** — fix a UI bug tagged `frontend` in the issue tracker
- **Docs** — any page on [docs.xcloak.tech](https://docs.xcloak.tech) that's missing or incomplete

---

## Development Setup

### Prerequisites

| Tool | Version | Purpose |
|------|---------|---------|
| Go | 1.26.12+ | Backend + agent (`go.mod`) |
| Node.js | 22+ | Frontend (`.nvmrc`) |
| PostgreSQL | 16 | Primary database |
| Redis | 7+ | Rate limiting + sessions |
| Docker | 24+ | Observability stack |
| Flutter | 3.24.5 | Mobile agent |
| Java | 21 | Flutter Android toolchain |

### Backend

```bash
# Start dependencies (from repo root — docker-compose.dev.yml is infra-only:
# postgres, redis, kafka, kafka-ui)
docker compose -f docker-compose.dev.yml up -d postgres redis

cd xcloak-platform/backend
cp .env.example .env
# Fill in DB_HOST, DB_USER, DB_PASSWORD, DB_NAME, JWT_SECRET

# Run with hot reload (install air: go install github.com/air-verse/air@latest)
air

# Or plain go run
go run ./main.go
```

### Go Agent

```bash
cd xcloak-agent-desktop
go build -o xcloak-agent-desktop ./main.go

# Run against your local backend
XCLOAK_SERVER=http://localhost:8080 ./xcloak-agent-desktop
```

### Mobile Agent

```bash
cd xcloak-agent-mobile
flutter pub get

# Connect an Android device or start an emulator
flutter run

# Build release APK
flutter build apk --release
```

---

## Code Guidelines

### Go (backend + agent)

- Use `log/slog` for all logging — never `fmt.Printf`/`fmt.Println`
- New service methods must call `services.LogEvent()` for any state-mutating operation
- Use `slog.Error` + named fields, never bare strings for errors
- Rate-limit any new public endpoint via `middleware.RateLimitAPI()`
- All new DB queries must go through the app pool (`database.AppPool`), not the migration pool
- New columns on tenant-scoped tables need a corresponding RLS policy review

### Dart / Flutter (mobile agent)

- All storage via `SecureStore` — never `SharedPreferences` for credentials
- Background service code lives in `background_worker.dart` — keep it lean
- New MDM commands go in `CommandService._execute()` — return a descriptive result string
- Every command must be acknowledged to the server (success or failure) — never silently drop

### Commit style

```
Type: short description (≤ 72 chars)

Optional body explaining WHY, not WHAT (the diff shows what).

Co-Authored-By: Your Name <you@example.com>
```

Types: `Feature`, `Fix`, `Harden`, `Docs`, `Refactor`, `Test`, `Chore`

---

## Adding a Sigma Rule

Detection rules live in the database seed migrations. To add a rule:

1. Open `xcloak-platform/backend/database/migrations/000059_sigma_rule_pack_v2.up.sql` (or add a new migration — don't edit `000056_sigma_rule_library.up.sql` once it's shipped, since existing installs have already applied it)
2. Add a row in the `INSERT INTO sigma_rules` block
3. Map to a MITRE ATT&CK technique if possible
4. Test by running the backend against a log that should match

Alternatively, add rules via the UI at **Detection → Sigma Rules → Import** — they will apply to your tenant immediately.

---

## Pull Request Process

1. Fork the repo and create a branch from `main`: `git checkout -b feature/my-thing`
2. Make your changes. If it touches the backend, run `go build ./...` to verify it compiles
3. If it touches the mobile agent, run `flutter analyze` and fix any warnings
4. Open a PR against `main` with the PR description template filled out
5. A maintainer will review within **5–7 business days** (solo project — thanks for your patience)
6. Squash merge is preferred for cleanliness

---

## Current Maintainer

**Abhishek N** — abhishekn1003@gmail.com · [xcloak.tech](https://xcloak.tech)

This is a solo-maintained project. Response times may vary. If you are interested in becoming a regular contributor or co-maintainer, reach out directly.
