# Xcloak Security Suite

[![Atomic Red Team Detection Suite](https://github.com/The-Abhishek1/XCLOAK-SECURITY-SUITE/actions/workflows/atomic-detection-suite.yml/badge.svg)](https://github.com/The-Abhishek1/XCLOAK-SECURITY-SUITE/actions/workflows/atomic-detection-suite.yml)
[![Backend CI](https://github.com/The-Abhishek1/XCLOAK-SECURITY-SUITE/actions/workflows/backend-ci.yml/badge.svg)](https://github.com/The-Abhishek1/XCLOAK-SECURITY-SUITE/actions/workflows/backend-ci.yml)
[![Security & SBOM Scan](https://github.com/The-Abhishek1/XCLOAK-SECURITY-SUITE/actions/workflows/security-scan.yml/badge.svg)](https://github.com/The-Abhishek1/XCLOAK-SECURITY-SUITE/actions/workflows/security-scan.yml)
[![Latest Release](https://img.shields.io/github/v/release/The-Abhishek1/XCLOAK-SECURITY-SUITE)](https://github.com/The-Abhishek1/XCLOAK-SECURITY-SUITE/releases/tag/v1.2.1)

**Unified, self-hosted SIEM, EDR, OSV/KEV Vulnerability Scanner, Host Firewall, SOAR, Compliance GRC, and Android MDM — in one Go + Next.js + Flutter platform.**

Deploy on your own Linux server or Kubernetes cluster in 60 seconds. No mandatory Elasticsearch or Kafka cluster. Zero phone-home telemetry. Offline-verifiable commercial licensing.

[Watch 2-Min Demo Video](https://xcloak.tech/security-suite/#demo) · [Website & Pricing](https://xcloak.tech/security-suite/) · [Documentation](https://docs.xcloak.tech/security-suite/) · [Releases (v1.2.1)](https://github.com/The-Abhishek1/XCLOAK-SECURITY-SUITE/releases/tag/v1.2.1) · [Security Policy](SECURITY.md)

[![Watch Xcloak Security Suite Demo Video](docs/dashboard.png)](https://xcloak.tech/security-suite/#demo)
*Click the dashboard above to watch the [2m 19s live walkthrough video](https://xcloak.tech/security-suite/#demo) (1080p, narrated).*

---

## Install in 60 Seconds

**Requirements:** Linux server (2 vCPU, 4 GB RAM, 5+ GB free disk) with Docker Engine & Docker Compose plugin.

### Production server (automatic Let's Encrypt HTTPS)

```bash
curl -fsSL https://xcloak.tech/install.sh | sudo bash -s -- --host xcloak.yourdomain.com
```

### Instant local / single-VM trial (no domain required)

```bash
curl -fsSL https://xcloak.tech/install.sh | sudo bash -s -- --local
```

### Next 3 steps after install

1. **Create your administrator account** — Open the Setup URL printed by the installer (`/setup`) and enter the private 48-character Setup Code (`sudo xcloak-setup setup-code`).
2. **Enroll your first endpoint** — Open **Deploy Agent** (`/agents/onwards`) in the console, mint a single-use 24-hour token, and enroll a **Linux** (`amd64`/`arm64`), **Windows** (`amd64`/`arm64`), **macOS** (`arm64`/`amd64`), or **Android** device (via in-app QR camera scan). *(iOS: Not supported yet.)*
3. **Manage your server anytime** — Run `sudo xcloak-setup status`, `logs`, `backup`, `restore`, `upgrade`, or `auto-update`.

> Prefer to inspect the release bundle manually? Download `xcloak-selfhost-v1.2.1.tar.gz` and its `.sha256` checksum from [GitHub Releases](https://github.com/The-Abhishek1/XCLOAK-SECURITY-SUITE/releases/tag/v1.2.1) and follow the [Self-Hosted Bundle Guide](docs/self-hosted.md).

---

## Platform Tour (Live Captures)

| Endpoint Telemetry (`2 MB` Agent RAM · `461` Procs · `191` CVEs) | Vulnerability Management (OSV + CISA KEV) |
| :---: | :---: |
| ![Xcloak Agent Detail Telemetry](docs/agent-detail.png) | ![Xcloak Vulnerability Management](docs/vulnerabilities.png) |

| MITRE ATT&CK Alerts & Correlation | Interactive Fleet Network Map |
| :---: | :---: |
| ![Xcloak MITRE ATT&CK Alerts](docs/alerts.png) | ![Xcloak Interactive Network Map](docs/network-map.png) |

| Android QR Code Enrollment (`app-release.apk`) | Mobile Device Management (Android 10–16) |
| :---: | :---: |
| ![Xcloak Android QR Enrollment](docs/onboarding-qr.png) | ![Xcloak Mobile Device Management](docs/mdm.png) |

| Risk Posture & Heatmap | Prometheus + Dark-Mode Grafana |
| :---: | :---: |
| ![Xcloak Risk Posture](docs/risk-posture.png) | ![Xcloak Grafana Overview](docs/grafana.png) |

---

## Open Source & Commercial Editions

Xcloak Security Suite uses a **true open-core dual license** — the full self-hosted platform is **100% free, unlimited, and open source under [GNU AGPL-3.0](LICENSE)** with zero endpoint limits, zero user caps, and zero phone-home telemetry. Organizations that need a non-AGPL commercial license, private/OEM distribution rights, dedicated SLA support, or Managed Cloud hosting can license the **Enterprise / Commercial Edition** ([`LICENSE-COMMERCIAL.md`](LICENSE-COMMERCIAL.md)).

| Feature | Community Edition (Free Forever) | Commercial / Enterprise |
| --- | :---: | :---: |
| **License** | **GNU AGPL-3.0** (Open Source) | **Xcloak Commercial License** (Non-AGPL) |
| **Endpoints & Console Users** | **Unlimited** | **Unlimited** |
| **Core SIEM, EDR, OSV/KEV & 102 Sigma Rules** | Included | Included |
| **Pure-Go YARA, DPI & Scheduled PDF Reports** | Included | Included |
| **SOAR Playbooks, Four-Eyes Approvals, MDM & GRC** | Included | Included |
| **OIDC SSO, Custom RBAC, Offsite Backups & Kafka** | Included | Included |
| **Air-Gap / Offline Ed25519 Verification** | Included | Included |
| **Non-AGPL Commercial Rights & Private Forking** | — | Included |
| **Priority Engineering Support, SLA & Onboarding** | Community (GitHub) | Included |
| **Managed Cloud SaaS (Upcoming)** | — | Available |

*Need a non-AGPL Commercial License, SLA support, or Enterprise deployment assistance? Contact [sales@xcloak.tech](mailto:sales@xcloak.tech).*

### Activating an optional Commercial License (100% offline)

No license key is required to run Xcloak Security Suite self-hosted under GNU AGPL-3.0. If your organization purchases an Xcloak Commercial License, you receive a cryptographically signed Ed25519 key (`xlk_v1.*`):

1. Open your running Xcloak console → **Settings → System → Licensing** (or sidebar **Billing & License**).
2. Paste your `xlk_v1.*` key and click **Activate** (or pass `--license "xlk_v1...."` to the installer).

Keys verify locally inside your server with zero external phone-home.

![Xcloak Offline Ed25519 Pro License Activation](docs/licensing.png)

---

## What's Inside

- **SIEM & Log Search** — Centralize Linux, Windows, and macOS authentication, process, socket, and application logs with 102+ seeded Sigma rules and MITRE ATT&CK mapping.
- **EDR & File Integrity Monitoring** — Single compiled Go agent for Linux (`amd64`/`arm64`), Windows (`amd64`/`arm64`), and macOS (`arm64`/`amd64`) (~2 MB memory footprint) tracking processes, sockets, software inventory, persistence, FIM baselines, file quarantine, and pure-Go YARA scans (zero CGO/libyara dependency).
- **Live Vulnerability Management** — Correlates installed endpoint packages against **OSV** (Ubuntu LTS/non-LTS, Debian, Homebrew, and upstream ecosystems) and **CISA KEV** active exploitation catalogs.
- **Host Firewall & Network Visibility** — Enforce endpoint firewall rules (`iptables`, Windows Firewall, macOS `pfctl` anchor), visualize fleet connections on an interactive Network Map, and detect known malicious TLS/JA3 fingerprints.
- **SOAR Playbooks & Four-Eyes Approvals** — Isolate hosts, kill processes, quarantine files, collect DFIR forensic timelines, and gate destructive actions behind human approval (with automatic four-eyes dual control for multi-admin teams).
- **Android MDM & Mobile SOC Console** — Unified Flutter Android app (signed `app-release.apk` on GitHub Releases) with in-app camera QR enrollment, Android 10–16 support, app inventory, posture policies, and remote actions. **iOS: Not supported yet.**
- **Compliance GRC & Observability** — Risk posture heatmaps, CIS/SOC 2/HIPAA/PCI-DSS/ISO 27001 controls, executive reporting, and authenticated Prometheus metrics with pre-built Grafana dashboards.

---

## Supply Chain Security & Atomic Red Team Validation

Security tools should prove their integrity and detections in CI — not just in marketing slides:

- **Signed Checksums & Ed25519 Release Verification** — Every release artifact (`xcloak-agent-*`, installers, self-hosted bundle, Android APK, Helm chart, SBOMs, and unified `SHA256SUMS.txt`) is signed with Ed25519 ([release-signing.pub](release-signing.pub)) and attested with GitHub Sigstore SLSA build provenance. Verify offline with `./scripts/verify-release.sh --tag v1.2.1 --file xcloak-agent-linux-amd64` — full guide in [docs/supply-chain.md](docs/supply-chain.md).
- **Transparent First-Party Security Audit (December 2026)** — Full-stack manual source audit + SAST/dependency verification across the Go backend, Go desktop agent, Flutter Android app, Next.js frontend (`0` production `npm audit` vulns, `0` reachable `govulncheck` vulns), Helm/Docker/installers, and license fulfillment worker (**66/66 findings remediated with automated regression tests**). Read the full disclosure report in [docs/security-audit-2026-12.md](docs/security-audit-2026-12.md) or at [xcloak.tech/security](https://xcloak.tech/security/).
- **CycloneDX 1.5 & SPDX 2.3 SBOMs** — Generated continuously in `.github/workflows/security-scan.yml` (scanned with Grype), attached to GitHub Releases with Sigstore SBOM attestations, and embedded in GHCR multi-arch container images. Reproduce locally with `./scripts/generate-sbom.sh`.
- **Atomic Red Team (MITRE ATT&CK) Detection Suite** — Runs in CI on every push against all **102 production Sigma rules**, EDR kill-chain/LOLBin heuristics, and the pure-Go endpoint YARA engine (**43/43 attack scenarios detected across all 13 MITRE ATT&CK tactics, 0% false positives across 10 benign controls**). Inspect [tests/atomic-red-team/](tests/atomic-red-team/) and the auto-generated [ATT&CK Coverage Matrix](docs/atomic-red-team-results.md), or reproduce locally in 2 seconds:

```bash
cd xcloak-platform/backend && go test -v ./services -run TestAtomicRedTeam
cd ../../xcloak-agent-desktop && go test -v ./agent -run TestAtomicYara
```

---

## Other Deployment Options

### Kubernetes (Helm OCI)

```bash
helm install xcloak oci://ghcr.io/the-abhishek1/charts/xcloak --version 1.2.0 \
  --namespace xcloak --create-namespace
```

### Local development from source

The repo-root `install.sh` is a **local source-build helper**. It is not the production installer (`scripts/get-xcloak.sh` / `https://xcloak.tech/install.sh`) and does not accept `--host`, `--local`, or `--version`.

```bash
git clone --depth 1 https://github.com/The-Abhishek1/XCLOAK-SECURITY-SUITE.git
cd XCLOAK-SECURITY-SUITE
bash install.sh
bash install.sh setup-code
```

Open `http://localhost:3000/setup` to create your first admin account. Manage the local dev stack with `bash install.sh status | logs | stop | start`.

---

## Documentation & Support

- **Demo Video & Overview:** [xcloak.tech/security-suite](https://xcloak.tech/security-suite/)
- **Online Docs:** [docs.xcloak.tech/security-suite](https://docs.xcloak.tech/security-suite/)
- **Deployment & Backups:** [docs/deployment-guide.md](docs/deployment-guide.md) · [docs/self-hosted.md](docs/self-hosted.md)
- **Agent Enrollment & Collectors:** [docs/agent-deployment.md](docs/agent-deployment.md)
- **Console User Guide:** [docs/user-guide.md](docs/user-guide.md)
- **Changelog & Roadmap:** [CHANGELOG.md](CHANGELOG.md) · [roadmap.md](roadmap.md)
- **Security & Support:** [SECURITY.md](SECURITY.md) · [support@xcloak.tech](mailto:support@xcloak.tech) · [sales@xcloak.tech](mailto:sales@xcloak.tech)

---

## License

Dual-licensed under the [Xcloak Community License](LICENSE-COMMUNITY.md) (Community Edition, free forever, up to 10 endpoints and 3 users) and the [Xcloak Commercial License](LICENSE-COMMERCIAL.md) (Starter, Growth, Pro, and Enterprise editions). The Xcloak Community License is not an open source license. Use above 10 endpoints or 3 users requires an Xcloak Commercial License.
