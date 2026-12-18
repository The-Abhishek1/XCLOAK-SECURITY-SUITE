# XCloak Security Suite

**Unified, self-hosted SIEM, EDR, Host Firewall, SOAR, Compliance GRC, and Android MDM — in one Go + Next.js + Flutter platform.**

Deploy on your own Linux server or Kubernetes cluster in 60 seconds. Zero mandatory cloud telemetry. Offline-verifiable commercial licensing.

[Live Interactive Demo](https://suite.xcloak.tech/demo) · [Documentation](https://docs.xcloak.tech/security-suite/) · [Pricing & Licensing](https://xcloak.tech/security-suite/#pricing) · [Releases](https://github.com/The-Abhishek1/XCLOAK-SECURITY-SUITE/releases) · [Security Policy](SECURITY.md)

![XCloak Security Suite dashboard with endpoint status and security alerts](docs/dashboard.png)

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

1. **Create your administrator account** — Open the Setup URL printed by the installer (`/setup`) and enter the private 48-character Setup Code.
2. **Enroll your first endpoint** — Open **Deploy Agent** (`/agents/onboard`) in the console, mint a 24-hour install token, and enroll a Linux, Windows, or Android device.
3. **Manage your server anytime** — Run `sudo xcloak-setup status`, `logs`, `backup`, `restore`, or `upgrade`.

> Prefer to inspect the bundle manually? Download `xcloak-selfhost-v1.0.0.tar.gz` and its `.sha256` checksum from [GitHub Releases](https://github.com/The-Abhishek1/XCLOAK-SECURITY-SUITE/releases) and follow the [Self-Hosted Bundle Guide](docs/self-hosted.md).

---

## Community vs. Commercial Editions

XCloak Security Suite uses an **open-core dual license** — the same binary and Docker images run both Community and Commercial editions.

| Feature | Community (Free) | Starter (`$149/mo`) | Growth (`$399/mo`) | Pro (`$999/mo`) |
| --- | :---: | :---: | :---: | :---: |
| **License** | GNU AGPL-3.0 | Commercial | Commercial | Commercial |
| **Endpoints** | Up to 10 | Up to 25 | Up to 100 | Up to 500 |
| **Console Users** | Up to 3 | Up to 5 | Up to 15 | Up to 50 |
| **Log Retention** | 30 days | 90 days | 180 days | 365 days |
| **Core SIEM, EDR & 102 Sigma Rules** | Included | Included | Included | Included |
| **YARA, DPI & Scheduled PDF Reports** | — | Included | Included | Included |
| **SOAR Playbooks, MDM & Compliance GRC** | — | — | Included | Included |
| **OIDC SSO, Custom RBAC & Splunk/Kafka** | — | — | — | Included |
| **Air-Gap / Offline Verification** | Included | Included | Included | Included |

*Save 2 months with annual billing (`$1,490/yr`, `$3,990/yr`, `$9,990/yr`). Unlimited Enterprise deployments available via [sales@xcloak.tech](mailto:sales@xcloak.tech).*

### Activating a commercial license (100% offline)

No reinstall required. After purchasing a license at [xcloak.tech/security-suite/#pricing](https://xcloak.tech/security-suite/#pricing), you receive a cryptographically signed Ed25519 key (`xlk_v1.*`):

1. Open your running XCloak console → **Settings → Billing & License**.
2. Paste your `xlk_v1.*` key and click **Activate License** (or pass `--license "xlk_v1...."` to the installer).

Keys verify locally inside your server with zero external phone-home.

---

## What's Inside

- **SIEM & Log Search** — Centralize Linux/Windows authentication, process, socket, and application logs with 102 seeded Sigma rules and MITRE ATT&CK mapping.
- **EDR & File Integrity Monitoring** — Single compiled Go agent for Linux (`amd64`/`arm64`) and Windows (`amd64`) tracking processes, sockets, software inventory, persistence, FIM baselines, and YARA scans.
- **Host Firewall & Network Policy** — Enforce endpoint firewall rules, inspect live connections, and detect known malicious TLS/JA3 fingerprints.
- **SOAR Playbooks & Response** — Quarantine endpoints, collect forensic artifacts, and run human-approval-gated response playbooks with immutable audit logs.
- **Compliance GRC & Reporting** — Track CIS, SOC 2, HIPAA, PCI-DSS, and ISO 27001 controls with evidence checksums and scheduled PDF/CSV executive exports.
- **Android MDM & Mobile SOC Console** — Unified Flutter Android app (signed APK on GitHub Releases) serving both endpoint enrollment and mobile admin triage.

---

## Other Deployment Options

### Kubernetes (Helm OCI)

```bash
helm install xcloak oci://ghcr.io/the-abhishek1/charts/xcloak --version 1.0.0 \
  --namespace xcloak --create-namespace
```

### Local development from source

```bash
git clone --depth 1 https://github.com/The-Abhishek1/XCLOAK-SECURITY-SUITE.git
cd XCLOAK-SECURITY-SUITE
bash install.sh
bash install.sh setup-code
```

Open `http://localhost:3000/setup` to create your first admin account. Manage the local dev stack with `bash install.sh status | logs | stop | start`.

---

## Documentation & Support

- **Online Docs:** [docs.xcloak.tech/security-suite](https://docs.xcloak.tech/security-suite/)
- **Deployment & Backups:** [docs/deployment-guide.md](docs/deployment-guide.md) · [docs/self-hosted.md](docs/self-hosted.md)
- **Agent Enrollment & Collectors:** [docs/agent-deployment.md](docs/agent-deployment.md)
- **Console User Guide:** [docs/user-guide.md](docs/user-guide.md)
- **Changelog & Roadmap:** [CHANGELOG.md](CHANGELOG.md) · [roadmap.md](roadmap.md)
- **Security & Support:** [SECURITY.md](SECURITY.md) · [support@xcloak.tech](mailto:support@xcloak.tech) · [sales@xcloak.tech](mailto:sales@xcloak.tech)

---

## License

Dual-licensed under [GNU AGPL v3.0](LICENSE) (Community Edition) and the [XCloak Commercial License](LICENSE-COMMERCIAL.md) (Starter, Growth, Pro, and Enterprise editions).
