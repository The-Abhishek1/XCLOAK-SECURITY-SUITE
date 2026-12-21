# Supply Chain Security, Signed Releases & SBOM Verification

Every Xcloak Security Suite release is designed for **offline cryptographic verification** with zero phone-home dependencies.

## 1. Official Ed25519 Release Signing Public Key

Published in [release-signing.pub](../release-signing.pub) (and bundled in every GitHub Release):

- **Algorithm:** Ed25519 over SHA-256 artifact digest
- **Base64url Public Key:** `w1NeO95MlptoW6eCHteySWZ755_nMb6EEk2c_jAEO5s`
- **PEM Public Key:**

```text
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAw1NeO95MlptoW6eCHteySWZ755/nMb6EEk2c/jAEO5s=
-----END PUBLIC KEY-----
```

Both the Linux/macOS agent installers and the agent's built-in self-updater (`xcloak-agent-desktop/agent/self_update.go`) verify this Ed25519 key before installing or replacing any binary.

---

## 2. Verify Signed Checksums & Artifacts (Zero Custom Tools)

### Automated script (OpenSSL + `sha256sum`)

```bash
# Verify a single published release asset directly from GitHub Releases
./scripts/verify-release.sh --tag v1.2.0 --file xcloak-agent-linux-amd64

# Verify a directory of downloaded release assets (SHA256SUMS.txt + SHA256SUMS.txt.sig + *.sig)
./scripts/verify-release.sh --dir ./downloaded-release-assets

# Include GitHub Sigstore SLSA build provenance verification
./scripts/verify-release.sh --dir ./downloaded-release-assets --attestation
```

### Manual verification with pure OpenSSL

```bash
# 1. Verify detached Ed25519 signature over SHA-256 digest of any artifact (or SHA256SUMS.txt)
ARTIFACT="xcloak-agent-linux-amd64"
openssl dgst -sha256 -binary "$ARTIFACT" > /tmp/artifact.sha256
printf '%s==' "$(tr -d '\r\n ' < "${ARTIFACT}.sig")" | tr '_-' '/+' | base64 -d > /tmp/artifact.sig.bin
openssl pkeyutl -verify -pubin -inkey release-signing.pub -rawin \
  -in /tmp/artifact.sha256 -sigfile /tmp/artifact.sig.bin

# 2. Verify SHA-256 checksums
sha256sum -c --ignore-missing SHA256SUMS.txt
```

### Go CLI verifier

```bash
cd xcloak-agent-desktop
go run ./cmd/sign --verify /path/to/SHA256SUMS.txt /path/to/SHA256SUMS.txt.sig --pub ../release-signing.pub
```

---

## 3. GitHub Sigstore SLSA Build Provenance & SBOM Attestations

Tagged releases emit Sigstore-backed attestations via `actions/attest-build-provenance` and `actions/attest-sbom` tied to the GitHub Actions OIDC identity:

```bash
# Verify SLSA build provenance for a downloaded binary or SHA256SUMS.txt
gh attestation verify SHA256SUMS.txt --repo The-Abhishek1/XCLOAK-SECURITY-SUITE

# Verify attached CycloneDX SBOM attestation
gh attestation verify SHA256SUMS.txt \
  --repo The-Abhishek1/XCLOAK-SECURITY-SUITE \
  --predicate-type https://cyclonedx.org/bom
```

---

## 4. Software Bill of Materials (CycloneDX 1.5 & SPDX 2.3)

- **GitHub Releases:** Every tagged release publishes signed `xcloak-<version>-sbom.cdx.json` (CycloneDX 1.5) and `xcloak-<version>-sbom.spdx.json` (SPDX 2.3) covering the Go backend, Go desktop agent, Next.js frontend, and Flutter mobile agent.
- **Continuous CI:** `.github/workflows/security-scan.yml` generates CycloneDX + SPDX SBOMs on every push/PR/weekly scan, uploads them as CI artifacts, and runs Grype vulnerability scanning (SARIF uploaded to GitHub Security).
- **OCI Container Images:** Multi-arch (`linux/amd64`, `linux/arm64`) images published to `ghcr.io/the-abhishek1/xcloak-{backend,frontend,agent}` include BuildKit OCI SBOM and SLSA provenance attestations, inspectable via:

```bash
docker buildx imagetools inspect ghcr.io/the-abhishek1/xcloak-backend:v1.2.0 --format '{{json .SBOM}}'
```

- **Reproduce SBOMs locally:**

```bash
./scripts/generate-sbom.sh v1.2.0 dist/sbom
```
