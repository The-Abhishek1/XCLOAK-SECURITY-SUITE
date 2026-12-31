package services

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSCCredentialsRoundTrip(t *testing.T) {
	in := SCCredentials{
		APIBaseURL:         "https://api.github.com",
		AccessToken:        "github_pat_11ABCDEF_secret",
		InsecureSkipVerify: false,
	}
	enc, err := EncryptSCCredentials(in)
	if err != nil {
		t.Fatalf("EncryptSCCredentials failed: %v", err)
	}
	if !strings.HasPrefix(enc, "v1:") || strings.Contains(enc, in.AccessToken) {
		t.Fatalf("expected encrypted v1 ciphertext without plaintext token, got %q", enc)
	}
	out, err := DecryptSCCredentials(enc)
	if err != nil {
		t.Fatalf("DecryptSCCredentials failed: %v", err)
	}
	if out != in {
		t.Fatalf("round-trip mismatch: got %+v, want %+v", out, in)
	}
	if _, err := DecryptSCCredentials("v1:bm90LWEtdmFsaWQtY2lwaGVydGV4dA=="); err == nil {
		t.Fatalf("expected invalid ciphertext to fail decryption")
	}
}

func TestSCIngestTokenGeneration(t *testing.T) {
	t1, h1, p1, err := GenerateSCIngestToken()
	if err != nil {
		t.Fatalf("GenerateSCIngestToken failed: %v", err)
	}
	t2, h2, _, err := GenerateSCIngestToken()
	if err != nil {
		t.Fatalf("second GenerateSCIngestToken failed: %v", err)
	}
	if !strings.HasPrefix(t1, "xclk_sc_") || p1 != t1[:14] {
		t.Fatalf("unexpected token format: token=%q prefix=%q", t1, p1)
	}
	if t1 == t2 || h1 == h2 {
		t.Fatalf("expected unique tokens and hashes")
	}
	if HashSCIngestToken(t1) != h1 {
		t.Fatalf("HashSCIngestToken mismatch")
	}
}

func TestInspectWorkflowUses(t *testing.T) {
	pinnedOfficial := `
steps:
  - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
  - uses: github/codeql-action/init@8a7b9f8e1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d
`
	untrusted, pinned, list := InspectWorkflowUses(pinnedOfficial)
	if untrusted || !pinned || len(list) != 0 {
		t.Fatalf("expected official pinned actions to be clean; got untrusted=%v pinned=%v list=%v", untrusted, pinned, list)
	}

	riskyYAML := `
steps:
  - uses: actions/checkout@v4
  - uses: thirdparty-org/deploy-tool@main
`
	untrusted, pinned, list = InspectWorkflowUses(riskyYAML)
	if !untrusted || pinned || len(list) != 1 || list[0] != "thirdparty-org/deploy-tool@main" {
		t.Fatalf("expected untrusted unpinned detection; got untrusted=%v pinned=%v list=%v", untrusted, pinned, list)
	}
}

func TestParseSBOMDocumentCycloneDXAndSPDX(t *testing.T) {
	cdx := []byte(`{
		"bomFormat": "CycloneDX",
		"specVersion": "1.5",
		"metadata": {"component": {"name": "checkout-service", "version": "2.1.0"}},
		"components": [
			{"name": "log4j-core", "version": "2.14.1", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "licenses": [{"license": {"id": "Apache-2.0"}}], "supplier": {"name": "Apache"}},
			{"name": "lodash", "version": "4.17.21", "purl": "pkg:npm/lodash@4.17.21", "licenses": [{"license": {"id": "MIT"}}]}
		]
	}`)
	parsed, err := ParseSBOMDocument(cdx, "")
	if err != nil {
		t.Fatalf("ParseSBOMDocument(CycloneDX) failed: %v", err)
	}
	if parsed.Format != "cyclonedx" || parsed.ArtifactName != "checkout-service" || parsed.ComponentCount != 2 || parsed.LicenseCount != 2 || parsed.SupplierCount != 1 {
		t.Fatalf("unexpected CycloneDX summary: %+v", parsed)
	}
	if parsed.Dependencies[0].Ecosystem != "maven" || parsed.Dependencies[1].Ecosystem != "npm" {
		t.Fatalf("unexpected ecosystems: %+v", parsed.Dependencies)
	}

	spdx := []byte(`{
		"spdxVersion": "SPDX-2.3",
		"name": "github.com/acme/backend",
		"packages": [
			{"name": "github.com/gin-gonic/gin", "versionInfo": "v1.10.0", "licenseConcluded": "MIT", "supplier": "Organization: Gin", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:golang/github.com/gin-gonic/gin@v1.10.0"}]}
		]
	}`)
	parsedSPDX, err := ParseSBOMDocument(spdx, "")
	if err != nil {
		t.Fatalf("ParseSBOMDocument(SPDX) failed: %v", err)
	}
	if parsedSPDX.Format != "spdx" || parsedSPDX.ComponentCount != 1 || parsedSPDX.Dependencies[0].Ecosystem != "go" {
		t.Fatalf("unexpected SPDX summary: %+v", parsedSPDX)
	}

	if _, err := ParseSBOMDocument([]byte(`{"hello":"world"}`), ""); err == nil {
		t.Fatalf("expected unrecognized JSON to fail ParseSBOMDocument")
	}
}

func TestTestSCRepositoryGitHubAndGitLab(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/acme/api":
			if r.Header.Get("Authorization") != "Bearer gh-token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"full_name":"acme/api","default_branch":"main","language":"Go","private":true}`))
		case "/projects/acme%2Fweb", "/projects/acme/web":
			if r.Header.Get("PRIVATE-TOKEN") != "gl-token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"path_with_namespace":"acme/web","default_branch":"main","visibility":"private"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	res, err := TestSCRepository(context.Background(), "github", "acme", "api", SCCredentials{
		APIBaseURL:  srv.URL,
		AccessToken: "gh-token",
	})
	if err != nil || !res.Connected || res.DefaultBranch != "main" || res.Language != "Go" {
		t.Fatalf("GitHub TestSCRepository failed: res=%+v err=%v", res, err)
	}

	resGL, err := TestSCRepository(context.Background(), "gitlab", "acme", "web", SCCredentials{
		APIBaseURL:  srv.URL,
		AccessToken: "gl-token",
	})
	if err != nil || !resGL.Connected || !resGL.IsPrivate {
		t.Fatalf("GitLab TestSCRepository failed: res=%+v err=%v", resGL, err)
	}

	if _, err := TestSCRepository(context.Background(), "github", "acme", "api", SCCredentials{
		APIBaseURL:  srv.URL,
		AccessToken: "bad-token",
	}); err == nil {
		t.Fatalf("expected bad token to fail TestSCRepository")
	}
}
