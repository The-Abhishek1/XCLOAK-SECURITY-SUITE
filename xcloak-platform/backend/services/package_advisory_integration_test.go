//go:build integration

package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lib/pq"

	"xcloak-platform/database"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
	"xcloak-platform/testenv"
)

func TestPackageAdvisoryAssessment(t *testing.T) {
	owner := testenv.SetupDB(t)
	t.Cleanup(func() { owner.Close() })
	testenv.LoadFixtures(t, owner)
	dsn := testenv.DSN()
	if strings.HasPrefix(dsn, "postgres") {
		var err error
		dsn, err = pq.ParseURL(dsn)
		if err != nil {
			t.Fatal(err)
		}
	}
	app, err := sql.Open("postgres", dsn+" role=xcloak_app")
	if err != nil {
		t.Fatal(err)
	}
	previous := database.DB
	database.DB = app
	t.Cleanup(func() { database.DB = previous; app.Close() })

	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := owner.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE agents SET os='Debian GNU/Linux 12 (bookworm)' WHERE id=1`)
	exec(`INSERT INTO vulnerabilities (agent_id, tenant_id, source, name) VALUES (1,1,'nessus','Imported fixture')`)

	ctx := context.Background()
	save := func(state, sourceVersion string) error {
		dpkg := models.PackageSource{Source: "dpkg", State: state}
		if state == "collected" {
			dpkg.Packages = []models.Package{
				{PackageName: "fixture-tool", Version: "2.1+b1", Architecture: "amd64", SourcePackage: "fixture-src", SourceVersion: sourceVersion},
				{PackageName: "fixture-tool", Version: "2.1+b1", Architecture: "i386", SourcePackage: "fixture-src", SourceVersion: sourceVersion},
			}
		}
		return repositories.SavePackageSurvey(ctx, 1, 1, models.PackageSurvey{Sources: []models.PackageSource{
			dpkg, {Source: "snap", State: "collected", Packages: []models.Package{{PackageName: "fixture-snap", Version: "3"}}},
		}})
	}
	if err := save("collected", ""); err != nil {
		t.Fatal(err)
	}

	var mode string
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/querybatch":
			var body struct{ Queries []osvQuery }
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Queries) != 1 {
				t.Errorf("invalid OSV batch: %+v, %v", body, err)
				w.WriteHeader(400)
				return
			}
			query := body.Queries[0]
			if query.Package.Name != "fixture-src" || query.Package.Ecosystem != "Debian:12" || query.Version != "2.1" {
				t.Errorf("incorrect advisory coordinates: %+v", query)
			}
			switch mode {
			case "missing":
				w.WriteHeader(503)
			case "empty":
				fmt.Fprint(w, `{"results":[{}]}`)
			default:
				if query.PageToken == "" {
					fmt.Fprint(w, `{"results":[{"next_page_token":"next"}]}`)
				} else if query.PageToken == "next" {
					fmt.Fprint(w, `{"results":[{"vulns":[{"id":"DSA-99999-1"}]}]}`)
				} else {
					w.WriteHeader(400)
				}
			}
		case "/vulns/DSA-99999-1":
			ecosystem := "Debian:12"
			if mode == "mismatch" {
				ecosystem = "Debian:13"
			}
			if mode == "changed" {
				if err := save("collected", "2.1"); err != nil {
					t.Error(err)
					w.WriteHeader(500)
					return
				}
			}
			fmt.Fprintf(w, `{"id":"DSA-99999-1","summary":"Fixture advisory","affected":[{"package":{"name":"fixture-src","ecosystem":%q}}]}`, ecosystem)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(provider.Close)
	client := osvProvider{base: provider.URL, client: provider.Client()}
	run := func(next, coverage string) models.PackageAdvisoryScan {
		t.Helper()
		mode = next
		result, err := scanAgentPackages(ctx, 1, 1, client)
		if err != nil || result.Coverage != coverage {
			t.Fatalf("scan %s: %+v, %v", next, result, err)
		}
		return result
	}
	read := func() models.PackageAdvisoryView {
		t.Helper()
		view, err := repositories.GetPackageAdvisoryView(ctx, 1, 1)
		if err != nil {
			t.Fatal(err)
		}
		return view
	}

	run("missing-source", "source_metadata_missing")
	if err := save("collected", "2.1"); err != nil {
		t.Fatal(err)
	}
	scan := run("healthy", "advisory")
	if scan.Packages != 3 || scan.Checked != 2 || scan.Matches != 1 {
		t.Fatalf("unexpected coverage counts: %+v", scan)
	}
	view := read()
	if len(view.Findings) != 2 || view.LastComplete == nil || view.InventoryChanged {
		t.Fatalf("unexpected initial view: %+v", view)
	}
	var findingID int
	for _, finding := range view.Findings {
		if finding.Source == models.PackageAdvisorySource {
			findingID = finding.ID
			if finding.Severity != "unknown" || finding.CVSSScore != 0 || finding.PackageVersion != "2.1+b1" {
				t.Fatalf("incorrect finding: %+v", finding)
			}
		}
	}
	if findingID == 0 {
		t.Fatal("managed finding missing")
	}
	exec(`UPDATE vulnerabilities SET patch_status='investigating' WHERE id=$1`, findingID)
	run("retry", "advisory")
	var patchStatus string
	if err := owner.QueryRow(`SELECT patch_status FROM vulnerabilities WHERE id=$1`, findingID).Scan(&patchStatus); err != nil || patchStatus != "investigating" {
		t.Fatalf("patch status %q: %v", patchStatus, err)
	}

	if err := save("failed", ""); err != nil {
		t.Fatal(err)
	}
	run("failed-dpkg", "inventory_incomplete")
	if view := read(); !view.InventoryChanged || len(view.Findings) != 2 {
		t.Fatalf("failed inventory masked previous findings: %+v", view)
	}
	if err := save("collected", "2.1"); err != nil {
		t.Fatal(err)
	}
	run("missing", "advisory_unavailable")
	run("mismatch", "advisory_incomplete")
	run("changed", "inventory_changed")
	view = read()
	if len(view.Findings) != 2 || !view.InventoryChanged || view.LastComplete == nil || view.LastAttempt.Coverage != "inventory_changed" {
		t.Fatalf("failed attempt overwrote successful scan: %+v", view)
	}
	if _, err := scanAgentPackages(ctx, 1, 2, client); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("cross-tenant scan: %v", err)
	}
	run("empty", "advisory")
	view = read()
	if len(view.Findings) != 1 || view.Findings[0].Source != "nessus" || view.InventoryChanged || view.LastComplete == nil || view.LastComplete.Matches != 0 {
		t.Fatalf("zero-match result removed an import or left an old advisory: %+v", view)
	}
}
