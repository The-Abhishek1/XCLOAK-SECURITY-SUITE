package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"

	"xcloak-agent-desktop/models"
)

func TestPackageSurveySendsSourceOutcomesAndDeduplicatesExactRows(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if err := SaveToken("package-survey-fixture"); err != nil {
		t.Fatal(err)
	}
	requests := make(chan models.PackageSurvey, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != packageSurveyPath || r.Header.Get("Authorization") != "Bearer package-survey-fixture" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var survey models.PackageSurvey
		if err := json.NewDecoder(r.Body).Decode(&survey); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		requests <- survey
		fmt.Fprint(w, `{"message":"Packages Received","survey_saved":true}`)
	}))
	defer server.Close()
	t.Setenv("SERVER_URL", server.URL)
	amd64 := models.Package{PackageName: "fixture", Version: "1.0", Architecture: "amd64"}
	i386 := models.Package{PackageName: "fixture", Version: "1.0", Architecture: "i386"}
	err := runPackageSurvey(7, []packageProbe{
		{"dpkg", func() ([]models.Package, error) { return []models.Package{amd64, amd64, i386}, nil }},
		{"rpm", func() ([]models.Package, error) { return nil, errors.New("fixture read failed") }},
		{"pacman", func() ([]models.Package, error) { return nil, exec.ErrNotFound }},
		{"pip", func() ([]models.Package, error) { return nil, nil }},
	})
	if err == nil || !strings.Contains(err.Error(), "rpm") {
		t.Fatalf("partial survey did not report its source failure: %v", err)
	}
	select {
	case survey := <-requests:
		if len(survey.Sources) != 4 || len(survey.Sources[0].Packages) != 2 ||
			survey.Sources[0].Packages[1].AgentID != 7 || survey.Sources[1].State != "failed" ||
			survey.Sources[2].State != "unavailable" || survey.Sources[3].State != "collected" ||
			survey.Sources[3].Packages == nil {
			t.Fatalf("incorrect package survey: %+v", survey)
		}
	default:
		t.Fatal("package survey upload was not received")
	}
}

func TestAppXPackageInventoryRejectsIncompleteOutput(t *testing.T) {
	rows, err := parseAppXPackages([]byte(`[{"Name":"Fixture.App","Version":"3.2.1","Architecture":"X64"}]`))
	if err != nil || len(rows) != 1 || rows[0].Architecture != "X64" {
		t.Fatalf("incorrect AppX inventory: %+v, %v", rows, err)
	}
	for _, value := range []string{`null`, `[{"Name":"empty version"}]`, `[{"Version":"2.1"}]`} {
		if _, err := parseAppXPackages([]byte(value)); err == nil {
			t.Fatalf("invalid AppX output accepted: %s", value)
		}
	}
}
