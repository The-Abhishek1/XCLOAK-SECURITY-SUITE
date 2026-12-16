package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"xcloak-agent-desktop/models"
)

const packageSurveyPath = "/api/agents/packages?snapshot=by_source"

var packageCollectionMu sync.Mutex

type packageProbe struct {
	source string
	read   func() ([]models.Package, error)
}

func runPackageSurvey(agentID int, probes []packageProbe) error {
	packageCollectionMu.Lock()
	defer packageCollectionMu.Unlock()
	var survey models.PackageSurvey
	var failed []string
	var collected int
	for _, probe := range probes {
		packages, err := probe.read()
		source := models.PackageSource{Source: probe.source, State: "collected", Packages: []models.Package{}}
		switch {
		case errors.Is(err, exec.ErrNotFound):
			source.State = "unavailable"
		case err != nil:
			source.State = "failed"
			failed = append(failed, probe.source)
		default:
			collected++
			seen := make(map[[3]string]bool)
			for _, pkg := range packages {
				key := [3]string{pkg.PackageName, pkg.Version, pkg.Architecture}
				if seen[key] {
					continue
				}
				seen[key] = true
				pkg.AgentID, pkg.Source = agentID, probe.source
				source.Packages = append(source.Packages, pkg)
			}
		}
		survey.Sources = append(survey.Sources, source)
	}
	if err := uploadInventory(packageSurveyPath, survey); err != nil {
		return err
	}
	if len(failed) != 0 {
		return fmt.Errorf("package inventory incomplete: %s", strings.Join(failed, ", "))
	}
	if collected == 0 {
		return errInventoryUnavailable
	}
	return nil
}

func runPackageCommand(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	output, err := cmd.Output()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return output, err
}
