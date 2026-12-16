//go:build !windows

package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"xcloak-agent-desktop/models"
)

func CollectPackages(agentID int) error {
	return runPackageSurvey(agentID, []packageProbe{
		{"dpkg", collectDpkg},
		{"rpm", collectRPM},
		{"pacman", collectPacman},
		{"snap", collectSnap},
		{"flatpak", collectFlatpak},
		{"pip", collectPip},
	})
}

func collectDpkg() ([]models.Package, error) {
	out, err := runPackageCommand("dpkg-query", "-W", "-f=${db:Status-Status}\t${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n")
	if err != nil {
		return nil, err
	}
	return parsePackageRows(string(out), "dpkg")
}

func collectRPM() ([]models.Package, error) {
	out, err := runPackageCommand("rpm", "-qa", "--queryformat", "%{NAME}\t%{EPOCHNUM}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n")
	if err != nil {
		return nil, err
	}
	return parsePackageRows(string(out), "rpm")
}

func collectPacman() ([]models.Package, error) {
	out, err := runPackageCommand("pacman", "-Q")
	if err != nil {
		return nil, err
	}
	return parsePackageRows(string(out), "pacman")
}

func collectSnap() ([]models.Package, error) {
	out, err := runPackageCommand("snap", "list")
	var exit *exec.ExitError
	if errors.As(err, &exit) && strings.Contains(string(exit.Stderr), "No snaps are installed") {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return parsePackageRows(string(out), "snap")
}

func collectFlatpak() ([]models.Package, error) {
	out, err := runPackageCommand("flatpak", "list", "--columns=application,version,arch")
	if err != nil {
		return nil, err
	}
	return parsePackageRows(string(out), "flatpak")
}

func collectPip() ([]models.Package, error) {
	args := []string{"--disable-pip-version-check", "list", "--format=json"}
	out, err := runPackageCommand("pip3", args...)
	if errors.Is(err, exec.ErrNotFound) {
		out, err = runPackageCommand("pip", args...)
	}
	if err != nil {
		return nil, err
	}
	var entries []struct{ Name, Version string }
	if json.Unmarshal(out, &entries) != nil || entries == nil {
		return nil, errors.New("invalid pip package inventory")
	}
	packages := make([]models.Package, 0, len(entries))
	for _, item := range entries {
		if item.Name == "" || item.Version == "" {
			return nil, errors.New("incomplete pip package record")
		}
		packages = append(packages, models.Package{PackageName: item.Name, Version: item.Version})
	}
	return packages, nil
}

func parsePackageRows(output, source string) ([]models.Package, error) {
	var packages []models.Package
	hasSnapHeader := false
	for index, line := range strings.Split(output, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(strings.TrimSuffix(line, "\r"), "\t")
		var pkg models.Package
		switch source {
		case "dpkg":
			if len(fields) != 6 {
				return nil, fmt.Errorf("invalid dpkg package row %d", index+1)
			}
			if fields[0] != "installed" {
				continue
			}
			pkg.PackageName, pkg.Version, pkg.Architecture = fields[1], fields[2], fields[3]
			pkg.SourcePackage, pkg.SourceVersion = fields[4], fields[5]
		case "rpm":
			if len(fields) != 4 {
				return nil, fmt.Errorf("invalid rpm package row %d", index+1)
			}
			pkg.PackageName, pkg.Version, pkg.Architecture = fields[0], fields[2], fields[3]
			if fields[1] != "" && fields[1] != "0" && fields[1] != "(none)" {
				pkg.Version = fields[1] + ":" + pkg.Version
			}
		case "pacman":
			fields = strings.Fields(line)
			if len(fields) != 2 {
				return nil, fmt.Errorf("invalid pacman package row %d", index+1)
			}
			pkg.PackageName, pkg.Version = fields[0], fields[1]
		case "snap":
			fields = strings.Fields(line)
			if !hasSnapHeader {
				if len(fields) < 2 || fields[0] != "Name" || fields[1] != "Version" {
					return nil, errors.New("invalid snap package header")
				}
				hasSnapHeader = true
				continue
			}
			if len(fields) < 2 {
				return nil, fmt.Errorf("invalid snap package row %d", index+1)
			}
			pkg.PackageName, pkg.Version = fields[0], fields[1]
		case "flatpak":
			if len(fields) != 3 {
				return nil, fmt.Errorf("invalid flatpak package row %d", index+1)
			}
			pkg.PackageName, pkg.Version, pkg.Architecture = fields[0], fields[1], fields[2]
		}
		pkg.PackageName, pkg.Version, pkg.Architecture =
			strings.TrimSpace(pkg.PackageName), strings.TrimSpace(pkg.Version), strings.TrimSpace(pkg.Architecture)
		if pkg.PackageName == "" || (pkg.Version == "" && source != "flatpak") {
			return nil, fmt.Errorf("incomplete %s package row %d", source, index+1)
		}
		packages = append(packages, pkg)
	}
	return packages, nil
}
