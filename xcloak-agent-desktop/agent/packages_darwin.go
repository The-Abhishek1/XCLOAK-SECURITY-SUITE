//go:build darwin

package agent

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"xcloak-agent-desktop/models"
)

// CollectPackages surveys installed macOS applications, Homebrew formulae/casks,
// Apple pkgutil receipts, and Python pip packages.
func CollectPackages(agentID int) error {
	return runPackageSurvey(agentID, []packageProbe{
		{"macos_apps", collectMacOSApps},
		{"homebrew", collectMacOSBrewFormulae},
		{"homebrew_cask", collectMacOSBrewCasks},
		{"pkgutil", collectMacOSPkgutil},
		{"pip", collectMacOSPip},
	})
}

func collectMacOSApps() ([]models.Package, error) {
	dirs := []string{"/Applications", "/System/Applications"}
	var pkgs []models.Package
	seen := make(map[string]bool)

	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if !strings.HasSuffix(entry.Name(), ".app") {
				continue
			}
			plistPath := filepath.Join(dir, entry.Name(), "Contents", "Info.plist")
			data, err := os.ReadFile(plistPath)
			if err != nil {
				continue
			}
			// Convert binary plists via plutil when needed.
			if len(data) >= 6 && string(data[:6]) == "bplist" {
				if xmlBytes, convErr := runPackageCommand("plutil", "-convert", "xml1", "-o", "-", plistPath); convErr == nil {
					data = xmlBytes
				}
			}
			bundleID, name, version := parseMacOSAppInfoPlist(data)
			if name == "" {
				name = strings.TrimSuffix(entry.Name(), ".app")
			}
			if version == "" {
				version = "unknown"
			}
			key := name + "@" + version
			if seen[key] {
				continue
			}
			seen[key] = true
			pkgs = append(pkgs, models.Package{
				PackageName:   name,
				Version:       version,
				Source:        "macos_apps",
				SourcePackage: bundleID,
			})
		}
	}
	return pkgs, nil
}

func collectMacOSBrewFormulae() ([]models.Package, error) {
	out, err := runPackageCommand("brew", "list", "--formula", "--versions")
	if err != nil {
		return nil, err
	}
	return parseMacOSBrewVersions(string(out), "homebrew"), nil
}

func collectMacOSBrewCasks() ([]models.Package, error) {
	out, err := runPackageCommand("brew", "list", "--cask", "--versions")
	if err != nil {
		return nil, err
	}
	return parseMacOSBrewVersions(string(out), "homebrew_cask"), nil
}

func collectMacOSPkgutil() ([]models.Package, error) {
	out, err := runPackageCommand("pkgutil", "--pkgs")
	if err != nil {
		return nil, err
	}
	var pkgs []models.Package
	for _, line := range strings.Split(string(out), "\n") {
		id := strings.TrimSpace(line)
		if id == "" {
			continue
		}
		version := "installed"
		if info, err := runPackageCommand("pkgutil", "--pkg-info", id); err == nil {
			if _, v := parseMacOSPkgInfo(string(info)); v != "" {
				version = v
			}
		}
		pkgs = append(pkgs, models.Package{
			PackageName: id,
			Version:     version,
			Source:      "pkgutil",
		})
	}
	return pkgs, nil
}

func collectMacOSPip() ([]models.Package, error) {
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
	pkgs := make([]models.Package, 0, len(entries))
	for _, item := range entries {
		if item.Name == "" || item.Version == "" {
			continue
		}
		pkgs = append(pkgs, models.Package{PackageName: item.Name, Version: item.Version, Source: "pip"})
	}
	return pkgs, nil
}
