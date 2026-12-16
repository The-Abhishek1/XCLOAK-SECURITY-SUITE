package agent

import (
	"errors"
	"os/exec"
	"strings"

	"golang.org/x/sys/windows/registry"
	"xcloak-agent-desktop/models"
)

func CollectPackages(agentID int) error {
	return runPackageSurvey(agentID, []packageProbe{
		{"registry", collectUninstallRegistry},
		{"appx", collectAppX},
	})
}

func collectUninstallRegistry() ([]models.Package, error) {
	const path = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
	var packages []models.Package
	for _, location := range []struct {
		root registry.Key
		view uint32
	}{
		{registry.LOCAL_MACHINE, registry.WOW64_64KEY},
		{registry.LOCAL_MACHINE, registry.WOW64_32KEY},
		{registry.CURRENT_USER, 0},
	} {
		found, err := readUninstallRegistry(location.root, path, location.view)
		if err != nil {
			return nil, err
		}
		packages = append(packages, found...)
	}
	return packages, nil
}

func readUninstallRegistry(root registry.Key, path string, view uint32) ([]models.Package, error) {
	parent, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS|view)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	names, err := parent.ReadSubKeyNames(0)
	if err != nil {
		return nil, err
	}
	var packages []models.Package
	for _, name := range names {
		entry, err := registry.OpenKey(parent, name, registry.QUERY_VALUE|view)
		if errors.Is(err, registry.ErrNotExist) {
			continue // The program may have been uninstalled during enumeration.
		}
		if err != nil {
			return nil, err
		}
		label, _, labelErr := entry.GetStringValue("DisplayName")
		version, _, versionErr := entry.GetStringValue("DisplayVersion")
		entry.Close()
		if errors.Is(labelErr, registry.ErrNotExist) || errors.Is(labelErr, registry.ErrUnexpectedType) {
			continue
		}
		if labelErr != nil {
			return nil, labelErr
		}
		if versionErr != nil && !errors.Is(versionErr, registry.ErrNotExist) && !errors.Is(versionErr, registry.ErrUnexpectedType) {
			return nil, versionErr
		}
		if label = strings.TrimSpace(label); label != "" {
			packages = append(packages, models.Package{PackageName: label, Version: strings.TrimSpace(version)})
		}
	}
	return packages, nil
}

func collectAppX() ([]models.Package, error) {
	const script = `
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
if (-not (Get-Command Get-AppxPackage -ErrorAction SilentlyContinue)) { exit 42 }
$rows = @(Get-AppxPackage | Select-Object Name,@{Name='Version';Expression={[string]$_.Version}},@{Name='Architecture';Expression={[string]$_.Architecture}})
ConvertTo-Json -InputObject $rows -Compress
`
	output, err := runPackageCommand("powershell", "-NoProfile", "-NonInteractive", "-Command", script)
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 42 {
		return nil, exec.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return parseAppXPackages(output)
}
