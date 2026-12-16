package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"

	"xcloak-agent-desktop/models"
)

func parseAppXPackages(output []byte) ([]models.Package, error) {
	var rows []struct{ Name, Version, Architecture string }
	if json.Unmarshal(bytes.TrimPrefix(output, []byte{0xef, 0xbb, 0xbf}), &rows) != nil || rows == nil {
		return nil, errors.New("invalid AppX package inventory")
	}
	packages := make([]models.Package, 0, len(rows))
	for _, row := range rows {
		name, version := strings.TrimSpace(row.Name), strings.TrimSpace(row.Version)
		if name == "" || version == "" {
			return nil, errors.New("incomplete AppX package record")
		}
		packages = append(packages, models.Package{
			PackageName: name, Version: version, Architecture: strings.TrimSpace(row.Architecture),
		})
	}
	return packages, nil
}
