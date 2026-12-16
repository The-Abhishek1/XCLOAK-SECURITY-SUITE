package models

import "time"

type Package struct {
	ID            int       `json:"id"`
	AgentID       int       `json:"agent_id"`
	PackageName   string    `json:"package_name"`
	Version       string    `json:"version"`
	Source        string    `json:"source,omitempty"`
	Architecture  string    `json:"architecture,omitempty"`
	SourcePackage string    `json:"source_package,omitempty"`
	SourceVersion string    `json:"source_version,omitempty"`
	CollectedAt   time.Time `json:"collected_at"`
}

type PackageSurvey struct {
	Sources []PackageSource `json:"sources"`
}

type PackageSource struct {
	Source   string    `json:"source"`
	State    string    `json:"state"`
	Packages []Package `json:"packages"`
}

type PackageSourceHealth struct {
	State       string     `json:"state"`
	CheckedAt   time.Time  `json:"checked_at"`
	LastSuccess *time.Time `json:"last_success_at,omitempty"`
}

type PackageInventorySnapshot struct {
	InventorySnapshotPage
	Packages []Package                      `json:"packages"`
	Sources  map[string]PackageSourceHealth `json:"sources,omitempty"`
}
