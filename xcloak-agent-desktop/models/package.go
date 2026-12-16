package models

type Package struct {
	AgentID       int    `json:"agent_id"`
	PackageName   string `json:"package_name"`
	Version       string `json:"version"`
	Source        string `json:"source,omitempty"`
	Architecture  string `json:"architecture,omitempty"`
	SourcePackage string `json:"source_package,omitempty"`
	SourceVersion string `json:"source_version,omitempty"`
}

type PackageSurvey struct {
	Sources []PackageSource `json:"sources"`
}

type PackageSource struct {
	Source   string    `json:"source"`
	State    string    `json:"state"`
	Packages []Package `json:"packages"`
}
