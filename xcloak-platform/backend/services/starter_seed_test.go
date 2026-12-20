package services

import (
	"context"
	"strings"
	"testing"
)

func TestStarterPGArray(t *testing.T) {
	if got := starterPGArray(nil); got != "{}" {
		t.Fatalf("empty array = %q, want {}", got)
	}
	got := starterPGArray([]string{"APT28", `Fancy "Bear"`})
	want := `{"APT28","Fancy \"Bear\""}`
	if got != want {
		t.Fatalf("starterPGArray = %q, want %q", got, want)
	}
}

func TestSeedStarterPackNoopOnInvalidTenant(t *testing.T) {
	counts, err := SeedStarterPack(context.Background(), 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if counts.YARARules != 0 || counts.Playbooks != 0 {
		t.Fatalf("expected zero counts, got %+v", counts)
	}
}

func TestStarterYARARulesWellFormed(t *testing.T) {
	rules := starterYARARules()
	if len(rules) < 25 {
		t.Fatalf("expected at least 25 starter YARA rules, got %d", len(rules))
	}
	seen := make(map[string]bool, len(rules))
	for _, r := range rules {
		if seen[r.name] {
			t.Fatalf("duplicate starter YARA rule: %s", r.name)
		}
		seen[r.name] = true
		if !strings.Contains(r.content, "rule "+r.name+" {") {
			t.Errorf("YARA rule %q header mismatch", r.name)
		}
		if !strings.Contains(r.content, "strings:") || !strings.Contains(r.content, "condition:") {
			t.Errorf("YARA rule %q missing strings or condition section", r.name)
		}
		if strings.Contains(r.content, "??") {
			t.Errorf("YARA rule %q uses wildcard hex unsupported by pure-Go matcher", r.name)
		}
	}
}
