package services

import (
	"context"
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
