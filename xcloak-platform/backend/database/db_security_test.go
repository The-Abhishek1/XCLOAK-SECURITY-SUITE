package database

import "testing"

func TestValidateSaasDBConfig(t *testing.T) {
	// Self-hosted (non-SaaS) permits fallback to DB_USER.
	if err := ValidateSaasDBConfig(false, "", "postgres", "change_me_in_production"); err != nil {
		t.Fatalf("non-SaaS should allow fallback, got: %v", err)
	}

	// SaaS mode must reject empty APP_DB_USER.
	if err := ValidateSaasDBConfig(true, "", "postgres", "strong-secret-pw"); err == nil {
		t.Fatal("SaaS mode must reject empty APP_DB_USER")
	}

	// SaaS mode must reject APP_DB_USER == DB_USER.
	if err := ValidateSaasDBConfig(true, "postgres", "postgres", "strong-secret-pw"); err == nil {
		t.Fatal("SaaS mode must reject APP_DB_USER == DB_USER")
	}

	// SaaS mode must reject default/empty password.
	if err := ValidateSaasDBConfig(true, "xcloak_app", "postgres", "change_me_in_production"); err == nil {
		t.Fatal("SaaS mode must reject default password")
	}
	if err := ValidateSaasDBConfig(true, "xcloak_app", "postgres", ""); err == nil {
		t.Fatal("SaaS mode must reject empty APP_DB_PASSWORD")
	}

	// SaaS mode accepts distinct least-privilege role + strong password.
	if err := ValidateSaasDBConfig(true, "xcloak_app", "postgres", "strong-random-password-32chars"); err != nil {
		t.Fatalf("valid SaaS DB config rejected: %v", err)
	}
}
