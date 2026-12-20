package services

import "testing"

func TestFormatFromHeaderAndEnvelopeAddr(t *testing.T) {
	cases := []struct {
		in       string
		wantHdr  string
		wantAddr string
	}{
		{"alerts@company.com", "Xcloak Security <alerts@company.com>", "alerts@company.com"},
		{"  alerts@company.com  ", "Xcloak Security <alerts@company.com>", "alerts@company.com"},
		{"Xcloak Alerts <alerts@company.com>", "Xcloak Alerts <alerts@company.com>", "alerts@company.com"},
		{"SOC Team <soc@example.org>", "SOC Team <soc@example.org>", "soc@example.org"},
	}
	for _, tc := range cases {
		if got := formatFromHeader(tc.in); got != tc.wantHdr {
			t.Errorf("formatFromHeader(%q) = %q, want %q", tc.in, got, tc.wantHdr)
		}
		if got := envelopeAddr(tc.in); got != tc.wantAddr {
			t.Errorf("envelopeAddr(%q) = %q, want %q", tc.in, got, tc.wantAddr)
		}
	}
}
