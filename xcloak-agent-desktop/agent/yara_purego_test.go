package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPureGoYaraDetectsEICARAndMultiCondition(t *testing.T) {
	dir := t.TempDir()
	eicarFile := filepath.Join(dir, "eicar.txt")
	if err := os.WriteFile(eicarFile, []byte(`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`), 0644); err != nil {
		t.Fatal(err)
	}
	ruleFile := filepath.Join(dir, "rules.yar")
	ruleSrc := `
rule EICAR_Test_File {
  meta:
    description = "Standard EICAR anti-malware test string"
    severity = "high"
  strings:
    $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
  condition:
    $eicar
}
rule ShouldNotMatch {
  strings:
    $a = "stratum+tcp://" nocase
    $b = "xmrig" nocase
  condition:
    2 of them
}
`
	if err := os.WriteFile(ruleFile, []byte(ruleSrc), 0644); err != nil {
		t.Fatal(err)
	}

	matches := runYaraPureGo(2, []string{ruleFile}, eicarFile, false)
	if len(matches) != 1 {
		t.Fatalf("expected 1 EICAR match, got %d (%+v)", len(matches), matches)
	}
	if matches[0].RuleName != "EICAR_Test_File" || matches[0].Severity != "high" || matches[0].FileHash == "" {
		t.Fatalf("unexpected match payload: %+v", matches[0])
	}
}
