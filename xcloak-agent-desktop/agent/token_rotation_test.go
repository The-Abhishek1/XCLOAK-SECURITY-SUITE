package agent

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"
)

func TestReplacementTokenMatchesLocalAgent(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XCLOAK_INSECURE_SKIP_VERIFY", "false")
	hostname, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	replacement := strings.Repeat("ab", 32)
	wrongMachine := strings.Repeat("cd", 32)
	original := strings.Repeat("ef", 32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/agents/me" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		machine := deriveMachineID(hostname)
		switch r.Header.Get("Authorization") {
		case "Bearer " + wrongMachine:
			machine = "fixture-for-a-different-machine"
		case "Bearer " + replacement:
		default:
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if err := json.NewEncoder(w).Encode(agentIdentity{AgentID: 17, MachineID: machine}); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	t.Setenv("SERVER_URL", server.URL)

	if err := SaveToken(original); err != nil {
		t.Fatal(err)
	}
	if _, err := ResumeSession(); !errors.Is(err, ErrSavedTokenRejected) {
		t.Fatalf("the revoked credential returned %v", err)
	}
	for _, attempt := range []struct {
		name  string
		token string
		id    int
	}{
		{"wrong ID", replacement, 18},
		{"wrong machine", wrongMachine, 17},
		{"revoked", original, 17},
		{"malformed", "not-a-token", 17},
	} {
		t.Run(attempt.name, func(t *testing.T) {
			if err := ReplaceToken(attempt.token, attempt.id); err == nil {
				t.Fatal("unexpectedly accepted the replacement")
			}
			if LoadToken() != original {
				t.Fatal("an unsuccessful replacement changed local state")
			}
		})
	}
	if err := ReplaceToken(replacement+"\n", 17); err != nil {
		t.Fatal(err)
	}
	if id, err := ResumeSession(); id != 17 || err != nil {
		t.Fatalf("resume after replacement returned agent %d: %v", id, err)
	}
	if stat, err := os.Stat(tokenPath()); err != nil {
		t.Fatal(err)
	} else if runtime.GOOS != "windows" && stat.Mode().Perm()&0077 != 0 {
		t.Fatalf("saved credential has mode %o", stat.Mode().Perm())
	}
}
