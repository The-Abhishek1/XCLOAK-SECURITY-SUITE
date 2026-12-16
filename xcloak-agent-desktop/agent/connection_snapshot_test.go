package agent

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWindowsSocketTableUsesOnlyCompleteSocketRows(t *testing.T) {
	const header = "Active Connections\r\n\r\n  Proto Local Address Foreign Address State PID\r\n"
	rows, err := parseWindowsSocketTable(header+
		" TCP [fe80::1%3]:443 [fe80::2%3]:60000 ESTABLISHED 321\r\n"+
		" UDP 0.0.0.0:5353 *:* 456\r\n", 7)
	if err != nil || len(rows) != 2 || rows[0].AgentID != 7 || rows[0].PID != 321 ||
		rows[0].LocalAddress != "[fe80::1%3]:443" || rows[1].State != "UNCONNECTED" || rows[1].RemoteAddress != "*:*" {
		t.Fatalf("incorrect netstat rows: %+v, %v", rows, err)
	}
	if rows, err := parseWindowsSocketTable(header, 7); err != nil || len(rows) != 0 {
		t.Fatalf("empty netstat output: %+v, %v", rows, err)
	}
	for _, payload := range []string{"unexpected output", header + "TCP 127.0.0.1:443 truncated", header + "UDP 0.0.0.0:5353 *:* none"} {
		if rows, err := parseWindowsSocketTable(payload, 7); err == nil || len(rows) != 0 {
			t.Fatalf("accepted invalid netstat output: %+v, %v", rows, err)
		}
	}
}

func TestEmptyConnectionSnapshotNeedsExplicitReceipt(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if err := SaveToken("connection-fixture"); err != nil {
		t.Fatal(err)
	}
	replies := make(chan string, 2)
	replies <- `{"message":"Connections Received"}`
	replies <- `{"message":"Connections Received","snapshot_saved":true}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != "[]" || r.URL.RequestURI() != completeConnectionSnapshotPath ||
			r.Header.Get("Authorization") != "Bearer connection-fixture" {
			t.Errorf("invalid empty snapshot upload: %s, %s, %v", r.URL, body, err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, <-replies)
	}))
	defer server.Close()
	t.Setenv("SERVER_URL", server.URL)
	if err := uploadConnectionSnapshot(nil); !errors.Is(err, errCollectorUpload) {
		t.Fatalf("legacy server silently acknowledged an empty snapshot: %v", err)
	}
	if err := uploadConnectionSnapshot(nil); err != nil {
		t.Fatal(err)
	}
}
