package services

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEncryptBackupBytes(t *testing.T) {
	t.Setenv("BACKUP_ENCRYPTION_KEY", "test-backup-secret-key-32-bytes!!")
	plain := []byte("PGDMP-synthetic-backup-payload")
	enc, err := EncryptBackupBytes(plain)
	if err != nil {
		t.Fatalf("EncryptBackupBytes failed: %v", err)
	}
	if !strings.HasPrefix(string(enc), "XCLKBKP1") {
		t.Fatalf("expected XCLKBKP1 magic header, got %q", string(enc[:8]))
	}
	if len(enc) <= len(plain)+8+12 {
		t.Fatalf("encrypted output too short: %d", len(enc))
	}
}

func TestUploadAndTestS3BackupStorage(t *testing.T) {
	var gotMethod, gotPath, gotAuth string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := BackupCloudConfig{
		Provider:  "s3",
		Bucket:    "sec-backups",
		Region:    "us-east-1",
		Endpoint:  srv.URL,
		Prefix:    "xcloak/prod",
		AccessKey: "AKIAEXAMPLE",
		SecretKey: "secret-key-example",
	}

	if err := TestBackupCloudConnection(context.Background(), cfg); err != nil {
		t.Fatalf("TestBackupCloudConnection failed: %v", err)
	}
	if gotMethod != http.MethodHead || gotPath != "/sec-backups" {
		t.Fatalf("unexpected HEAD request: %s %s", gotMethod, gotPath)
	}
	if !strings.HasPrefix(gotAuth, "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/") {
		t.Fatalf("missing SigV4 header: %q", gotAuth)
	}

	uri, err := UploadBackupToCloud(context.Background(), cfg, "bkp-1.dump.enc", []byte("ciphertext"))
	if err != nil {
		t.Fatalf("UploadBackupToCloud failed: %v", err)
	}
	if uri != "s3://sec-backups/xcloak/prod/bkp-1.dump.enc" {
		t.Fatalf("unexpected remote URI: %q", uri)
	}
	if gotMethod != http.MethodPut || gotPath != "/sec-backups/xcloak/prod/bkp-1.dump.enc" || string(gotBody) != "ciphertext" {
		t.Fatalf("unexpected PUT request: %s %s body=%q", gotMethod, gotPath, string(gotBody))
	}
}
