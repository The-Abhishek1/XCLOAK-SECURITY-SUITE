package services

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEncryptDecryptK8sCredentials(t *testing.T) {
	t.Setenv("ENCRYPTION_KEY", "test-k8s-encryption-key-32-bytes!")
	orig := K8sCredentials{
		APIServerURL: "https://k8s.internal:6443",
		BearerToken:  "eyJhbGciOiJSUzI1NiIsImtpZCI6InRlc3QifQ.payload.sig",
		CACertPEM:    "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
	}
	enc, err := EncryptK8sCredentials(orig)
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
	if !strings.HasPrefix(enc, "XCLKK8S1:") || strings.Contains(enc, orig.BearerToken) {
		t.Fatalf("ciphertext did not wrap/hide bearer token")
	}
	dec, err := DecryptK8sCredentials(enc)
	if err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}
	if dec != orig {
		t.Fatalf("round-trip mismatch: got %+v want %+v", dec, orig)
	}
}

func TestParseContainerImageRef(t *testing.T) {
	cases := []struct {
		in, reg, img, tag string
	}{
		{"nginx:1.25", "docker.io", "nginx", "1.25"},
		{"ghcr.io/acme/api:v2.1.0", "ghcr.io", "ghcr.io/acme/api", "v2.1.0"},
		{"gcr.io/proj/app@sha256:abcdef", "gcr.io", "gcr.io/proj/app", "latest"},
		{"localhost:5000/team/worker:dev", "localhost:5000", "localhost:5000/team/worker", "dev"},
	}
	for _, tc := range cases {
		reg, img, tag := ParseContainerImageRef(tc.in)
		if reg != tc.reg || img != tc.img || tag != tc.tag {
			t.Errorf("ParseContainerImageRef(%q) = (%q,%q,%q), want (%q,%q,%q)", tc.in, reg, img, tag, tc.reg, tc.img, tc.tag)
		}
	}
}

func TestK8sConnectorAgainstMockAPIServer(t *testing.T) {
	const wantToken = "sa-readonly-token-123"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+wantToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/version":
			_, _ = w.Write([]byte(`{"gitVersion":"v1.30.4"}`))
		case "/api/v1/nodes":
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"worker-node-1"},"status":{"nodeInfo":{"osImage":"Ubuntu 24.04","kernelVersion":"6.8.0","containerRuntimeVersion":"containerd://1.7.18"},"capacity":{"cpu":"8","memory":"32768Mi"},"conditions":[{"type":"Ready","status":"True"}]}}]}`))
		case "/api/v1/pods":
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"payments-api","namespace":"payments"},"spec":{"nodeName":"worker-node-1","hostNetwork":true,"volumes":[{"name":"db-creds","secret":{"secretName":"pg-secret"}}],"containers":[{"name":"api","image":"ghcr.io/acme/payments:1.2","securityContext":{"privileged":true,"runAsUser":0}}]}}]}`))
		case "/apis/rbac.authorization.k8s.io/v1/clusterroles":
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"ops-wildcard"},"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]}]}`))
		case "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings":
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"dev-admin-binding"},"roleRef":{"name":"cluster-admin"},"subjects":[{"kind":"ServiceAccount","name":"ci-bot","namespace":"payments"}]}]}`))
		case "/apis/networking.k8s.io/v1/networkpolicies":
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"restrict-payments","namespace":"payments"},"spec":{"podSelector":{"matchLabels":{"app":"payments"}},"policyTypes":["Ingress"]}}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	creds := K8sCredentials{
		APIServerURL: srv.URL,
		BearerToken:  wantToken,
		CACertPEM:    caPEM,
	}

	res, err := TestK8sClusterConnection(context.Background(), creds)
	if err != nil || !res.Connected || res.K8sVersion != "v1.30.4" {
		t.Fatalf("TestK8sClusterConnection failed: res=%+v err=%v", res, err)
	}

	batch, ver, _, err := fetchK8sBatch(context.Background(), creds, 7)
	if err != nil {
		t.Fatalf("fetchK8sBatch failed: %v", err)
	}
	if ver != "v1.30.4" {
		t.Fatalf("expected version v1.30.4, got %q", ver)
	}
	if len(batch.Nodes) != 1 || batch.Nodes[0].MemoryGB != 32 || batch.Nodes[0].PodCount != 1 {
		t.Fatalf("unexpected nodes: %+v", batch.Nodes)
	}
	if len(batch.Pods) != 1 || !batch.Pods[0].IsPrivileged || !batch.Pods[0].RunAsRoot || !strings.Contains(batch.Pods[0].Volumes, "secret:pg-secret") {
		t.Fatalf("unexpected pods: %+v", batch.Pods)
	}
	if len(batch.Images) != 1 || batch.Images[0].Registry != "ghcr.io" || batch.Images[0].Tag != "1.2" {
		t.Fatalf("unexpected images: %+v", batch.Images)
	}
	if len(batch.RBACFindings) != 2 {
		t.Fatalf("expected 2 RBAC findings (wildcard role + cluster-admin binding), got %d: %+v", len(batch.RBACFindings), batch.RBACFindings)
	}
	if len(batch.NetworkPolicies) != 1 || batch.NetworkPolicies[0].Name != "restrict-payments" {
		t.Fatalf("unexpected network policies: %+v", batch.NetworkPolicies)
	}
}
