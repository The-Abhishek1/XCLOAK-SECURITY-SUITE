package services

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"xcloak-platform/database"
)

// K8sCredentials holds read-only Kubernetes API server connection credentials.
// Encrypted with AES-256-GCM before storage in k8s_clusters.credentials_enc.
type K8sCredentials struct {
	APIServerURL       string `json:"api_server_url,omitempty"`
	BearerToken        string `json:"bearer_token,omitempty"`
	CACertPEM          string `json:"ca_cert_pem,omitempty"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify,omitempty"`
}

// K8sTestResult summarizes a live read-only Kubernetes API verification check.
type K8sTestResult struct {
	Connected  bool   `json:"connected"`
	K8sVersion string `json:"k8s_version,omitempty"`
	NodeSample int    `json:"node_sample,omitempty"`
	Message    string `json:"message"`
}

// K8sSyncSummary summarizes a live K8s API sync or push-ingest batch.
type K8sSyncSummary struct {
	ClusterID           int      `json:"cluster_id,omitempty"`
	K8sVersion          string   `json:"k8s_version,omitempty"`
	Clusters            int      `json:"clusters"`
	Nodes               int      `json:"nodes"`
	Pods                int      `json:"pods"`
	Images              int      `json:"images"`
	RuntimeAlerts       int      `json:"runtime_alerts"`
	RBACFindings        int      `json:"rbac_findings"`
	NetworkPolicies     int      `json:"network_policies"`
	AdmissionViolations int      `json:"admission_violations"`
	Warnings            []string `json:"warnings,omitempty"`
	SyncedAt            string   `json:"synced_at"`
}

// ContainerIngestBatch is the shared normalized batch accepted by both
// POST /api/containers/ingest, POST /api/containers/ingest/push, and SyncK8sCluster.
type ContainerIngestBatch struct {
	Clusters []struct {
		Name            string `json:"name"`
		Provider        string `json:"provider"`
		K8sVersion      string `json:"k8s_version"`
		NodeCount       int    `json:"node_count"`
		Status          string `json:"status"`
		Region          string `json:"region"`
		RiskScore       int    `json:"risk_score"`
		ComplianceScore int    `json:"compliance_score"`
	} `json:"clusters"`
	Nodes []struct {
		ClusterID int    `json:"cluster_id"`
		Name      string `json:"name"`
		OS        string `json:"os"`
		Kernel    string `json:"kernel"`
		CPUCores  int    `json:"cpu_cores"`
		MemoryGB  int    `json:"memory_gb"`
		PodCount  int    `json:"pod_count"`
		Runtime   string `json:"runtime"`
		RiskScore int    `json:"risk_score"`
		VulnCount int    `json:"vuln_count"`
		Status    string `json:"status"`
	} `json:"nodes"`
	Pods []struct {
		ClusterID         int    `json:"cluster_id"`
		Namespace         string `json:"namespace"`
		Name              string `json:"name"`
		Image             string `json:"image"`
		Status            string `json:"status"`
		IsPrivileged      bool   `json:"is_privileged"`
		HostNetwork       bool   `json:"host_network"`
		HostPID           bool   `json:"host_pid"`
		HostIPC           bool   `json:"host_ipc"`
		RunAsRoot         bool   `json:"run_as_root"`
		ReadOnlyFS        *bool  `json:"read_only_fs"`
		HasResourceLimits *bool  `json:"has_resource_limits"`
		Capabilities      string `json:"capabilities"`
		Volumes           string `json:"volumes"`
		RiskScore         int    `json:"risk_score"`
	} `json:"pods"`
	Images []struct {
		Image          string `json:"image"`
		Registry       string `json:"registry"`
		Tag            string `json:"tag"`
		BaseImage      string `json:"base_image"`
		OS             string `json:"os"`
		SizeMB         int    `json:"size_mb"`
		CVECritical    int    `json:"cve_critical"`
		CVEHigh        int    `json:"cve_high"`
		CVEMedium      int    `json:"cve_medium"`
		CVELow         int    `json:"cve_low"`
		HasSecrets     bool   `json:"has_secrets"`
		MalwareFound   bool   `json:"malware_found"`
		SignatureValid bool   `json:"signature_valid"`
		SBOMAvailable  bool   `json:"sbom_available"`
		AgeDays        int    `json:"age_days"`
		RiskScore      int    `json:"risk_score"`
	} `json:"images"`
	RuntimeAlerts []struct {
		ClusterID      int    `json:"cluster_id"`
		Namespace      string `json:"namespace"`
		PodName        string `json:"pod_name"`
		ContainerName  string `json:"container_name"`
		AlertType      string `json:"alert_type"`
		Severity       string `json:"severity"`
		Description    string `json:"description"`
		Process        string `json:"process"`
		Command        string `json:"command"`
		SourceIP       string `json:"source_ip"`
		MitreTechnique string `json:"mitre_technique"`
	} `json:"runtime_alerts"`
	RBACFindings []struct {
		ClusterID   int    `json:"cluster_id"`
		Kind        string `json:"kind"`
		Name        string `json:"name"`
		Namespace   string `json:"namespace"`
		Subject     string `json:"subject"`
		Permissions string `json:"permissions"`
		FindingType string `json:"finding_type"`
		Severity    string `json:"severity"`
		Description string `json:"description"`
	} `json:"rbac_findings"`
	NetworkPolicies []struct {
		ClusterID   int    `json:"cluster_id"`
		Namespace   string `json:"namespace"`
		Name        string `json:"name"`
		Direction   string `json:"direction"`
		Status      string `json:"status"`
		PodSelector string `json:"pod_selector"`
		Peer        string `json:"peer"`
		Port        string `json:"port"`
	} `json:"network_policies"`
	AdmissionViolations []struct {
		ClusterID     int    `json:"cluster_id"`
		Namespace     string `json:"namespace"`
		Workload      string `json:"workload"`
		Kind          string `json:"kind"`
		ViolationType string `json:"violation_type"`
		Severity      string `json:"severity"`
		Description   string `json:"description"`
		Action        string `json:"action"`
	} `json:"admission_violations"`
}

// ── AES-256-GCM Encryption & Push Token Helpers ───────────────────────────────

func k8sCredKey() []byte {
	secret := os.Getenv("ENCRYPTION_KEY")
	if secret == "" {
		secret = os.Getenv("JWT_SECRET")
	}
	if secret == "" {
		secret = "xcloak-k8s-cred-dev-fallback-key"
	}
	h := sha256.Sum256([]byte("xcloak:k8s_creds:v1:" + secret))
	return h[:]
}

func EncryptK8sCredentials(creds K8sCredentials) (string, error) {
	plain, err := json.Marshal(creds)
	if err != nil {
		return "", err
	}
	blk, err := aes.NewCipher(k8sCredKey())
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nonce, nonce, plain, nil)
	return "XCLKK8S1:" + base64.StdEncoding.EncodeToString(ct), nil
}

func DecryptK8sCredentials(enc string) (K8sCredentials, error) {
	var out K8sCredentials
	if !strings.HasPrefix(enc, "XCLKK8S1:") {
		return out, fmt.Errorf("invalid encrypted k8s credential format")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(enc, "XCLKK8S1:"))
	if err != nil {
		return out, err
	}
	blk, err := aes.NewCipher(k8sCredKey())
	if err != nil {
		return out, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return out, err
	}
	if len(raw) < gcm.NonceSize() {
		return out, fmt.Errorf("corrupt encrypted k8s credential")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil {
		return out, fmt.Errorf("failed to decrypt k8s credentials (check ENCRYPTION_KEY)")
	}
	if err := json.Unmarshal(plain, &out); err != nil {
		return out, err
	}
	return out, nil
}

func GenerateContainerIngestToken() (plain, hash, prefix string, err error) {
	b := make([]byte, 24)
	if _, err = io.ReadFull(rand.Reader, b); err != nil {
		return "", "", "", err
	}
	plain = "xclk_k8s_" + hex.EncodeToString(b)
	hash = HashContainerIngestToken(plain)
	prefix = plain[:16]
	return plain, hash, prefix, nil
}

func HashContainerIngestToken(plain string) string {
	h := sha256.Sum256([]byte(strings.TrimSpace(plain)))
	return hex.EncodeToString(h[:])
}

// ── Read-Only Kubernetes REST API Client ──────────────────────────────────────

func buildK8sHTTPClient(creds K8sCredentials) (*http.Client, string, error) {
	apiURL := strings.TrimRight(strings.TrimSpace(creds.APIServerURL), "/")
	if apiURL == "" {
		return nil, "", fmt.Errorf("Kubernetes API server URL is required (e.g. https://k8s.example.com:6443)")
	}
	u, err := url.Parse(apiURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, "", fmt.Errorf("invalid Kubernetes API server URL %q", apiURL)
	}
	if u.Scheme == "http" && !strings.HasPrefix(u.Hostname(), "127.") && u.Hostname() != "localhost" {
		return nil, "", fmt.Errorf("Kubernetes API server URL must use https://")
	}
	if strings.TrimSpace(creds.BearerToken) == "" {
		return nil, "", fmt.Errorf("read-only ServiceAccount bearer token is required")
	}
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: creds.InsecureSkipVerify, // #nosec G402 -- explicit opt-in for self-signed k3s/homelab clusters
	}
	if ca := strings.TrimSpace(creds.CACertPEM); ca != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(ca)) {
			return nil, "", fmt.Errorf("invalid CA certificate PEM")
		}
		tlsCfg.RootCAs = pool
	}
	client := &http.Client{
		Timeout:   20 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
	}
	return client, apiURL, nil
}

func k8sGET(ctx context.Context, client *http.Client, apiURL, token, path string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL+path, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return data, resp.StatusCode, nil
}

// TestK8sClusterConnection verifies read-only access to /version and /api/v1/nodes?limit=1.
func TestK8sClusterConnection(ctx context.Context, creds K8sCredentials) (K8sTestResult, error) {
	client, apiURL, err := buildK8sHTTPClient(creds)
	if err != nil {
		return K8sTestResult{Connected: false, Message: err.Error()}, err
	}
	vData, vSt, err := k8sGET(ctx, client, apiURL, creds.BearerToken, "/version")
	if err != nil {
		return K8sTestResult{Connected: false, Message: "K8s API unreachable: " + err.Error()}, err
	}
	if vSt == http.StatusUnauthorized || vSt == http.StatusForbidden {
		msg := fmt.Sprintf("Kubernetes API rejected token (HTTP %d) — verify ServiceAccount token & read-only ClusterRole", vSt)
		return K8sTestResult{Connected: false, Message: msg}, fmt.Errorf("%s", msg)
	}
	if vSt != http.StatusOK {
		msg := fmt.Sprintf("Kubernetes /version returned HTTP %d", vSt)
		return K8sTestResult{Connected: false, Message: msg}, fmt.Errorf("%s", msg)
	}
	var ver struct {
		GitVersion string `json:"gitVersion"`
	}
	_ = json.Unmarshal(vData, &ver)

	nData, nSt, err := k8sGET(ctx, client, apiURL, creds.BearerToken, "/api/v1/nodes?limit=1")
	if err != nil {
		return K8sTestResult{Connected: false, K8sVersion: ver.GitVersion, Message: err.Error()}, err
	}
	if nSt != http.StatusOK {
		msg := fmt.Sprintf("Connected to K8s %s but /api/v1/nodes failed (HTTP %d) — grant 'get/list' on nodes, pods, clusterroles, networkpolicies", ver.GitVersion, nSt)
		return K8sTestResult{Connected: false, K8sVersion: ver.GitVersion, Message: msg}, fmt.Errorf("%s", msg)
	}
	var nList struct {
		Items []json.RawMessage `json:"items"`
	}
	_ = json.Unmarshal(nData, &nList)

	return K8sTestResult{
		Connected:  true,
		K8sVersion: ver.GitVersion,
		NodeSample: len(nList.Items),
		Message:    fmt.Sprintf("Verified Kubernetes API %s (nodes list authorized)", ver.GitVersion),
	}, nil
}

// ParseContainerImageRef splits a container image string into registry, repository, and tag.
func ParseContainerImageRef(ref string) (registry, image, tag string) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "docker.io", "", "latest"
	}
	// Strip digest if present
	if at := strings.Index(ref, "@"); at != -1 {
		ref = ref[:at]
	}
	// Extract tag (only after last slash so host:port isn't confused with tag)
	lastSlash := strings.LastIndex(ref, "/")
	lastColon := strings.LastIndex(ref, ":")
	if lastColon > lastSlash {
		tag = ref[lastColon+1:]
		ref = ref[:lastColon]
	} else {
		tag = "latest"
	}
	parts := strings.SplitN(ref, "/", 2)
	if len(parts) == 2 && (strings.Contains(parts[0], ".") || strings.Contains(parts[0], ":") || parts[0] == "localhost") {
		registry = parts[0]
		image = ref
	} else {
		registry = "docker.io"
		image = ref
	}
	return registry, image, tag
}

func parseK8sMemoryGB(memStr string) int {
	s := strings.TrimSpace(memStr)
	if s == "" {
		return 0
	}
	mult := int64(1)
	switch {
	case strings.HasSuffix(s, "Ki"):
		s = strings.TrimSuffix(s, "Ki")
		mult = 1024
	case strings.HasSuffix(s, "Mi"):
		s = strings.TrimSuffix(s, "Mi")
		mult = 1024 * 1024
	case strings.HasSuffix(s, "Gi"):
		s = strings.TrimSuffix(s, "Gi")
		mult = 1024 * 1024 * 1024
	case strings.HasSuffix(s, "G"):
		s = strings.TrimSuffix(s, "G")
		mult = 1000 * 1000 * 1000
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0
	}
	gb := int((n * mult) / (1024 * 1024 * 1024))
	if gb < 1 && n > 0 {
		gb = 1
	}
	return gb
}

func fetchK8sBatch(ctx context.Context, creds K8sCredentials, clusterID int) (ContainerIngestBatch, string, []string, error) {
	client, apiURL, err := buildK8sHTTPClient(creds)
	if err != nil {
		return ContainerIngestBatch{}, "", nil, err
	}
	var batch ContainerIngestBatch
	var warnings []string

	// 1. /version
	k8sVersion := ""
	if vData, vSt, vErr := k8sGET(ctx, client, apiURL, creds.BearerToken, "/version"); vErr == nil && vSt == http.StatusOK {
		var ver struct {
			GitVersion string `json:"gitVersion"`
		}
		if json.Unmarshal(vData, &ver) == nil {
			k8sVersion = ver.GitVersion
		}
	}

	// 2. /api/v1/nodes
	nData, nSt, nErr := k8sGET(ctx, client, apiURL, creds.BearerToken, "/api/v1/nodes")
	if nErr != nil {
		return batch, k8sVersion, warnings, fmt.Errorf("failed to list K8s nodes: %w", nErr)
	}
	if nSt != http.StatusOK {
		return batch, k8sVersion, warnings, fmt.Errorf("K8s /api/v1/nodes returned HTTP %d", nSt)
	}
	var nodeList struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Status struct {
				NodeInfo struct {
					OSImage                 string `json:"osImage"`
					KernelVersion           string `json:"kernelVersion"`
					ContainerRuntimeVersion string `json:"containerRuntimeVersion"`
				} `json:"nodeInfo"`
				Capacity struct {
					CPU    string `json:"cpu"`
					Memory string `json:"memory"`
				} `json:"capacity"`
				Conditions []struct {
					Type   string `json:"type"`
					Status string `json:"status"`
				} `json:"conditions"`
			} `json:"status"`
		} `json:"items"`
	}
	_ = json.Unmarshal(nData, &nodeList)

	nodePodCounts := map[string]int{}

	// 3. /api/v1/pods
	pData, pSt, pErr := k8sGET(ctx, client, apiURL, creds.BearerToken, "/api/v1/pods?limit=500")
	seenImages := map[string]bool{}
	if pErr != nil || pSt != http.StatusOK {
		warnings = append(warnings, fmt.Sprintf("pods list skipped (HTTP %d)", pSt))
	} else {
		var podList struct {
			Items []struct {
				Metadata struct {
					Name      string `json:"name"`
					Namespace string `json:"namespace"`
				} `json:"metadata"`
				Spec struct {
					NodeName        string `json:"nodeName"`
					HostNetwork     bool   `json:"hostNetwork"`
					HostPID         bool   `json:"hostPID"`
					HostIPC         bool   `json:"hostIPC"`
					SecurityContext *struct {
						RunAsNonRoot *bool  `json:"runAsNonRoot"`
						RunAsUser    *int64 `json:"runAsUser"`
					} `json:"securityContext"`
					Volumes []struct {
						Name     string `json:"name"`
						Secret   *struct{ SecretName string `json:"secretName"` } `json:"secret"`
						HostPath *struct{ Path string `json:"path"` } `json:"hostPath"`
					} `json:"volumes"`
					Containers []struct {
						Name            string `json:"name"`
						Image           string `json:"image"`
						SecurityContext *struct {
							Privileged             *bool  `json:"privileged"`
							RunAsNonRoot           *bool  `json:"runAsNonRoot"`
							RunAsUser              *int64 `json:"runAsUser"`
							ReadOnlyRootFilesystem *bool  `json:"readOnlyRootFilesystem"`
							Capabilities           *struct {
								Add []string `json:"add"`
							} `json:"capabilities"`
						} `json:"securityContext"`
						Resources *struct {
							Limits map[string]string `json:"limits"`
						} `json:"resources"`
					} `json:"containers"`
				} `json:"spec"`
				Status struct {
					Phase string `json:"phase"`
				} `json:"status"`
			} `json:"items"`
		}
		_ = json.Unmarshal(pData, &podList)

		for _, item := range podList.Items {
			if item.Spec.NodeName != "" {
				nodePodCounts[item.Spec.NodeName]++
			}
			isPriv := false
			runAsRoot := false
			readOnlyFS := true
			hasLimits := len(item.Spec.Containers) > 0
			var caps []string
			firstImg := ""

			for _, ctr := range item.Spec.Containers {
				if firstImg == "" {
					firstImg = ctr.Image
				}
				if ctr.Image != "" && !seenImages[ctr.Image] {
					seenImages[ctr.Image] = true
					reg, imgName, tag := ParseContainerImageRef(ctr.Image)
					imgRisk := 15
					if tag == "latest" {
						imgRisk += 15
					}
					batch.Images = append(batch.Images, struct {
						Image          string `json:"image"`
						Registry       string `json:"registry"`
						Tag            string `json:"tag"`
						BaseImage      string `json:"base_image"`
						OS             string `json:"os"`
						SizeMB         int    `json:"size_mb"`
						CVECritical    int    `json:"cve_critical"`
						CVEHigh        int    `json:"cve_high"`
						CVEMedium      int    `json:"cve_medium"`
						CVELow         int    `json:"cve_low"`
						HasSecrets     bool   `json:"has_secrets"`
						MalwareFound   bool   `json:"malware_found"`
						SignatureValid bool   `json:"signature_valid"`
						SBOMAvailable  bool   `json:"sbom_available"`
						AgeDays        int    `json:"age_days"`
						RiskScore      int    `json:"risk_score"`
					}{
						Image: imgName, Registry: reg, Tag: tag, RiskScore: imgRisk,
					})
				}
				if ctr.SecurityContext != nil {
					if ctr.SecurityContext.Privileged != nil && *ctr.SecurityContext.Privileged {
						isPriv = true
					}
					if ctr.SecurityContext.RunAsUser != nil && *ctr.SecurityContext.RunAsUser == 0 {
						runAsRoot = true
					}
					if ctr.SecurityContext.RunAsNonRoot != nil && !*ctr.SecurityContext.RunAsNonRoot {
						runAsRoot = true
					}
					if ctr.SecurityContext.ReadOnlyRootFilesystem == nil || !*ctr.SecurityContext.ReadOnlyRootFilesystem {
						readOnlyFS = false
					}
					if ctr.SecurityContext.Capabilities != nil {
						caps = append(caps, ctr.SecurityContext.Capabilities.Add...)
					}
				} else {
					readOnlyFS = false
				}
				if ctr.Resources == nil || len(ctr.Resources.Limits) == 0 {
					hasLimits = false
				}
			}
			if item.Spec.SecurityContext != nil {
				if item.Spec.SecurityContext.RunAsUser != nil && *item.Spec.SecurityContext.RunAsUser == 0 {
					runAsRoot = true
				}
			}

			var vols []string
			hasHostPath := false
			for _, v := range item.Spec.Volumes {
				if v.Secret != nil {
					vols = append(vols, "secret:"+v.Secret.SecretName)
				} else if v.HostPath != nil {
					vols = append(vols, "hostPath:"+v.HostPath.Path)
					hasHostPath = true
				} else if v.Name != "" {
					vols = append(vols, v.Name)
				}
			}

			risk := 10
			if isPriv {
				risk += 40
			}
			if runAsRoot {
				risk += 20
			}
			if item.Spec.HostNetwork {
				risk += 15
			}
			if item.Spec.HostPID || item.Spec.HostIPC {
				risk += 15
			}
			if hasHostPath {
				risk += 15
			}
			if !hasLimits {
				risk += 10
			}
			if !readOnlyFS {
				risk += 5
			}
			if risk > 100 {
				risk = 100
			}
			ro := readOnlyFS
			hl := hasLimits
			batch.Pods = append(batch.Pods, struct {
				ClusterID         int    `json:"cluster_id"`
				Namespace         string `json:"namespace"`
				Name              string `json:"name"`
				Image             string `json:"image"`
				Status            string `json:"status"`
				IsPrivileged      bool   `json:"is_privileged"`
				HostNetwork       bool   `json:"host_network"`
				HostPID           bool   `json:"host_pid"`
				HostIPC           bool   `json:"host_ipc"`
				RunAsRoot         bool   `json:"run_as_root"`
				ReadOnlyFS        *bool  `json:"read_only_fs"`
				HasResourceLimits *bool  `json:"has_resource_limits"`
				Capabilities      string `json:"capabilities"`
				Volumes           string `json:"volumes"`
				RiskScore         int    `json:"risk_score"`
			}{
				ClusterID:         clusterID,
				Namespace:         item.Metadata.Namespace,
				Name:              item.Metadata.Name,
				Image:             firstImg,
				Status:            defaultK8sStr(item.Status.Phase, "Running"),
				IsPrivileged:      isPriv,
				HostNetwork:       item.Spec.HostNetwork,
				HostPID:           item.Spec.HostPID,
				HostIPC:           item.Spec.HostIPC,
				RunAsRoot:         runAsRoot,
				ReadOnlyFS:        &ro,
				HasResourceLimits: &hl,
				Capabilities:      strings.Join(caps, ","),
				Volumes:           strings.Join(vols, ","),
				RiskScore:         risk,
			})
		}
	}

	// Build nodes after counting pods per node
	for _, n := range nodeList.Items {
		cpu, _ := strconv.Atoi(n.Status.Capacity.CPU)
		mem := parseK8sMemoryGB(n.Status.Capacity.Memory)
		st := "not_ready"
		for _, cond := range n.Status.Conditions {
			if cond.Type == "Ready" && cond.Status == "True" {
				st = "ready"
			}
		}
		risk := 15
		if st != "ready" {
			risk = 65
		}
		batch.Nodes = append(batch.Nodes, struct {
			ClusterID int    `json:"cluster_id"`
			Name      string `json:"name"`
			OS        string `json:"os"`
			Kernel    string `json:"kernel"`
			CPUCores  int    `json:"cpu_cores"`
			MemoryGB  int    `json:"memory_gb"`
			PodCount  int    `json:"pod_count"`
			Runtime   string `json:"runtime"`
			RiskScore int    `json:"risk_score"`
			VulnCount int    `json:"vuln_count"`
			Status    string `json:"status"`
		}{
			ClusterID: clusterID,
			Name:      n.Metadata.Name,
			OS:        n.Status.NodeInfo.OSImage,
			Kernel:    n.Status.NodeInfo.KernelVersion,
			CPUCores:  cpu,
			MemoryGB:  mem,
			PodCount:  nodePodCounts[n.Metadata.Name],
			Runtime:   defaultK8sStr(n.Status.NodeInfo.ContainerRuntimeVersion, "containerd"),
			RiskScore: risk,
			Status:    st,
		})
	}

	// 4. RBAC: ClusterRoles & ClusterRoleBindings
	if crData, crSt, crErr := k8sGET(ctx, client, apiURL, creds.BearerToken, "/apis/rbac.authorization.k8s.io/v1/clusterroles?limit=250"); crErr == nil && crSt == http.StatusOK {
		var crList struct {
			Items []struct {
				Metadata struct{ Name string `json:"name"` } `json:"metadata"`
				Rules    []struct {
					APIGroups []string `json:"apiGroups"`
					Resources []string `json:"resources"`
					Verbs     []string `json:"verbs"`
				} `json:"rules"`
			} `json:"items"`
		}
		_ = json.Unmarshal(crData, &crList)
		for _, cr := range crList.Items {
			if strings.HasPrefix(cr.Metadata.Name, "system:") {
				continue
			}
			for _, rule := range cr.Rules {
				hasWildVerb := sliceHas(rule.Verbs, "*")
				hasWildRes := sliceHas(rule.Resources, "*")
				if hasWildVerb && hasWildRes {
					batch.RBACFindings = append(batch.RBACFindings, struct {
						ClusterID   int    `json:"cluster_id"`
						Kind        string `json:"kind"`
						Name        string `json:"name"`
						Namespace   string `json:"namespace"`
						Subject     string `json:"subject"`
						Permissions string `json:"permissions"`
						FindingType string `json:"finding_type"`
						Severity    string `json:"severity"`
						Description string `json:"description"`
					}{
						ClusterID: clusterID, Kind: "ClusterRole", Name: cr.Metadata.Name,
						Namespace: "*", Subject: cr.Metadata.Name, Permissions: "*:*",
						FindingType: "wildcard_permissions", Severity: "critical",
						Description: fmt.Sprintf("ClusterRole %q grants wildcard verbs (*) on wildcard resources (*)", cr.Metadata.Name),
					})
					break
				}
				if sliceHas(rule.Resources, "secrets") && (hasWildVerb || sliceHas(rule.Verbs, "get") || sliceHas(rule.Verbs, "list")) {
					batch.RBACFindings = append(batch.RBACFindings, struct {
						ClusterID   int    `json:"cluster_id"`
						Kind        string `json:"kind"`
						Name        string `json:"name"`
						Namespace   string `json:"namespace"`
						Subject     string `json:"subject"`
						Permissions string `json:"permissions"`
						FindingType string `json:"finding_type"`
						Severity    string `json:"severity"`
						Description string `json:"description"`
					}{
						ClusterID: clusterID, Kind: "ClusterRole", Name: cr.Metadata.Name,
						Namespace: "*", Subject: cr.Metadata.Name, Permissions: "secrets:" + strings.Join(rule.Verbs, ","),
						FindingType: "excessive_permissions", Severity: "high",
						Description: fmt.Sprintf("ClusterRole %q can read Kubernetes Secrets cluster-wide", cr.Metadata.Name),
					})
					break
				}
			}
		}
	} else {
		warnings = append(warnings, fmt.Sprintf("RBAC ClusterRoles skipped (HTTP %d)", crSt))
	}

	if crbData, crbSt, crbErr := k8sGET(ctx, client, apiURL, creds.BearerToken, "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings?limit=250"); crbErr == nil && crbSt == http.StatusOK {
		var crbList struct {
			Items []struct {
				Metadata struct{ Name string `json:"name"` } `json:"metadata"`
				RoleRef  struct{ Name string `json:"name"` } `json:"roleRef"`
				Subjects []struct {
					Kind      string `json:"kind"`
					Name      string `json:"name"`
					Namespace string `json:"namespace"`
				} `json:"subjects"`
			} `json:"items"`
		}
		_ = json.Unmarshal(crbData, &crbList)
		for _, crb := range crbList.Items {
			if strings.HasPrefix(crb.Metadata.Name, "system:") {
				continue
			}
			if crb.RoleRef.Name == "cluster-admin" {
				for _, s := range crb.Subjects {
					if strings.HasPrefix(s.Name, "system:") {
						continue
					}
					subj := s.Kind + ":" + s.Name
					if s.Namespace != "" {
						subj = s.Namespace + "/" + subj
					}
					batch.RBACFindings = append(batch.RBACFindings, struct {
						ClusterID   int    `json:"cluster_id"`
						Kind        string `json:"kind"`
						Name        string `json:"name"`
						Namespace   string `json:"namespace"`
						Subject     string `json:"subject"`
						Permissions string `json:"permissions"`
						FindingType string `json:"finding_type"`
						Severity    string `json:"severity"`
						Description string `json:"description"`
					}{
						ClusterID: clusterID, Kind: "ClusterRoleBinding", Name: crb.Metadata.Name,
						Namespace: defaultK8sStr(s.Namespace, "*"), Subject: subj, Permissions: "cluster-admin",
						FindingType: "wildcard_permissions", Severity: "critical",
						Description: fmt.Sprintf("ClusterRoleBinding %q grants cluster-admin to %s", crb.Metadata.Name, subj),
					})
				}
			}
		}
	}

	// 5. NetworkPolicies
	if npData, npSt, npErr := k8sGET(ctx, client, apiURL, creds.BearerToken, "/apis/networking.k8s.io/v1/networkpolicies?limit=250"); npErr == nil && npSt == http.StatusOK {
		var npList struct {
			Items []struct {
				Metadata struct {
					Name      string `json:"name"`
					Namespace string `json:"namespace"`
				} `json:"metadata"`
				Spec struct {
					PodSelector struct {
						MatchLabels map[string]string `json:"matchLabels"`
					} `json:"podSelector"`
					PolicyTypes []string `json:"policyTypes"`
				} `json:"spec"`
			} `json:"items"`
		}
		_ = json.Unmarshal(npData, &npList)
		for _, np := range npList.Items {
			var selParts []string
			for k, v := range np.Spec.PodSelector.MatchLabels {
				selParts = append(selParts, k+"="+v)
			}
			sel := strings.Join(selParts, ",")
			if sel == "" {
				sel = "all-pods"
			}
			dir := strings.ToLower(strings.Join(np.Spec.PolicyTypes, ","))
			if dir == "" {
				dir = "ingress"
			}
			batch.NetworkPolicies = append(batch.NetworkPolicies, struct {
				ClusterID   int    `json:"cluster_id"`
				Namespace   string `json:"namespace"`
				Name        string `json:"name"`
				Direction   string `json:"direction"`
				Status      string `json:"status"`
				PodSelector string `json:"pod_selector"`
				Peer        string `json:"peer"`
				Port        string `json:"port"`
			}{
				ClusterID: clusterID, Namespace: np.Metadata.Namespace, Name: np.Metadata.Name,
				Direction: dir, Status: "active", PodSelector: sel, Peer: "selector", Port: "policy-defined",
			})
		}
	} else {
		warnings = append(warnings, fmt.Sprintf("NetworkPolicies skipped (HTTP %d)", npSt))
	}

	return batch, k8sVersion, warnings, nil
}

func sliceHas(arr []string, target string) bool {
	for _, v := range arr {
		if v == target {
			return true
		}
	}
	return false
}

func defaultK8sStr(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

// ── Shared Persistence & Cluster Metrics Recalculation ────────────────────────

func PersistContainerBatch(ctx context.Context, tenantID, defaultClusterID int, k8sVersion string, batch ContainerIngestBatch) (K8sSyncSummary, error) {
	summary := K8sSyncSummary{
		ClusterID:  defaultClusterID,
		K8sVersion: k8sVersion,
		SyncedAt:   time.Now().UTC().Format(time.RFC3339),
	}
	touchedClusters := map[int]bool{}
	if defaultClusterID > 0 {
		touchedClusters[defaultClusterID] = true
	}

	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		for _, cl := range batch.Clusters {
			if strings.TrimSpace(cl.Name) == "" {
				continue
			}
			var cid int
			if err := tx.QueryRow(`SELECT id FROM k8s_clusters WHERE tenant_id=$1 AND name=$2 LIMIT 1`, tenantID, cl.Name).Scan(&cid); err == nil && cid > 0 {
				_, err = tx.Exec(`UPDATE k8s_clusters SET provider=$1, k8s_version=CASE WHEN $2<>'' THEN $2 ELSE k8s_version END, node_count=CASE WHEN $3>0 THEN $3 ELSE node_count END, status=$4, region=CASE WHEN $5<>'' THEN $5 ELSE region END, risk_score=CASE WHEN $6>0 THEN $6 ELSE risk_score END, compliance_score=CASE WHEN $7>0 THEN $7 ELSE compliance_score END, last_scan=NOW() WHERE tenant_id=$8 AND id=$9`,
					defaultK8sStr(cl.Provider, "kubernetes"), cl.K8sVersion, cl.NodeCount, defaultK8sStr(cl.Status, "healthy"), cl.Region, cl.RiskScore, cl.ComplianceScore, tenantID, cid)
				if err != nil {
					return err
				}
			} else {
				if err := tx.QueryRow(`INSERT INTO k8s_clusters (tenant_id, name, provider, k8s_version, node_count, status, region, risk_score, compliance_score, last_scan)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,NOW()) RETURNING id`,
					tenantID, cl.Name, defaultK8sStr(cl.Provider, "kubernetes"), cl.K8sVersion, cl.NodeCount, defaultK8sStr(cl.Status, "healthy"), cl.Region, cl.RiskScore, cl.ComplianceScore).Scan(&cid); err != nil {
					return err
				}
			}
			if defaultClusterID == 0 {
				defaultClusterID = cid
				summary.ClusterID = cid
			}
			touchedClusters[cid] = true
			summary.Clusters++
		}

		for _, n := range batch.Nodes {
			if strings.TrimSpace(n.Name) == "" {
				continue
			}
			cid := n.ClusterID
			if cid <= 0 {
				cid = defaultClusterID
			}
			if cid > 0 {
				touchedClusters[cid] = true
			}
			var nid int
			if err := tx.QueryRow(`SELECT id FROM k8s_nodes WHERE tenant_id=$1 AND cluster_id=$2 AND name=$3 LIMIT 1`, tenantID, cid, n.Name).Scan(&nid); err == nil && nid > 0 {
				_, err = tx.Exec(`UPDATE k8s_nodes SET os=$1, kernel=$2, cpu_cores=$3, memory_gb=$4, pod_count=$5, runtime=$6, risk_score=$7, vuln_count=$8, status=$9, last_heartbeat=NOW() WHERE tenant_id=$10 AND id=$11`,
					n.OS, n.Kernel, n.CPUCores, n.MemoryGB, n.PodCount, defaultK8sStr(n.Runtime, "containerd"), n.RiskScore, n.VulnCount, defaultK8sStr(n.Status, "ready"), tenantID, nid)
				if err != nil {
					return err
				}
			} else {
				if _, err := tx.Exec(`INSERT INTO k8s_nodes (tenant_id, cluster_id, name, os, kernel, cpu_cores, memory_gb, pod_count, runtime, risk_score, vuln_count, status, last_heartbeat)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,NOW())`,
					tenantID, cid, n.Name, n.OS, n.Kernel, n.CPUCores, n.MemoryGB, n.PodCount, defaultK8sStr(n.Runtime, "containerd"), n.RiskScore, n.VulnCount, defaultK8sStr(n.Status, "ready")); err != nil {
					return err
				}
			}
			summary.Nodes++
		}

		for _, p := range batch.Pods {
			if strings.TrimSpace(p.Name) == "" {
				continue
			}
			cid := p.ClusterID
			if cid <= 0 {
				cid = defaultClusterID
			}
			if cid > 0 {
				touchedClusters[cid] = true
			}
			ns := defaultK8sStr(p.Namespace, "default")
			roFS := true
			if p.ReadOnlyFS != nil {
				roFS = *p.ReadOnlyFS
			}
			hasLim := true
			if p.HasResourceLimits != nil {
				hasLim = *p.HasResourceLimits
			}
			var pid int
			if err := tx.QueryRow(`SELECT id FROM k8s_pods WHERE tenant_id=$1 AND cluster_id=$2 AND namespace=$3 AND name=$4 LIMIT 1`, tenantID, cid, ns, p.Name).Scan(&pid); err == nil && pid > 0 {
				_, err = tx.Exec(`UPDATE k8s_pods SET image=$1, status=$2, is_privileged=$3, host_network=$4, host_pid=$5, host_ipc=$6, run_as_root=$7, read_only_fs=$8, has_resource_limits=$9, capabilities=$10, volumes=$11, risk_score=$12 WHERE tenant_id=$13 AND id=$14`,
					p.Image, defaultK8sStr(p.Status, "Running"), p.IsPrivileged, p.HostNetwork, p.HostPID, p.HostIPC, p.RunAsRoot, roFS, hasLim, p.Capabilities, p.Volumes, p.RiskScore, tenantID, pid)
				if err != nil {
					return err
				}
			} else {
				if _, err := tx.Exec(`INSERT INTO k8s_pods (tenant_id, cluster_id, namespace, name, image, status, is_privileged, host_network, host_pid, host_ipc, run_as_root, read_only_fs, has_resource_limits, capabilities, volumes, risk_score)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
					tenantID, cid, ns, p.Name, p.Image, defaultK8sStr(p.Status, "Running"), p.IsPrivileged, p.HostNetwork, p.HostPID, p.HostIPC, p.RunAsRoot, roFS, hasLim, p.Capabilities, p.Volumes, p.RiskScore); err != nil {
					return err
				}
			}
			summary.Pods++
		}

		for _, img := range batch.Images {
			if strings.TrimSpace(img.Image) == "" {
				continue
			}
			reg := defaultK8sStr(img.Registry, "docker.io")
			tag := defaultK8sStr(img.Tag, "latest")
			var imgID int
			if err := tx.QueryRow(`SELECT id FROM k8s_images WHERE tenant_id=$1 AND image=$2 AND tag=$3 LIMIT 1`, tenantID, img.Image, tag).Scan(&imgID); err == nil && imgID > 0 {
				_, err = tx.Exec(`UPDATE k8s_images SET registry=$1, base_image=CASE WHEN $2<>'' THEN $2 ELSE base_image END, os=CASE WHEN $3<>'' THEN $3 ELSE os END, size_mb=CASE WHEN $4>0 THEN $4 ELSE size_mb END, cve_critical=GREATEST(cve_critical,$5), cve_high=GREATEST(cve_high,$6), cve_medium=GREATEST(cve_medium,$7), cve_low=GREATEST(cve_low,$8), has_secrets=(has_secrets OR $9), malware_found=(malware_found OR $10), signature_valid=(signature_valid OR $11), sbom_available=(sbom_available OR $12), age_days=GREATEST(age_days,$13), risk_score=GREATEST(risk_score,$14), last_scanned=NOW() WHERE tenant_id=$15 AND id=$16`,
					reg, img.BaseImage, img.OS, img.SizeMB, img.CVECritical, img.CVEHigh, img.CVEMedium, img.CVELow, img.HasSecrets, img.MalwareFound, img.SignatureValid, img.SBOMAvailable, img.AgeDays, img.RiskScore, tenantID, imgID)
				if err != nil {
					return err
				}
			} else {
				if _, err := tx.Exec(`INSERT INTO k8s_images (tenant_id, image, registry, tag, base_image, os, size_mb, cve_critical, cve_high, cve_medium, cve_low, has_secrets, malware_found, signature_valid, sbom_available, age_days, risk_score, last_scanned)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,NOW())`,
					tenantID, img.Image, reg, tag, img.BaseImage, img.OS, img.SizeMB, img.CVECritical, img.CVEHigh, img.CVEMedium, img.CVELow, img.HasSecrets, img.MalwareFound, img.SignatureValid, img.SBOMAvailable, img.AgeDays, img.RiskScore); err != nil {
					return err
				}
			}
			summary.Images++
		}

		for _, a := range batch.RuntimeAlerts {
			if strings.TrimSpace(a.AlertType) == "" {
				continue
			}
			cid := a.ClusterID
			if cid <= 0 {
				cid = defaultClusterID
			}
			if cid > 0 {
				touchedClusters[cid] = true
			}
			if _, err := tx.Exec(`INSERT INTO k8s_runtime_alerts (tenant_id, cluster_id, namespace, pod_name, container_name, alert_type, severity, description, process, command, source_ip, mitre_technique, status)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'open')`,
				tenantID, cid, defaultK8sStr(a.Namespace, "default"), a.PodName, a.ContainerName, a.AlertType, defaultK8sStr(a.Severity, "high"), a.Description, a.Process, a.Command, a.SourceIP, a.MitreTechnique); err != nil {
				return err
			}
			summary.RuntimeAlerts++
		}

		for _, r := range batch.RBACFindings {
			if strings.TrimSpace(r.Name) == "" {
				continue
			}
			cid := r.ClusterID
			if cid <= 0 {
				cid = defaultClusterID
			}
			if cid > 0 {
				touchedClusters[cid] = true
			}
			kind := defaultK8sStr(r.Kind, "ClusterRole")
			var existing int
			_ = tx.QueryRow(`SELECT id FROM k8s_rbac_findings WHERE tenant_id=$1 AND cluster_id=$2 AND kind=$3 AND name=$4 AND subject=$5 LIMIT 1`, tenantID, cid, kind, r.Name, r.Subject).Scan(&existing)
			if existing == 0 {
				if _, err := tx.Exec(`INSERT INTO k8s_rbac_findings (tenant_id, cluster_id, kind, name, namespace, subject, permissions, finding_type, severity, description)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
					tenantID, cid, kind, r.Name, r.Namespace, r.Subject, r.Permissions, r.FindingType, defaultK8sStr(r.Severity, "high"), r.Description); err != nil {
					return err
				}
			}
			summary.RBACFindings++
		}

		for _, np := range batch.NetworkPolicies {
			if strings.TrimSpace(np.Name) == "" {
				continue
			}
			cid := np.ClusterID
			if cid <= 0 {
				cid = defaultClusterID
			}
			if cid > 0 {
				touchedClusters[cid] = true
			}
			ns := defaultK8sStr(np.Namespace, "default")
			var existing int
			_ = tx.QueryRow(`SELECT id FROM k8s_network_policies WHERE tenant_id=$1 AND cluster_id=$2 AND namespace=$3 AND name=$4 LIMIT 1`, tenantID, cid, ns, np.Name).Scan(&existing)
			if existing == 0 {
				if _, err := tx.Exec(`INSERT INTO k8s_network_policies (tenant_id, cluster_id, namespace, name, policy_type, direction, status, pod_selector, peer, port)
					VALUES ($1,$2,$3,$4,'NetworkPolicy',$5,$6,$7,$8,$9)`,
					tenantID, cid, ns, np.Name, defaultK8sStr(np.Direction, "ingress"), defaultK8sStr(np.Status, "active"), np.PodSelector, np.Peer, np.Port); err != nil {
					return err
				}
			}
			summary.NetworkPolicies++
		}

		for _, v := range batch.AdmissionViolations {
			if strings.TrimSpace(v.Workload) == "" {
				continue
			}
			cid := v.ClusterID
			if cid <= 0 {
				cid = defaultClusterID
			}
			if cid > 0 {
				touchedClusters[cid] = true
			}
			if _, err := tx.Exec(`INSERT INTO k8s_admission_violations (tenant_id, cluster_id, namespace, workload, kind, violation_type, severity, description, action)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
				tenantID, cid, defaultK8sStr(v.Namespace, "default"), v.Workload, defaultK8sStr(v.Kind, "Deployment"), v.ViolationType, defaultK8sStr(v.Severity, "high"), v.Description, defaultK8sStr(v.Action, "denied")); err != nil {
				return err
			}
			summary.AdmissionViolations++
		}

		for cid := range touchedClusters {
			_ = RecalculateK8sClusterMetrics(tx, tenantID, cid, k8sVersion)
		}
		return nil
	})
	return summary, err
}

// RecalculateK8sClusterMetrics refreshes node_count, risk_score, compliance_score, status, and last_scan
// from real nodes, pods, RBAC findings, and admission violations for a cluster.
func RecalculateK8sClusterMetrics(tx *sql.Tx, tenantID, clusterID int, k8sVersion string) error {
	var nodeCount, podCount, privPods, rbacCount, openAlerts, allowedViol int
	var avgPodRisk float64
	_ = tx.QueryRow(`SELECT COUNT(*) FROM k8s_nodes WHERE tenant_id=$1 AND cluster_id=$2`, tenantID, clusterID).Scan(&nodeCount)
	_ = tx.QueryRow(`SELECT COUNT(*), COUNT(*) FILTER (WHERE is_privileged=true), COALESCE(AVG(risk_score),0) FROM k8s_pods WHERE tenant_id=$1 AND cluster_id=$2`, tenantID, clusterID).Scan(&podCount, &privPods, &avgPodRisk)
	_ = tx.QueryRow(`SELECT COUNT(*) FROM k8s_rbac_findings WHERE tenant_id=$1 AND cluster_id=$2`, tenantID, clusterID).Scan(&rbacCount)
	_ = tx.QueryRow(`SELECT COUNT(*) FROM k8s_runtime_alerts WHERE tenant_id=$1 AND cluster_id=$2 AND status='open'`, tenantID, clusterID).Scan(&openAlerts)
	_ = tx.QueryRow(`SELECT COUNT(*) FROM k8s_admission_violations WHERE tenant_id=$1 AND cluster_id=$2 AND action='allowed'`, tenantID, clusterID).Scan(&allowedViol)

	// Only overwrite risk/compliance if we have telemetry rows for this cluster
	if nodeCount > 0 || podCount > 0 || rbacCount > 0 || openAlerts > 0 || allowedViol > 0 {
		risk := int(avgPodRisk) + rbacCount*8 + openAlerts*10 + allowedViol*5
		if risk > 100 {
			risk = 100
		}
		compliance := 100 - privPods*15 - rbacCount*10 - allowedViol*10
		if compliance < 0 {
			compliance = 0
		}
		_, err := tx.Exec(`
			UPDATE k8s_clusters
			SET node_count = CASE WHEN $1 > 0 THEN $1 ELSE node_count END,
			    k8s_version = CASE WHEN $2 <> '' THEN $2 ELSE k8s_version END,
			    risk_score = CASE WHEN $3 > 0 THEN $3 ELSE risk_score END,
			    compliance_score = $4,
			    status = 'healthy',
			    last_error = '',
			    last_scan = NOW()
			WHERE tenant_id=$5 AND id=$6`,
			nodeCount, k8sVersion, risk, compliance, tenantID, clusterID)
		return err
	}
	_, err := tx.Exec(`UPDATE k8s_clusters SET status='healthy', last_error='', last_scan=NOW() WHERE tenant_id=$1 AND id=$2`, tenantID, clusterID)
	return err
}

// SyncK8sCluster executes a live read-only sync against an API-mode Kubernetes cluster.
func SyncK8sCluster(ctx context.Context, tenantID, clusterID int) (K8sSyncSummary, error) {
	var mode, credEnc string
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			SELECT COALESCE(connection_mode,'push'), COALESCE(credentials_enc,'')
			FROM k8s_clusters WHERE tenant_id=$1 AND id=$2`, tenantID, clusterID).Scan(&mode, &credEnc)
	})
	if err != nil {
		return K8sSyncSummary{}, fmt.Errorf("Kubernetes cluster #%d not found", clusterID)
	}
	if mode != "api" || credEnc == "" {
		return K8sSyncSummary{}, fmt.Errorf("cluster #%d is in push-ingest mode (no Kubernetes API credentials stored)", clusterID)
	}
	creds, err := DecryptK8sCredentials(credEnc)
	if err != nil {
		recordK8sClusterError(ctx, tenantID, clusterID, err.Error())
		return K8sSyncSummary{}, err
	}
	batch, ver, warnings, err := fetchK8sBatch(ctx, creds, clusterID)
	if err != nil {
		recordK8sClusterError(ctx, tenantID, clusterID, err.Error())
		return K8sSyncSummary{}, err
	}
	summary, err := PersistContainerBatch(ctx, tenantID, clusterID, ver, batch)
	if err != nil {
		recordK8sClusterError(ctx, tenantID, clusterID, err.Error())
		return K8sSyncSummary{}, err
	}
	summary.Warnings = warnings
	return summary, nil
}

func recordK8sClusterError(ctx context.Context, tenantID, clusterID int, msg string) {
	if len(msg) > 400 {
		msg = msg[:400]
	}
	_ = database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE k8s_clusters SET status='error', last_error=$1 WHERE tenant_id=$2 AND id=$3`, msg, tenantID, clusterID)
		return err
	})
}
