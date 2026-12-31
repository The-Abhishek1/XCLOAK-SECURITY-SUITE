package api

import (
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"xcloak-platform/database"
)

// ═══════════════════════════════════════════════════════════════════════════════
// Authenticated Production Ingest Endpoints for All 8 Enterprise Security Modules
// ═══════════════════════════════════════════════════════════════════════════════
//
// Each endpoint accepts structured JSON telemetry from external scanners,
// webhooks, CI/CD pipelines, mail relays, K8s admission/Falco/Trivy exporters,
// LDAP/PowerShell AD collectors, ICS/Zeek sensors, or endpoint EDR hooks and
// persists rows strictly within the authenticated caller's tenant transaction.

// ── 1. Cloud Security Ingest (POST /api/cloud/ingest) ─────────────────────────

func PostCloudIngest(c *gin.Context) {
	tid := tenantIDFromContext(c)
	var body struct {
		Assets []struct {
			AccountID       int    `json:"account_id"`
			Name            string `json:"name"`
			ResourceType    string `json:"resource_type"`
			Provider        string `json:"provider"`
			Region          string `json:"region"`
			Owner           string `json:"owner"`
			Tags            string `json:"tags"`
			RiskScore       int    `json:"risk_score"`
			InternetExposed bool   `json:"internet_exposed"`
			Status          string `json:"status"`
		} `json:"assets"`
		Findings []struct {
			AssetID      int    `json:"asset_id"`
			Category     string `json:"category"`
			Title        string `json:"title"`
			Description  string `json:"description"`
			Severity     string `json:"severity"`
			Provider     string `json:"provider"`
			Region       string `json:"region"`
			ResourceType string `json:"resource_type"`
			ResourceID   string `json:"resource_id"`
			Remediation  string `json:"remediation"`
			Framework    string `json:"framework"`
			ControlID    string `json:"control_id"`
		} `json:"findings"`
		Identities []struct {
			Name             string `json:"name"`
			IdentityType     string `json:"identity_type"`
			Provider         string `json:"provider"`
			AccountID        int    `json:"account_id"`
			Permissions      string `json:"permissions"`
			IsDormant        bool   `json:"is_dormant"`
			MFAEnabled       bool   `json:"mfa_enabled"`
			AccessKeyAgeDays int    `json:"access_key_age_days"`
			RiskLevel        string `json:"risk_level"`
		} `json:"identities"`
		Threats []struct {
			ThreatType     string `json:"threat_type"`
			Provider       string `json:"provider"`
			Region         string `json:"region"`
			SourceIP       string `json:"source_ip"`
			SourceUser     string `json:"source_user"`
			ResourceID     string `json:"resource_id"`
			ResourceType   string `json:"resource_type"`
			Severity       string `json:"severity"`
			Details        string `json:"details"`
			MitreTechnique string `json:"mitre_technique"`
		} `json:"threats"`
		Drift []struct {
			ResourceID    string `json:"resource_id"`
			ResourceType  string `json:"resource_type"`
			ChangeType    string `json:"change_type"`
			PreviousState string `json:"previous_state"`
			NewState      string `json:"new_state"`
			ChangedBy     string `json:"changed_by"`
			Provider      string `json:"provider"`
			Region        string `json:"region"`
			Severity      string `json:"severity"`
		} `json:"drift"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid payload: " + err.Error()})
		return
	}
	ingested := map[string]int{}
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		for _, a := range body.Assets {
			if strings.TrimSpace(a.Name) == "" {
				continue
			}
			st := a.Status
			if st == "" {
				st = "running"
			}
			if _, err := tx.Exec(`INSERT INTO cloud_assets (tenant_id, account_id, name, resource_type, provider, region, owner, tags, risk_score, internet_exposed, status, last_activity)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,NOW())`,
				tid, a.AccountID, a.Name, a.ResourceType, strings.ToLower(a.Provider), a.Region, a.Owner, a.Tags, a.RiskScore, a.InternetExposed, st); err != nil {
				return err
			}
			ingested["assets"]++
		}
		for _, f := range body.Findings {
			if strings.TrimSpace(f.Title) == "" {
				continue
			}
			sev := defaultStr(f.Severity, "medium")
			if _, err := tx.Exec(`INSERT INTO cloud_findings (tenant_id, asset_id, category, title, description, severity, provider, region, resource_type, resource_id, remediation, status, framework, control_id)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'open',$12,$13)`,
				tid, f.AssetID, defaultStr(f.Category, "misconfiguration"), f.Title, f.Description, sev, strings.ToLower(f.Provider), f.Region, f.ResourceType, f.ResourceID, f.Remediation, f.Framework, f.ControlID); err != nil {
				return err
			}
			ingested["findings"]++
		}
		for _, id := range body.Identities {
			if strings.TrimSpace(id.Name) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO cloud_identities (tenant_id, name, identity_type, provider, account_id, permissions, last_used, is_dormant, mfa_enabled, access_key_age_days, risk_level)
				VALUES ($1,$2,$3,$4,$5,$6,NOW(),$7,$8,$9,$10)`,
				tid, id.Name, defaultStr(id.IdentityType, "iam_user"), strings.ToLower(id.Provider), id.AccountID, id.Permissions, id.IsDormant, id.MFAEnabled, id.AccessKeyAgeDays, defaultStr(id.RiskLevel, "low")); err != nil {
				return err
			}
			ingested["identities"]++
		}
		for _, t := range body.Threats {
			if strings.TrimSpace(t.ThreatType) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO cloud_threats (tenant_id, threat_type, provider, region, source_ip, source_user, resource_id, resource_type, severity, details, status, mitre_technique)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'open',$11)`,
				tid, t.ThreatType, strings.ToLower(t.Provider), t.Region, t.SourceIP, t.SourceUser, t.ResourceID, t.ResourceType, defaultStr(t.Severity, "high"), t.Details, t.MitreTechnique); err != nil {
				return err
			}
			ingested["threats"]++
		}
		for _, d := range body.Drift {
			if strings.TrimSpace(d.ResourceID) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO cloud_drift_events (tenant_id, resource_id, resource_type, change_type, previous_state, new_state, changed_by, provider, region, severity, acknowledged)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,FALSE)`,
				tid, d.ResourceID, d.ResourceType, defaultStr(d.ChangeType, "config_change"), d.PreviousState, d.NewState, d.ChangedBy, strings.ToLower(d.Provider), d.Region, defaultStr(d.Severity, "medium")); err != nil {
				return err
			}
			ingested["drift"]++
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to ingest cloud telemetry"})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"status": "ingested", "counts": ingested})
}

// ── 2. Email Security Ingest (POST /api/email/ingest) ─────────────────────────

func PostEmailIngest(c *gin.Context) {
	tid := tenantIDFromContext(c)
	var body struct {
		Messages []struct {
			MessageID      string `json:"message_id"`
			Sender         string `json:"sender"`
			Recipient      string `json:"recipient"`
			Subject        string `json:"subject"`
			Status         string `json:"status"`
			ThreatType     string `json:"threat_type"`
			ThreatScore    int    `json:"threat_score"`
			Direction      string `json:"direction"`
			SizeBytes      int    `json:"size_bytes"`
			SPFResult      string `json:"spf_result"`
			DKIMResult     string `json:"dkim_result"`
			DMARCResult    string `json:"dmarc_result"`
			DMARCPolicy    string `json:"dmarc_policy"`
			HasAttachment  bool   `json:"has_attachment"`
			AttachmentCnt  int    `json:"attachment_count"`
			URLCount       int    `json:"url_count"`
		} `json:"messages"`
		Attachments []struct {
			MessageID     string `json:"message_id"`
			Filename      string `json:"filename"`
			FileType      string `json:"file_type"`
			FileSize      int    `json:"file_size"`
			SHA256        string `json:"sha256"`
			MD5           string `json:"md5"`
			Verdict       string `json:"verdict"`
			HasMacros     bool   `json:"has_macros"`
			HasEmbedded   bool   `json:"has_embedded"`
			SandboxResult string `json:"sandbox_result"`
		} `json:"attachments"`
		URLs []struct {
			MessageID         string `json:"message_id"`
			URL               string `json:"url"`
			Domain            string `json:"domain"`
			Reputation        string `json:"reputation"`
			RedirectCount     int    `json:"redirect_count"`
			IsShortened       bool   `json:"is_shortened"`
			IsNewlyRegistered bool   `json:"is_newly_registered"`
			HasLoginForm      bool   `json:"has_login_form"`
			IsTyposquatting   bool   `json:"is_typosquatting"`
			Verdict           string `json:"verdict"`
			ClickCount        int    `json:"click_count"`
		} `json:"urls"`
		Reported []struct {
			ReporterEmail  string `json:"reporter_email"`
			MessageID      string `json:"message_id"`
			Subject        string `json:"subject"`
			OriginalSender string `json:"original_sender"`
			AutoVerdict    string `json:"auto_verdict"`
		} `json:"reported"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid payload: " + err.Error()})
		return
	}
	ingested := map[string]int{}
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		// Load enabled email_policies to evaluate ingested messages
		type pol struct {
			Action   string
			Criteria string
		}
		var pols []pol
		if pRows, pErr := tx.Query(`SELECT action, COALESCE(criteria,'') FROM email_policies WHERE tenant_id=$1 AND enabled=TRUE ORDER BY priority ASC`, tid); pErr == nil {
			defer pRows.Close()
			for pRows.Next() {
				var p pol
				if pRows.Scan(&p.Action, &p.Criteria) == nil {
					pols = append(pols, p)
				}
			}
		}

		for _, m := range body.Messages {
			if strings.TrimSpace(m.Sender) == "" {
				continue
			}
			msgID := defaultStr(m.MessageID, fmt.Sprintf("<%d@ingested.xcloak>", time.Now().UnixNano()))
			status := defaultStr(m.Status, "delivered")
			hay := strings.ToLower(m.Sender + " " + m.Subject + " " + m.ThreatType)
			for _, p := range pols {
				if p.Criteria != "" && strings.Contains(hay, strings.ToLower(p.Criteria)) {
					if p.Action == "block" {
						status = "blocked"
					} else if p.Action == "quarantine" {
						status = "quarantined"
					}
					break
				}
			}
			if _, err := tx.Exec(`INSERT INTO email_messages
				(tenant_id, message_id, sender, recipient, subject, timestamp, status, has_attachment, attachment_count, url_count, threat_score, delivery_status, threat_type, direction, size_bytes, spf_result, dkim_result, dmarc_result, dmarc_policy)
				VALUES ($1,$2,$3,$4,$5,NOW(),$6,$7,$8,$9,$10,$6,$11,$12,$13,$14,$15,$16,$17)`,
				tid, msgID, m.Sender, m.Recipient, m.Subject, status, m.HasAttachment, m.AttachmentCnt, m.URLCount, m.ThreatScore,
				defaultStr(m.ThreatType, "clean"), defaultStr(m.Direction, "inbound"), m.SizeBytes,
				defaultStr(m.SPFResult, "none"), defaultStr(m.DKIMResult, "none"), defaultStr(m.DMARCResult, "none"), defaultStr(m.DMARCPolicy, "none")); err != nil {
				return err
			}
			ingested["messages"]++
		}
		for _, a := range body.Attachments {
			if strings.TrimSpace(a.Filename) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO email_attachments (tenant_id, message_id, filename, file_type, file_size, sha256, md5, verdict, has_macros, has_embedded, sandbox_result)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
				tid, a.MessageID, a.Filename, a.FileType, a.FileSize, a.SHA256, a.MD5, defaultStr(a.Verdict, "clean"), a.HasMacros, a.HasEmbedded, a.SandboxResult); err != nil {
				return err
			}
			ingested["attachments"]++
		}
		for _, u := range body.URLs {
			if strings.TrimSpace(u.URL) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO email_urls (tenant_id, message_id, url, domain, reputation, redirect_count, is_shortened, is_newly_registered, has_login_form, is_typosquatting, verdict, click_count)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
				tid, u.MessageID, u.URL, u.Domain, defaultStr(u.Reputation, "unknown"), u.RedirectCount, u.IsShortened, u.IsNewlyRegistered, u.HasLoginForm, u.IsTyposquatting, defaultStr(u.Verdict, "clean"), u.ClickCount); err != nil {
				return err
			}
			ingested["urls"]++
		}
		for _, r := range body.Reported {
			if strings.TrimSpace(r.ReporterEmail) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO email_reported (tenant_id, reporter_email, message_id, subject, original_sender, reported_at, triage_status, auto_verdict)
				VALUES ($1,$2,$3,$4,$5,NOW(),'pending',$6)`,
				tid, r.ReporterEmail, r.MessageID, r.Subject, r.OriginalSender, defaultStr(r.AutoVerdict, "suspicious")); err != nil {
				return err
			}
			ingested["reported"]++
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to ingest email telemetry"})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"status": "ingested", "counts": ingested})
}

// ── 3. Containers / Kubernetes Ingest (POST /api/containers/ingest) ───────────

func PostContainerIngest(c *gin.Context) {
	tid := tenantIDFromContext(c)
	var body struct {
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
			RunAsRoot         bool   `json:"run_as_root"`
			HasResourceLimits bool   `json:"has_resource_limits"`
			RiskScore         int    `json:"risk_score"`
		} `json:"pods"`
		Images []struct {
			Image          string `json:"image"`
			Registry       string `json:"registry"`
			Tag            string `json:"tag"`
			OS             string `json:"os"`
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
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid payload: " + err.Error()})
		return
	}
	ingested := map[string]int{}
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		for _, cl := range body.Clusters {
			if strings.TrimSpace(cl.Name) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO k8s_clusters (tenant_id, name, provider, k8s_version, node_count, status, region, risk_score, compliance_score, last_scan)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,NOW())`,
				tid, cl.Name, defaultStr(cl.Provider, "kubernetes"), cl.K8sVersion, cl.NodeCount, defaultStr(cl.Status, "healthy"), cl.Region, cl.RiskScore, cl.ComplianceScore); err != nil {
				return err
			}
			ingested["clusters"]++
		}
		for _, n := range body.Nodes {
			if strings.TrimSpace(n.Name) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO k8s_nodes (tenant_id, cluster_id, name, os, kernel, cpu_cores, memory_gb, pod_count, runtime, risk_score, vuln_count, status, last_heartbeat)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,NOW())`,
				tid, n.ClusterID, n.Name, n.OS, n.Kernel, n.CPUCores, n.MemoryGB, n.PodCount, defaultStr(n.Runtime, "containerd"), n.RiskScore, n.VulnCount, defaultStr(n.Status, "ready")); err != nil {
				return err
			}
			ingested["nodes"]++
		}
		for _, p := range body.Pods {
			if strings.TrimSpace(p.Name) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO k8s_pods (tenant_id, cluster_id, namespace, name, image, status, is_privileged, host_network, run_as_root, has_resource_limits, risk_score)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
				tid, p.ClusterID, defaultStr(p.Namespace, "default"), p.Name, p.Image, defaultStr(p.Status, "Running"), p.IsPrivileged, p.HostNetwork, p.RunAsRoot, p.HasResourceLimits, p.RiskScore); err != nil {
				return err
			}
			ingested["pods"]++
		}
		for _, img := range body.Images {
			if strings.TrimSpace(img.Image) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO k8s_images (tenant_id, image, registry, tag, os, cve_critical, cve_high, cve_medium, cve_low, has_secrets, malware_found, signature_valid, sbom_available, age_days, risk_score, last_scanned)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,NOW())`,
				tid, img.Image, defaultStr(img.Registry, "docker.io"), defaultStr(img.Tag, "latest"), img.OS, img.CVECritical, img.CVEHigh, img.CVEMedium, img.CVELow, img.HasSecrets, img.MalwareFound, img.SignatureValid, img.SBOMAvailable, img.AgeDays, img.RiskScore); err != nil {
				return err
			}
			ingested["images"]++
		}
		for _, a := range body.RuntimeAlerts {
			if strings.TrimSpace(a.AlertType) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO k8s_runtime_alerts (tenant_id, cluster_id, namespace, pod_name, container_name, alert_type, severity, description, process, command, source_ip, mitre_technique, status)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'open')`,
				tid, a.ClusterID, defaultStr(a.Namespace, "default"), a.PodName, a.ContainerName, a.AlertType, defaultStr(a.Severity, "high"), a.Description, a.Process, a.Command, a.SourceIP, a.MitreTechnique); err != nil {
				return err
			}
			ingested["runtime_alerts"]++
		}
		for _, r := range body.RBACFindings {
			if strings.TrimSpace(r.Name) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO k8s_rbac_findings (tenant_id, cluster_id, kind, name, namespace, subject, permissions, finding_type, severity, description)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
				tid, r.ClusterID, defaultStr(r.Kind, "ClusterRole"), r.Name, r.Namespace, r.Subject, r.Permissions, r.FindingType, defaultStr(r.Severity, "high"), r.Description); err != nil {
				return err
			}
			ingested["rbac_findings"]++
		}
		for _, np := range body.NetworkPolicies {
			if strings.TrimSpace(np.Name) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO k8s_network_policies (tenant_id, cluster_id, namespace, name, policy_type, direction, status, pod_selector, peer, port)
				VALUES ($1,$2,$3,$4,'NetworkPolicy',$5,$6,$7,$8,$9)`,
				tid, np.ClusterID, defaultStr(np.Namespace, "default"), np.Name, defaultStr(np.Direction, "ingress"), defaultStr(np.Status, "active"), np.PodSelector, np.Peer, np.Port); err != nil {
				return err
			}
			ingested["network_policies"]++
		}
		for _, v := range body.AdmissionViolations {
			if strings.TrimSpace(v.Workload) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO k8s_admission_violations (tenant_id, cluster_id, namespace, workload, kind, violation_type, severity, description, action)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
				tid, v.ClusterID, defaultStr(v.Namespace, "default"), v.Workload, defaultStr(v.Kind, "Deployment"), v.ViolationType, defaultStr(v.Severity, "high"), v.Description, defaultStr(v.Action, "denied")); err != nil {
				return err
			}
			ingested["admission_violations"]++
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to ingest container telemetry"})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"status": "ingested", "counts": ingested})
}

// ── 4. Active Directory Ingest (POST /api/ad/ingest) ──────────────────────────

func PostADIngest(c *gin.Context) {
	tid := tenantIDFromContext(c)
	var body struct {
		Domains []struct {
			Name            string `json:"name"`
			NetBIOS         string `json:"netbios"`
			FunctionalLevel string `json:"functional_level"`
			DCCount         int    `json:"dc_count"`
			UserCount       int    `json:"user_count"`
			GroupCount      int    `json:"group_count"`
			ComputerCount   int    `json:"computer_count"`
			GPOCount        int    `json:"gpo_count"`
			OUCount         int    `json:"ou_count"`
			SiteCount       int    `json:"site_count"`
			TrustCount      int    `json:"trust_count"`
			RiskScore       int    `json:"risk_score"`
		} `json:"domains"`
		Users []struct {
			DomainID             int    `json:"domain_id"`
			SamAccount           string `json:"sam_account"`
			DisplayName          string `json:"display_name"`
			Email                string `json:"email"`
			Department           string `json:"department"`
			Groups               string `json:"groups"`
			IsAdmin              bool   `json:"is_admin"`
			IsServiceAccount     bool   `json:"is_service_account"`
			IsEnabled            bool   `json:"is_enabled"`
			PasswordNeverExpires bool   `json:"password_never_expires"`
			RiskScore            int    `json:"risk_score"`
		} `json:"users"`
		Computers []struct {
			DomainID                   int    `json:"domain_id"`
			Name                       string `json:"name"`
			OS                         string `json:"os"`
			IsEnabled                  bool   `json:"is_enabled"`
			IsStale                    bool   `json:"is_stale"`
			HasUnconstrainedDelegation bool   `json:"has_unconstrained_delegation"`
			RiskScore                  int    `json:"risk_score"`
		} `json:"computers"`
		Events []struct {
			EventType      string `json:"event_type"`
			Severity       string `json:"severity"`
			SourceUser     string `json:"source_user"`
			SourceComputer string `json:"source_computer"`
			SourceIP       string `json:"source_ip"`
			Target         string `json:"target"`
			AuthType       string `json:"auth_type"`
			Description    string `json:"description"`
			EventID        int    `json:"event_id"`
		} `json:"events"`
		Attacks []struct {
			AttackType     string `json:"attack_type"`
			Severity       string `json:"severity"`
			SourceUser     string `json:"source_user"`
			SourceComputer string `json:"source_computer"`
			SourceIP       string `json:"source_ip"`
			Target         string `json:"target"`
			Technique      string `json:"technique"`
			Description    string `json:"description"`
			MitreTechnique string `json:"mitre_technique"`
		} `json:"attacks"`
		GPOs []struct {
			DomainID  int    `json:"domain_id"`
			Name      string `json:"name"`
			Status    string `json:"status"`
			LinkedOUs string `json:"linked_ous"`
		} `json:"gpos"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid payload: " + err.Error()})
		return
	}
	ingested := map[string]int{}
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		for _, d := range body.Domains {
			if strings.TrimSpace(d.Name) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO ad_domains (tenant_id, name, netbios, functional_level, dc_count, user_count, group_count, computer_count, gpo_count, ou_count, site_count, trust_count, risk_score)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
				tid, d.Name, d.NetBIOS, d.FunctionalLevel, d.DCCount, d.UserCount, d.GroupCount, d.ComputerCount, d.GPOCount, d.OUCount, d.SiteCount, d.TrustCount, d.RiskScore); err != nil {
				return err
			}
			ingested["domains"]++
		}
		for _, u := range body.Users {
			if strings.TrimSpace(u.SamAccount) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO ad_users (tenant_id, domain_id, sam_account, display_name, email, department, groups, is_admin, is_service_account, is_enabled, password_never_expires, last_logon, risk_score)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,NOW(),$12)`,
				tid, u.DomainID, u.SamAccount, u.DisplayName, u.Email, u.Department, u.Groups, u.IsAdmin, u.IsServiceAccount, u.IsEnabled, u.PasswordNeverExpires, u.RiskScore); err != nil {
				return err
			}
			ingested["users"]++
		}
		for _, comp := range body.Computers {
			if strings.TrimSpace(comp.Name) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO ad_computers (tenant_id, domain_id, name, os, last_logon, is_enabled, is_stale, has_unconstrained_delegation, risk_score)
				VALUES ($1,$2,$3,$4,NOW(),$5,$6,$7,$8)`,
				tid, comp.DomainID, comp.Name, comp.OS, comp.IsEnabled, comp.IsStale, comp.HasUnconstrainedDelegation, comp.RiskScore); err != nil {
				return err
			}
			ingested["computers"]++
		}
		for _, ev := range body.Events {
			if strings.TrimSpace(ev.EventType) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO ad_events (tenant_id, event_type, severity, source_user, source_computer, source_ip, target, auth_type, description, event_id, status)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'open')`,
				tid, ev.EventType, defaultStr(ev.Severity, "medium"), ev.SourceUser, ev.SourceComputer, ev.SourceIP, ev.Target, ev.AuthType, ev.Description, ev.EventID); err != nil {
				return err
			}
			ingested["events"]++
		}
		for _, a := range body.Attacks {
			if strings.TrimSpace(a.AttackType) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO ad_attacks (tenant_id, attack_type, severity, source_user, source_computer, source_ip, target, technique, description, mitre_technique, status)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'open')`,
				tid, a.AttackType, defaultStr(a.Severity, "high"), a.SourceUser, a.SourceComputer, a.SourceIP, a.Target, a.Technique, a.Description, a.MitreTechnique); err != nil {
				return err
			}
			ingested["attacks"]++
		}
		for _, g := range body.GPOs {
			if strings.TrimSpace(g.Name) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO ad_gpo (tenant_id, domain_id, name, status, linked_ous, last_modified)
				VALUES ($1,$2,$3,$4,$5,NOW())`,
				tid, g.DomainID, g.Name, defaultStr(g.Status, "enabled"), g.LinkedOUs); err != nil {
				return err
			}
			ingested["gpos"]++
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to ingest AD telemetry"})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"status": "ingested", "counts": ingested})
}

// ── 5. Supply Chain Ingest (POST /api/supply-chain/ingest) ────────────────────

func PostSupplyChainIngest(c *gin.Context) {
	tid := tenantIDFromContext(c)
	var body struct {
		Repositories []struct {
			Name             string `json:"name"`
			Owner            string `json:"owner"`
			Platform         string `json:"platform"`
			Language         string `json:"language"`
			DefaultBranch    string `json:"default_branch"`
			ContributorCount int    `json:"contributor_count"`
			IsPrivate        bool   `json:"is_private"`
			DepCount         int    `json:"dep_count"`
			RiskScore        int    `json:"risk_score"`
		} `json:"repositories"`
		Dependencies []struct {
			RepoID        int    `json:"repo_id"`
			PackageName   string `json:"package_name"`
			Version       string `json:"version"`
			LatestVersion string `json:"latest_version"`
			Ecosystem     string `json:"ecosystem"`
			License       string `json:"license"`
			CVECount      int    `json:"cve_count"`
			IsDirect      bool   `json:"is_direct"`
			IsOutdated    bool   `json:"is_outdated"`
			RiskScore     int    `json:"risk_score"`
		} `json:"dependencies"`
		Vulnerabilities []struct {
			DepID            int     `json:"dep_id"`
			CVEID            string  `json:"cve_id"`
			CVSS             float64 `json:"cvss"`
			EPSS             float64 `json:"epss"`
			IsKEV            bool    `json:"is_kev"`
			FixVersion       string  `json:"fix_version"`
			HasExploit       bool    `json:"has_exploit"`
			Severity         string  `json:"severity"`
			Description      string  `json:"description"`
			AffectedProjects string  `json:"affected_projects"`
		} `json:"vulnerabilities"`
		SBOMs []struct {
			RepoID             int    `json:"repo_id"`
			ArtifactName       string `json:"artifact_name"`
			Format             string `json:"format"`
			ComponentCount     int    `json:"component_count"`
			LicenseCount       int    `json:"license_count"`
			SupplierCount      int    `json:"supplier_count"`
			HasVulnerabilities bool   `json:"has_vulnerabilities"`
		} `json:"sboms"`
		Pipelines []struct {
			RepoID              int    `json:"repo_id"`
			Name                string `json:"name"`
			Platform            string `json:"platform"`
			Status              string `json:"status"`
			HasSecrets          bool   `json:"has_secrets"`
			HasUntrustedActions bool   `json:"has_untrusted_actions"`
			HasPinnedVersions   bool   `json:"has_pinned_versions"`
			RiskScore           int    `json:"risk_score"`
		} `json:"pipelines"`
		Artifacts []struct {
			PipelineID          int    `json:"pipeline_id"`
			Name                string `json:"name"`
			ArtifactType        string `json:"artifact_type"`
			Version             string `json:"version"`
			IsSigned            bool   `json:"is_signed"`
			HasSBOM             bool   `json:"has_sbom"`
			ArtifactHash        string `json:"artifact_hash"`
			ProvenanceAvailable bool   `json:"provenance_available"`
			Builder             string `json:"builder"`
			SourceCommit        string `json:"source_commit"`
			SLSALevel           int    `json:"slsa_level"`
			Attestation         string `json:"attestation"`
			RiskScore           int    `json:"risk_score"`
		} `json:"artifacts"`
		Secrets []struct {
			RepoID     int    `json:"repo_id"`
			SecretType string `json:"secret_type"`
			FilePath   string `json:"file_path"`
			CommitHash string `json:"commit_hash"`
			Severity   string `json:"severity"`
		} `json:"secrets"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid payload: " + err.Error()})
		return
	}
	ingested := map[string]int{}
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		for _, r := range body.Repositories {
			if strings.TrimSpace(r.Name) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO sc_repositories (tenant_id, name, owner, platform, language, default_branch, last_commit, contributor_count, is_private, dep_count, risk_score)
				VALUES ($1,$2,$3,$4,$5,$6,NOW(),$7,$8,$9,$10)`,
				tid, r.Name, r.Owner, defaultStr(r.Platform, "github"), r.Language, defaultStr(r.DefaultBranch, "main"), r.ContributorCount, r.IsPrivate, r.DepCount, r.RiskScore); err != nil {
				return err
			}
			ingested["repositories"]++
		}
		for _, d := range body.Dependencies {
			if strings.TrimSpace(d.PackageName) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO sc_dependencies (tenant_id, repo_id, package_name, version, latest_version, ecosystem, license, cve_count, is_direct, is_outdated, risk_score)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
				tid, d.RepoID, d.PackageName, d.Version, d.LatestVersion, d.Ecosystem, d.License, d.CVECount, d.IsDirect, d.IsOutdated, d.RiskScore); err != nil {
				return err
			}
			ingested["dependencies"]++
		}
		for _, v := range body.Vulnerabilities {
			if strings.TrimSpace(v.CVEID) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO sc_vulnerabilities (tenant_id, dep_id, cve_id, cvss, epss, is_kev, fix_version, has_exploit, severity, description, affected_projects)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
				tid, v.DepID, v.CVEID, v.CVSS, v.EPSS, v.IsKEV, v.FixVersion, v.HasExploit, defaultStr(v.Severity, "high"), v.Description, v.AffectedProjects); err != nil {
				return err
			}
			ingested["vulnerabilities"]++
		}
		for _, s := range body.SBOMs {
			if strings.TrimSpace(s.ArtifactName) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO sc_sboms (tenant_id, repo_id, artifact_name, format, component_count, license_count, supplier_count, has_vulnerabilities, generated_at)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NOW())`,
				tid, s.RepoID, s.ArtifactName, defaultStr(s.Format, "cyclonedx"), s.ComponentCount, s.LicenseCount, s.SupplierCount, s.HasVulnerabilities); err != nil {
				return err
			}
			ingested["sboms"]++
		}
		for _, p := range body.Pipelines {
			if strings.TrimSpace(p.Name) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO sc_build_pipelines (tenant_id, repo_id, name, platform, status, last_run, has_secrets, has_untrusted_actions, has_pinned_versions, risk_score)
				VALUES ($1,$2,$3,$4,$5,NOW(),$6,$7,$8,$9)`,
				tid, p.RepoID, p.Name, defaultStr(p.Platform, "github_actions"), defaultStr(p.Status, "passing"), p.HasSecrets, p.HasUntrustedActions, p.HasPinnedVersions, p.RiskScore); err != nil {
				return err
			}
			ingested["pipelines"]++
		}
		for _, a := range body.Artifacts {
			if strings.TrimSpace(a.Name) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO sc_artifacts (tenant_id, pipeline_id, name, artifact_type, version, is_signed, has_sbom, artifact_hash, provenance_available, builder, source_commit, slsa_level, attestation, risk_score)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
				tid, a.PipelineID, a.Name, defaultStr(a.ArtifactType, "container"), a.Version, a.IsSigned, a.HasSBOM, a.ArtifactHash, a.ProvenanceAvailable, a.Builder, a.SourceCommit, a.SLSALevel, a.Attestation, a.RiskScore); err != nil {
				return err
			}
			ingested["artifacts"]++
		}
		for _, s := range body.Secrets {
			if strings.TrimSpace(s.SecretType) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO sc_secrets (tenant_id, repo_id, secret_type, file_path, commit_hash, severity, status)
				VALUES ($1,$2,$3,$4,$5,$6,'open')`,
				tid, s.RepoID, s.SecretType, s.FilePath, s.CommitHash, defaultStr(s.Severity, "critical")); err != nil {
				return err
			}
			ingested["secrets"]++
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to ingest supply chain telemetry"})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"status": "ingested", "counts": ingested})
}

// ── 6. OT / ICS Ingest (POST /api/ot/ingest) ──────────────────────────────────

func PostOTIngest(c *gin.Context) {
	tid := tenantIDFromContext(c)
	var body struct {
		Assets []struct {
			Name        string `json:"name"`
			AssetType   string `json:"asset_type"`
			Vendor      string `json:"vendor"`
			Model       string `json:"model"`
			Firmware    string `json:"firmware"`
			IP          string `json:"ip"`
			MAC         string `json:"mac"`
			Zone        string `json:"zone"`
			Site        string `json:"site"`
			PurdueLevel int    `json:"purdue_level"`
			Criticality string `json:"criticality"`
			RiskScore   int    `json:"risk_score"`
			IsOnline    bool   `json:"is_online"`
			UptimeHours int    `json:"uptime_hours"`
		} `json:"assets"`
		Traffic []struct {
			SrcIP        string `json:"src_ip"`
			DstIP        string `json:"dst_ip"`
			Protocol     string `json:"protocol"`
			FunctionCode string `json:"function_code"`
			Operation    string `json:"operation"`
			RegisterAddr string `json:"register_addr"`
			Value        string `json:"value"`
			IsAuthorized bool   `json:"is_authorized"`
			Severity     string `json:"severity"`
		} `json:"traffic"`
		Alerts []struct {
			AssetID     int    `json:"asset_id"`
			AlertType   string `json:"alert_type"`
			Title       string `json:"title"`
			Description string `json:"description"`
			Severity    string `json:"severity"`
			Protocol    string `json:"protocol"`
			SrcIP       string `json:"src_ip"`
		} `json:"alerts"`
		Zones []struct {
			Name             string `json:"name"`
			PurdueLevel      int    `json:"purdue_level"`
			AssetCount       int    `json:"asset_count"`
			AllowedProtocols string `json:"allowed_protocols"`
			FirewallPolicy   string `json:"firewall_policy"`
			RiskScore        int    `json:"risk_score"`
		} `json:"zones"`
		FirmwareChanges []struct {
			AssetID         int    `json:"asset_id"`
			FirmwareVersion string `json:"firmware_version"`
			PreviousVersion string `json:"previous_version"`
			ChangedBy       string `json:"changed_by"`
			IsAuthorized    bool   `json:"is_authorized"`
		} `json:"firmware_changes"`
		Vulnerabilities []struct {
			AssetID                   int     `json:"asset_id"`
			CVEID                     string  `json:"cve_id"`
			CVSS                      float64 `json:"cvss"`
			Severity                  string  `json:"severity"`
			Title                     string  `json:"title"`
			VendorAdvisory            string  `json:"vendor_advisory"`
			PatchAvailable            bool    `json:"patch_available"`
			RequiresMaintenanceWindow bool    `json:"requires_maintenance_window"`
		} `json:"vulnerabilities"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid payload: " + err.Error()})
		return
	}
	ingested := map[string]int{}
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		for _, a := range body.Assets {
			if strings.TrimSpace(a.Name) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO ot_assets (tenant_id, name, asset_type, vendor, model, firmware, ip, mac, zone, site, purdue_level, criticality, risk_score, is_online, uptime_hours, last_seen)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,NOW())`,
				tid, a.Name, defaultStr(a.AssetType, "plc"), a.Vendor, a.Model, a.Firmware, a.IP, a.MAC, a.Zone, a.Site, a.PurdueLevel, defaultStr(a.Criticality, "high"), a.RiskScore, a.IsOnline, a.UptimeHours); err != nil {
				return err
			}
			ingested["assets"]++
		}
		for _, t := range body.Traffic {
			if strings.TrimSpace(t.Protocol) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO ot_traffic (tenant_id, src_ip, dst_ip, protocol, function_code, operation, register_addr, value, is_authorized, severity)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
				tid, t.SrcIP, t.DstIP, t.Protocol, t.FunctionCode, t.Operation, t.RegisterAddr, t.Value, t.IsAuthorized, defaultStr(t.Severity, "info")); err != nil {
				return err
			}
			ingested["traffic"]++
		}
		for _, al := range body.Alerts {
			if strings.TrimSpace(al.Title) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO ot_alerts (tenant_id, asset_id, alert_type, title, description, severity, protocol, src_ip, status)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'open')`,
				tid, al.AssetID, defaultStr(al.AlertType, "unauthorized_command"), al.Title, al.Description, defaultStr(al.Severity, "high"), al.Protocol, al.SrcIP); err != nil {
				return err
			}
			ingested["alerts"]++
		}
		for _, z := range body.Zones {
			if strings.TrimSpace(z.Name) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO ot_zones (tenant_id, name, purdue_level, asset_count, allowed_protocols, firewall_policy, risk_score)
				VALUES ($1,$2,$3,$4,$5,$6,$7)`,
				tid, z.Name, z.PurdueLevel, z.AssetCount, z.AllowedProtocols, defaultStr(z.FirewallPolicy, "strict"), z.RiskScore); err != nil {
				return err
			}
			ingested["zones"]++
		}
		for _, f := range body.FirmwareChanges {
			if strings.TrimSpace(f.FirmwareVersion) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO ot_firmware (tenant_id, asset_id, firmware_version, previous_version, changed_at, changed_by, is_authorized)
				VALUES ($1,$2,$3,$4,NOW(),$5,$6)`,
				tid, f.AssetID, f.FirmwareVersion, f.PreviousVersion, f.ChangedBy, f.IsAuthorized); err != nil {
				return err
			}
			ingested["firmware_changes"]++
		}
		for _, v := range body.Vulnerabilities {
			if strings.TrimSpace(v.CVEID) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO ot_vulnerabilities (tenant_id, asset_id, cve_id, cvss, severity, title, vendor_advisory, patch_available, requires_maintenance_window)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
				tid, v.AssetID, v.CVEID, v.CVSS, defaultStr(v.Severity, "high"), v.Title, v.VendorAdvisory, v.PatchAvailable, v.RequiresMaintenanceWindow); err != nil {
				return err
			}
			ingested["vulnerabilities"]++
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to ingest OT telemetry"})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"status": "ingested", "counts": ingested})
}

// ── 7. Process Injection Ingest (POST /api/process-injection/ingest) ──────────

func PostPIIngest(c *gin.Context) {
	tid := tenantIDFromContext(c)
	var body struct {
		Processes []struct {
			AgentID        int    `json:"agent_id"`
			Hostname       string `json:"hostname"`
			Name           string `json:"name"`
			PID            int    `json:"pid"`
			PPID           int    `json:"ppid"`
			Username       string `json:"username"`
			Cmdline        string `json:"cmdline"`
			Path           string `json:"path"`
			Signature      string `json:"signature"`
			SHA256         string `json:"sha256"`
			IntegrityLevel string `json:"integrity_level"`
			RiskScore      int    `json:"risk_score"`
		} `json:"processes"`
		Injections []struct {
			SrcPID         int    `json:"src_pid"`
			SrcName        string `json:"src_name"`
			DstPID         int    `json:"dst_pid"`
			DstName        string `json:"dst_name"`
			Technique      string `json:"technique"`
			APICall        string `json:"api_call"`
			Hostname       string `json:"hostname"`
			SHA256         string `json:"sha256"`
			Severity       string `json:"severity"`
			MitreTechnique string `json:"mitre_technique"`
		} `json:"injections"`
		Memory []struct {
			PID               int     `json:"pid"`
			ProcessName       string  `json:"process_name"`
			Hostname          string  `json:"hostname"`
			RegionType        string  `json:"region_type"`
			BaseAddr          string  `json:"base_addr"`
			SizeBytes         int64   `json:"size_bytes"`
			Protection        string  `json:"protection"`
			IsExecutable      bool    `json:"is_executable"`
			IsSuspicious      bool    `json:"is_suspicious"`
			Entropy           float64 `json:"entropy"`
			ContainsShellcode bool    `json:"contains_shellcode"`
			IsBacked          bool    `json:"is_backed"`
		} `json:"memory"`
		APICalls []struct {
			PID          int    `json:"pid"`
			ProcessName  string `json:"process_name"`
			TargetPID    int    `json:"target_pid"`
			APIName      string `json:"api_name"`
			Parameters   string `json:"parameters"`
			Hostname     string `json:"hostname"`
			IsSuspicious bool   `json:"is_suspicious"`
		} `json:"api_calls"`
		Modules []struct {
			AgentID      int    `json:"agent_id"`
			Hostname     string `json:"hostname"`
			PID          int    `json:"pid"`
			ProcessName  string `json:"process_name"`
			ModuleName   string `json:"module_name"`
			ModulePath   string `json:"module_path"`
			BaseAddress  string `json:"base_address"`
			IsSigned     bool   `json:"is_signed"`
			IsSuspicious bool   `json:"is_suspicious"`
			SHA256       string `json:"sha256"`
		} `json:"modules"`
		Handles []struct {
			AgentID       int    `json:"agent_id"`
			Hostname      string `json:"hostname"`
			SourcePID     int    `json:"source_pid"`
			SourceProcess string `json:"source_process"`
			TargetPID     int    `json:"target_pid"`
			TargetProcess string `json:"target_process"`
			HandleType    string `json:"handle_type"`
			AccessMask    string `json:"access_mask"`
			IsSuspicious  bool   `json:"is_suspicious"`
		} `json:"handles"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid payload: " + err.Error()})
		return
	}
	ingested := map[string]int{}
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		for _, p := range body.Processes {
			if strings.TrimSpace(p.Name) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO pi_processes (tenant_id, agent_id, hostname, name, pid, ppid, username, cmdline, path, signature, sha256, integrity_level, start_time, risk_score)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,NOW(),$13)`,
				tid, p.AgentID, p.Hostname, p.Name, p.PID, p.PPID, p.Username, p.Cmdline, p.Path, p.Signature, p.SHA256, defaultStr(p.IntegrityLevel, "medium"), p.RiskScore); err != nil {
				return err
			}
			ingested["processes"]++
		}
		for _, inj := range body.Injections {
			if strings.TrimSpace(inj.Technique) == "" {
				continue
			}
			var injID int
			if err := tx.QueryRow(`INSERT INTO pi_injections (tenant_id, src_pid, src_name, dst_pid, dst_name, technique, api_call, hostname, sha256, severity, status, mitre_technique)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'open',$11) RETURNING id`,
				tid, inj.SrcPID, inj.SrcName, inj.DstPID, inj.DstName, inj.Technique, inj.APICall, inj.Hostname, inj.SHA256, defaultStr(inj.Severity, "critical"), defaultStr(inj.MitreTechnique, "T1055")).Scan(&injID); err != nil {
				return err
			}
			_, _ = tx.Exec(`INSERT INTO pi_alerts (tenant_id, injection_id, title, description, technique, severity, mitre_technique, hostname, status)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'open')`,
				tid, injID, fmt.Sprintf("%s: %s -> %s", inj.Technique, inj.SrcName, inj.DstName),
				fmt.Sprintf("Detected %s via %s from PID %d (%s) into PID %d (%s)", inj.Technique, inj.APICall, inj.SrcPID, inj.SrcName, inj.DstPID, inj.DstName),
				inj.Technique, defaultStr(inj.Severity, "critical"), defaultStr(inj.MitreTechnique, "T1055"), inj.Hostname)
			ingested["injections"]++
		}
		for _, m := range body.Memory {
			if strings.TrimSpace(m.BaseAddr) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO pi_memory (tenant_id, pid, process_name, hostname, region_type, base_addr, size_bytes, protection, is_executable, is_suspicious, entropy, contains_shellcode, is_backed)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
				tid, m.PID, m.ProcessName, m.Hostname, defaultStr(m.RegionType, "MEM_PRIVATE"), m.BaseAddr, m.SizeBytes, defaultStr(m.Protection, "PAGE_EXECUTE_READWRITE"), m.IsExecutable, m.IsSuspicious, m.Entropy, m.ContainsShellcode, m.IsBacked); err != nil {
				return err
			}
			ingested["memory"]++
		}
		for _, ac := range body.APICalls {
			if strings.TrimSpace(ac.APIName) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO pi_api_calls (tenant_id, pid, process_name, target_pid, api_name, parameters, hostname, is_suspicious)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
				tid, ac.PID, ac.ProcessName, ac.TargetPID, ac.APIName, ac.Parameters, ac.Hostname, ac.IsSuspicious); err != nil {
				return err
			}
			ingested["api_calls"]++
		}
		for _, mod := range body.Modules {
			if strings.TrimSpace(mod.ModuleName) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO pi_modules (tenant_id, agent_id, hostname, pid, process_name, module_name, module_path, base_address, is_signed, is_suspicious, sha256)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
				tid, mod.AgentID, mod.Hostname, mod.PID, mod.ProcessName, mod.ModuleName, mod.ModulePath, mod.BaseAddress, mod.IsSigned, mod.IsSuspicious, mod.SHA256); err != nil {
				return err
			}
			ingested["modules"]++
		}
		for _, h := range body.Handles {
			if strings.TrimSpace(h.SourceProcess) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO pi_handles (tenant_id, agent_id, hostname, source_pid, source_process, target_pid, target_process, handle_type, access_mask, is_suspicious)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
				tid, h.AgentID, h.Hostname, h.SourcePID, h.SourceProcess, h.TargetPID, h.TargetProcess, defaultStr(h.HandleType, "Process"), h.AccessMask, h.IsSuspicious); err != nil {
				return err
			}
			ingested["handles"]++
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to ingest process injection telemetry"})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"status": "ingested", "counts": ingested})
}

// ── 8. Defense Evasion Ingest (POST /api/defense-evasion/ingest) ──────────────

func PostDEIngest(c *gin.Context) {
	tid := tenantIDFromContext(c)
	var body struct {
		Events []struct {
			Hostname    string `json:"hostname"`
			Category    string `json:"category"`
			Technique   string `json:"technique"`
			MitreID     string `json:"mitre_id"`
			Severity    string `json:"severity"`
			Description string `json:"description"`
			ProcessName string `json:"process_name"`
			Cmdline     string `json:"cmdline"`
			UserName    string `json:"user_name"`
		} `json:"events"`
		Controls []struct {
			Hostname    string `json:"hostname"`
			ControlName string `json:"control_name"`
			ControlType string `json:"control_type"`
			Status      string `json:"status"`
			Version     string `json:"version"`
			Tampered    bool   `json:"tampered"`
		} `json:"controls"`
		Tamper []struct {
			Hostname  string `json:"hostname"`
			Target    string `json:"target"`
			Action    string `json:"action"`
			ActorPID  int    `json:"actor_pid"`
			ActorName string `json:"actor_name"`
			Severity  string `json:"severity"`
			MitreID   string `json:"mitre_id"`
		} `json:"tamper"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid payload: " + err.Error()})
		return
	}
	ingested := map[string]int{}
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		for _, e := range body.Events {
			if strings.TrimSpace(e.Technique) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO de_events (tenant_id, hostname, category, technique, mitre_id, severity, status, description, process_name, cmdline, user_name)
				VALUES ($1,$2,$3,$4,$5,$6,'open',$7,$8,$9,$10)`,
				tid, e.Hostname, defaultStr(e.Category, "control_tampering"), e.Technique, defaultStr(e.MitreID, "T1562"), defaultStr(e.Severity, "high"), e.Description, e.ProcessName, e.Cmdline, e.UserName); err != nil {
				return err
			}
			ingested["events"]++
		}
		for _, ctrl := range body.Controls {
			if strings.TrimSpace(ctrl.ControlName) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO de_controls (tenant_id, hostname, control_name, control_type, status, last_check, version, tampered)
				VALUES ($1,$2,$3,$4,$5,NOW(),$6,$7)`,
				tid, ctrl.Hostname, ctrl.ControlName, defaultStr(ctrl.ControlType, "edr"), defaultStr(ctrl.Status, "active"), ctrl.Version, ctrl.Tampered); err != nil {
				return err
			}
			ingested["controls"]++
		}
		for _, t := range body.Tamper {
			if strings.TrimSpace(t.Target) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO de_tamper (tenant_id, hostname, target, action, actor_pid, actor_name, severity, mitre_id, status)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'open')`,
				tid, t.Hostname, t.Target, defaultStr(t.Action, "disabled"), t.ActorPID, t.ActorName, defaultStr(t.Severity, "critical"), defaultStr(t.MitreID, "T1562.001")); err != nil {
				return err
			}
			ingested["tamper"]++
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to ingest defense evasion telemetry"})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"status": "ingested", "counts": ingested})
}

func defaultStr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}
