package api

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"xcloak-platform/database"
	"xcloak-platform/services"
)

// campaignFromTechnique maps a MITRE technique to a campaign type heuristic.
func campaignFromTechnique(tech string) string {
	switch {
	case tech == "T1566" || strings.HasPrefix(tech, "T1566"):
		return "Phishing"
	case tech == "T1486" || tech == "T1490":
		return "Ransomware"
	case tech == "T1003" || strings.HasPrefix(tech, "T1003"):
		return "Credential Theft"
	case tech == "T1078" || tech == "T1021":
		return "Lateral Movement"
	case tech == "T1041" || tech == "T1048":
		return "Data Exfiltration"
	case tech == "T1071" || tech == "T1090":
		return "C2 / Botnet"
	case tech == "T1059" || tech == "T1055":
		return "Execution"
	default:
		return "Unknown"
	}
}

func clusterRiskScore(severity string, alertCount, hostCount int) int {
	score := alertCount * 5
	switch severity {
	case "critical":
		score += 40
	case "high":
		score += 20
	case "medium":
		score += 10
	}
	if hostCount > 1 {
		score += hostCount * 5
	}
	if score > 100 {
		return 100
	}
	return score
}

func clusterConfidence(alertCount int) int {
	c := 40 + alertCount*8
	if c > 95 {
		return 95
	}
	return c
}

// ── GetClusterOverview ────────────────────────────────────────────────────────

func GetClusterOverview(c *gin.Context) {
	tid := tenantIDFromContext(c)
	hours := parseHours(c, 24)

	var total, active, newCount, highRisk, closed, incidents, campaigns int
	var avgSizeRaw float64
	var confHigh int
	type dayBucket struct {
		Day   string `json:"day"`
		Count int    `json:"count"`
	}
	trend := []dayBucket{}
	statusBreakdown := map[string]int{}

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		tx.QueryRow(`SELECT COUNT(*) FROM alert_clusters WHERE tenant_id=$1`, tid).Scan(&total)
		tx.QueryRow(`SELECT COUNT(*) FROM alert_clusters WHERE tenant_id=$1 AND status='open'`, tid).Scan(&active)
		tx.QueryRow(`SELECT COUNT(*) FROM alert_clusters WHERE tenant_id=$1 AND first_seen > NOW()-($2::int)*INTERVAL'1 hour'`, tid, hours).Scan(&newCount)
		tx.QueryRow(`SELECT COUNT(*) FROM alert_clusters WHERE tenant_id=$1 AND alert_count>=5 AND status='open'`, tid).Scan(&highRisk)
		tx.QueryRow(`SELECT COUNT(*) FROM alert_clusters WHERE tenant_id=$1 AND status NOT IN ('open')`, tid).Scan(&closed)
		tx.QueryRow(`SELECT COUNT(*) FROM alert_clusters WHERE tenant_id=$1 AND auto_incident_id IS NOT NULL`, tid).Scan(&incidents)
		tx.QueryRow(`SELECT COUNT(DISTINCT COALESCE(NULLIF(mitre_technique,''),'unknown')) FROM alert_clusters WHERE tenant_id=$1 AND status='open'`, tid).Scan(&campaigns)

		tx.QueryRow(`SELECT COALESCE(AVG(alert_count),0) FROM alert_clusters WHERE tenant_id=$1`, tid).Scan(&avgSizeRaw)

		tx.QueryRow(`SELECT COUNT(*) FROM alert_clusters WHERE tenant_id=$1 AND alert_count>=3`, tid).Scan(&confHigh)

		// 7-day daily trend
		trendRows, _ := tx.Query(`
			SELECT TO_CHAR(DATE_TRUNC('day', first_seen),'YYYY-MM-DD'), COUNT(*)
			FROM alert_clusters
			WHERE tenant_id=$1 AND first_seen > NOW()-INTERVAL'7 days'
			GROUP BY 1 ORDER BY 1`, tid)
		if trendRows != nil {
			defer trendRows.Close()
			for trendRows.Next() {
				var b dayBucket
				trendRows.Scan(&b.Day, &b.Count)
				trend = append(trend, b)
			}
		}

		// Status breakdown
		statusRows, _ := tx.Query(`
			SELECT status, COUNT(*) FROM alert_clusters WHERE tenant_id=$1 GROUP BY status`, tid)
		if statusRows != nil {
			defer statusRows.Close()
			for statusRows.Next() {
				var s string
				var n int
				statusRows.Scan(&s, &n)
				statusBreakdown[s] = n
			}
		}
		return nil
	})

	confidence := 0
	if total > 0 {
		confidence = confHigh * 100 / total
	}
	if trend == nil {
		trend = []dayBucket{}
	}

	c.JSON(http.StatusOK, gin.H{
		"total":              total,
		"active_clusters":    active,
		"new_clusters":       newCount,
		"high_risk":          highRisk,
		"closed":             closed,
		"campaigns":          campaigns,
		"related_incidents":  incidents,
		"avg_cluster_size":   fmt.Sprintf("%.1f", avgSizeRaw),
		"cluster_confidence": confidence,
		"trend":              trend,
		"status_breakdown":   statusBreakdown,
	})
}

// ── GetClusterList ─────────────────────────────────────────────────────────────

type clusterListRow struct {
	ID             int       `json:"id"`
	ClusterKey     string    `json:"cluster_key"`
	MitreTechnique string    `json:"mitre_technique"`
	RuleName       string    `json:"rule_name"`
	AlertCount     int       `json:"alert_count"`
	FirstSeen      time.Time `json:"first_seen"`
	LastSeen       time.Time `json:"last_seen"`
	IncidentID     int       `json:"incident_id"`
	Status         string    `json:"status"`
	Severity       string    `json:"severity"`
	HostCount      int       `json:"host_count"`
	RiskScore      int       `json:"risk_score"`
	Confidence     int       `json:"confidence"`
	Campaign       string    `json:"campaign"`
}

func GetClusterList(c *gin.Context) {
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 100)
	status := c.DefaultQuery("status", "")

	where := "WHERE ac.tenant_id=$1"
	args := []any{tid}
	if status != "" && status != "all" {
		args = append(args, status)
		where += fmt.Sprintf(" AND ac.status=$%d", len(args))
	}
	args = append(args, limit)

	q := fmt.Sprintf(`
		SELECT ac.id,
		       ac.cluster_key,
		       COALESCE(ac.mitre_technique,''),
		       ac.rule_name,
		       ac.alert_count,
		       ac.first_seen,
		       ac.last_seen,
		       COALESCE(ac.auto_incident_id,0),
		       ac.status,
		       COALESCE((
		           SELECT a.severity FROM alerts a
		           JOIN alert_cluster_members acm2 ON acm2.alert_id=a.id
		           WHERE acm2.cluster_id=ac.id
		           ORDER BY CASE a.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END
		           LIMIT 1
		       ),'medium'),
		       COALESCE((
		           SELECT COUNT(DISTINCT a.agent_id)::int
		           FROM alerts a
		           JOIN alert_cluster_members acm3 ON acm3.alert_id=a.id
		           WHERE acm3.cluster_id=ac.id AND a.agent_id IS NOT NULL
		       ),0)
		FROM alert_clusters ac
		%s
		ORDER BY ac.last_seen DESC
		LIMIT $%d`, where, len(args))

	out := []clusterListRow{}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r clusterListRow
			rows.Scan(&r.ID, &r.ClusterKey, &r.MitreTechnique, &r.RuleName,
				&r.AlertCount, &r.FirstSeen, &r.LastSeen, &r.IncidentID,
				&r.Status, &r.Severity, &r.HostCount)
			r.RiskScore = clusterRiskScore(r.Severity, r.AlertCount, r.HostCount)
			r.Confidence = clusterConfidence(r.AlertCount)
			r.Campaign = campaignFromTechnique(r.MitreTechnique)
			out = append(out, r)
		}
		return nil
	})
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	if out == nil {
		out = []clusterListRow{}
	}
	c.JSON(http.StatusOK, out)
}

// ── GetClusterDetail ───────────────────────────────────────────────────────────

func GetClusterDetail(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	tid := tenantIDFromContext(c)

	// Core cluster row
	var r clusterListRow
	type AlertMember struct {
		ID             int       `json:"id"`
		RuleName       string    `json:"rule_name"`
		Severity       string    `json:"severity"`
		Status         string    `json:"status"`
		Hostname       string    `json:"hostname"`
		CreatedAt      time.Time `json:"created_at"`
		MitreTechnique string    `json:"mitre_technique"`
		MitreTactic    string    `json:"mitre_tactic"`
	}
	type HostEntry struct {
		Hostname string `json:"hostname"`
		AgentID  int    `json:"agent_id"`
		Count    int    `json:"count"`
	}
	type IPEntry struct {
		IP    string `json:"ip"`
		Count int    `json:"count"`
	}
	type MITREEntry struct {
		Technique string `json:"technique"`
		Tactic    string `json:"tactic"`
		Count     int    `json:"count"`
	}
	alerts := []AlertMember{}
	hosts := []HostEntry{}
	ips := []IPEntry{}
	mitre := []MITREEntry{}

	txErr := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		err := tx.QueryRow(`
			SELECT ac.id, ac.cluster_key, COALESCE(ac.mitre_technique,''), ac.rule_name,
			       ac.alert_count, ac.first_seen, ac.last_seen,
			       COALESCE(ac.auto_incident_id,0), ac.status,
			       COALESCE((
			           SELECT a.severity FROM alerts a
			           JOIN alert_cluster_members acm2 ON acm2.alert_id=a.id
			           WHERE acm2.cluster_id=ac.id
			           ORDER BY CASE a.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END
			           LIMIT 1
			       ),'medium'),
			       COALESCE((
			           SELECT COUNT(DISTINCT a.agent_id)::int
			           FROM alerts a
			           JOIN alert_cluster_members acm3 ON acm3.alert_id=a.id
			           WHERE acm3.cluster_id=ac.id AND a.agent_id IS NOT NULL
			       ),0)
			FROM alert_clusters ac
			WHERE ac.id=$1 AND ac.tenant_id=$2`, id, tid).
			Scan(&r.ID, &r.ClusterKey, &r.MitreTechnique, &r.RuleName,
				&r.AlertCount, &r.FirstSeen, &r.LastSeen, &r.IncidentID,
				&r.Status, &r.Severity, &r.HostCount)
		if err != nil {
			return err
		}
		r.RiskScore = clusterRiskScore(r.Severity, r.AlertCount, r.HostCount)
		r.Confidence = clusterConfidence(r.AlertCount)
		r.Campaign = campaignFromTechnique(r.MitreTechnique)

		// Member alerts. Previously selected `a.source_ip`, a column that does
		// not exist anywhere on `alerts` — the query itself always failed
		// outright (not merely a scan error), so this list has never once
		// returned any member alerts. Also added COALESCE for the other
		// nullable columns and now check each row's scan error instead of
		// discarding it (a discarded scan error left the Go zero-value struct
		// in the list — a blank/garbage row — instead of skipping it).
		alertRows, _ := tx.Query(`
			SELECT a.id, COALESCE(a.rule_name,''), COALESCE(a.severity,''), COALESCE(a.status,'open'),
			       COALESCE(ag.hostname,'unknown'), a.created_at,
			       COALESCE(a.mitre_technique,''), COALESCE(a.mitre_tactic,'')
			FROM alert_cluster_members acm
			JOIN alerts a ON a.id=acm.alert_id
			LEFT JOIN agents ag ON ag.id=a.agent_id
			WHERE acm.cluster_id=$1 AND a.tenant_id=$2
			ORDER BY a.created_at`, id, tid)
		if alertRows != nil {
			defer alertRows.Close()
			for alertRows.Next() {
				var a AlertMember
				if err := alertRows.Scan(&a.ID, &a.RuleName, &a.Severity, &a.Status,
					&a.Hostname, &a.CreatedAt, &a.MitreTechnique, &a.MitreTactic); err == nil {
					alerts = append(alerts, a)
				}
			}
		}

		// Distinct hosts
		hostRows, _ := tx.Query(`
			SELECT COALESCE(ag.hostname,'unknown'), COALESCE(a.agent_id,0), COUNT(*)::int
			FROM alert_cluster_members acm
			JOIN alerts a ON a.id=acm.alert_id
			LEFT JOIN agents ag ON ag.id=a.agent_id
			WHERE acm.cluster_id=$1 AND a.tenant_id=$2
			GROUP BY ag.hostname, a.agent_id
			ORDER BY 3 DESC`, id, tid)
		if hostRows != nil {
			defer hostRows.Close()
			for hostRows.Next() {
				var h HostEntry
				hostRows.Scan(&h.Hostname, &h.AgentID, &h.Count)
				hosts = append(hosts, h)
			}
		}

		// Distinct source IPs. `alerts` has no source_ip column at all (this
		// used to reference one that doesn't exist, so the query always failed
		// and this list was permanently empty) — the closest real per-alert IP
		// is the originating agent's own host IP, via the same agents join the
		// "Distinct hosts" query above already uses.
		ipRows, _ := tx.Query(`
			SELECT COALESCE(ag.ip_address,''), COUNT(*)::int
			FROM alert_cluster_members acm
			JOIN alerts a ON a.id=acm.alert_id
			LEFT JOIN agents ag ON ag.id=a.agent_id
			WHERE acm.cluster_id=$1 AND a.tenant_id=$2 AND ag.ip_address IS NOT NULL AND ag.ip_address!=''
			GROUP BY ag.ip_address ORDER BY 2 DESC LIMIT 20`, id, tid)
		if ipRows != nil {
			defer ipRows.Close()
			for ipRows.Next() {
				var e IPEntry
				ipRows.Scan(&e.IP, &e.Count)
				ips = append(ips, e)
			}
		}

		// MITRE breakdown
		mitreRows, _ := tx.Query(`
			SELECT COALESCE(a.mitre_technique,''), COALESCE(a.mitre_tactic,''), COUNT(*)::int
			FROM alert_cluster_members acm
			JOIN alerts a ON a.id=acm.alert_id
			WHERE acm.cluster_id=$1 AND a.tenant_id=$2
			GROUP BY a.mitre_technique, a.mitre_tactic
			ORDER BY 3 DESC`, id, tid)
		if mitreRows != nil {
			defer mitreRows.Close()
			for mitreRows.Next() {
				var e MITREEntry
				mitreRows.Scan(&e.Technique, &e.Tactic, &e.Count)
				mitre = append(mitre, e)
			}
		}
		return nil
	})
	if txErr != nil {
		c.JSON(404, gin.H{"error": "cluster not found"})
		return
	}
	if alerts == nil {
		alerts = []AlertMember{}
	}
	if hosts == nil {
		hosts = []HostEntry{}
	}
	if ips == nil {
		ips = []IPEntry{}
	}
	if mitre == nil {
		mitre = []MITREEntry{}
	}

	c.JSON(http.StatusOK, gin.H{
		"cluster": r,
		"alerts":  alerts,
		"hosts":   hosts,
		"ips":     ips,
		"mitre":   mitre,
	})
}

// ── GetClusterTimeline ─────────────────────────────────────────────────────────

func GetClusterTimeline(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	tid := tenantIDFromContext(c)

	// Previously selected `a.source_ip` — a column that does not exist
	// anywhere on `alerts` — so this endpoint always failed the query
	// outright and returned a 500 (silently swallowed by the frontend's
	// `.catch(() => ({ data: null }))`, so the cluster timeline just never
	// rendered and nobody saw an error). Also added COALESCE for the other
	// nullable columns and now check each row's scan error. The frontend's
	// `source_ip` display (line ~425 of clusters/page.tsx) was consequently
	// always blank even after that fix landed — it was never actually
	// populated. Wired to the originating agent's real host IP, same as
	// GetClusterDetail's "Distinct source IPs" panel and GetClusterGraph's
	// IP nodes.
	type TimelineEvent struct {
		ID             int       `json:"id"`
		RuleName       string    `json:"rule_name"`
		Severity       string    `json:"severity"`
		Hostname       string    `json:"hostname"`
		Time           time.Time `json:"time"`
		MitreTechnique string    `json:"mitre_technique"`
		MitreTactic    string    `json:"mitre_tactic"`
		Status         string    `json:"status"`
		SourceIP       string    `json:"source_ip"`
	}
	events := []TimelineEvent{}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT a.id, COALESCE(a.rule_name,''), COALESCE(a.severity,''), COALESCE(ag.hostname,'unknown'),
			       a.created_at, COALESCE(a.mitre_technique,''), COALESCE(a.mitre_tactic,''),
			       COALESCE(a.status,'open'), COALESCE(ag.ip_address,'')
			FROM alert_cluster_members acm
			JOIN alerts a ON a.id=acm.alert_id
			LEFT JOIN agents ag ON ag.id=a.agent_id
			WHERE acm.cluster_id=$1 AND a.tenant_id=$2
			ORDER BY a.created_at`, id, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e TimelineEvent
			if err := rows.Scan(&e.ID, &e.RuleName, &e.Severity, &e.Hostname,
				&e.Time, &e.MitreTechnique, &e.MitreTactic, &e.Status, &e.SourceIP); err != nil {
				continue
			}
			events = append(events, e)
		}
		return nil
	})
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	if events == nil {
		events = []TimelineEvent{}
	}
	c.JSON(http.StatusOK, gin.H{"events": events, "total": len(events)})
}

// ── GetClusterGraph ────────────────────────────────────────────────────────────

func GetClusterGraph(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	tid := tenantIDFromContext(c)

	type GraphNode struct {
		ID    string `json:"id"`
		Label string `json:"label"`
		Type  string `json:"type"` // host, rule, ip, incident
		Count int    `json:"count"`
	}
	type GraphEdge struct {
		Source string `json:"source"`
		Target string `json:"target"`
	}

	nodes := []GraphNode{}
	edges := []GraphEdge{}
	rulesSeen := map[string]bool{}
	var incidentID int
	var incidentTitle string

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		// Host nodes
		hostRows, _ := tx.Query(`
			SELECT COALESCE(ag.hostname,'unknown'), COALESCE(a.agent_id,0), COUNT(*)::int
			FROM alert_cluster_members acm
			JOIN alerts a ON a.id=acm.alert_id
			LEFT JOIN agents ag ON ag.id=a.agent_id
			WHERE acm.cluster_id=$1 AND a.tenant_id=$2
			GROUP BY ag.hostname, a.agent_id`, id, tid)
		if hostRows != nil {
			defer hostRows.Close()
			for hostRows.Next() {
				var hostname string
				var agentID, cnt int
				hostRows.Scan(&hostname, &agentID, &cnt)
				nodeID := fmt.Sprintf("host_%d", agentID)
				nodes = append(nodes, GraphNode{ID: nodeID, Label: hostname, Type: "host", Count: cnt})
			}
		}

		// Rule nodes + edges to hosts
		ruleRows, _ := tx.Query(`
			SELECT DISTINCT a.rule_name, COALESCE(a.mitre_technique,''), COALESCE(a.agent_id,0)
			FROM alert_cluster_members acm
			JOIN alerts a ON a.id=acm.alert_id
			WHERE acm.cluster_id=$1 AND a.tenant_id=$2`, id, tid)
		if ruleRows != nil {
			defer ruleRows.Close()
			for ruleRows.Next() {
				var ruleName, tech string
				var agentID int
				ruleRows.Scan(&ruleName, &tech, &agentID)
				ruleNodeID := "rule_" + strings.ReplaceAll(ruleName, " ", "_")
				if !rulesSeen[ruleNodeID] {
					rulesSeen[ruleNodeID] = true
					label := ruleName
					if tech != "" {
						label = fmt.Sprintf("%s (%s)", ruleName, tech)
					}
					nodes = append(nodes, GraphNode{ID: ruleNodeID, Label: label, Type: "rule", Count: 1})
				}
				if agentID > 0 {
					hostNodeID := fmt.Sprintf("host_%d", agentID)
					edges = append(edges, GraphEdge{Source: hostNodeID, Target: ruleNodeID})
				}
			}
		}

		// IP nodes + edges to rules. Same fix as GetClusterDetail's "Distinct
		// source IPs" above: `alerts` has no source_ip column, so this query
		// always failed outright and these graph nodes never appeared — use
		// the originating agent's host IP instead.
		ipRows, _ := tx.Query(`
			SELECT DISTINCT ag.ip_address, a.rule_name
			FROM alert_cluster_members acm
			JOIN alerts a ON a.id=acm.alert_id
			LEFT JOIN agents ag ON ag.id=a.agent_id
			WHERE acm.cluster_id=$1 AND a.tenant_id=$2 AND ag.ip_address IS NOT NULL AND ag.ip_address!=''
			LIMIT 20`, id, tid)
		ipsSeen := map[string]bool{}
		if ipRows != nil {
			defer ipRows.Close()
			for ipRows.Next() {
				var ip, ruleName string
				ipRows.Scan(&ip, &ruleName)
				ipNodeID := "ip_" + strings.ReplaceAll(ip, ".", "_")
				if !ipsSeen[ipNodeID] {
					ipsSeen[ipNodeID] = true
					nodes = append(nodes, GraphNode{ID: ipNodeID, Label: ip, Type: "ip", Count: 1})
				}
				ruleNodeID := "rule_" + strings.ReplaceAll(ruleName, " ", "_")
				edges = append(edges, GraphEdge{Source: ipNodeID, Target: ruleNodeID})
			}
		}

		// Incident node if promoted
		tx.QueryRow(`
			SELECT COALESCE(ac.auto_incident_id,0), COALESCE(i.title,'')
			FROM alert_clusters ac
			LEFT JOIN incidents i ON i.id=ac.auto_incident_id
			WHERE ac.id=$1 AND ac.tenant_id=$2`, id, tid).Scan(&incidentID, &incidentTitle)
		return nil
	})
	if incidentID > 0 {
		incNodeID := fmt.Sprintf("incident_%d", incidentID)
		if incidentTitle == "" {
			incidentTitle = fmt.Sprintf("Incident #%d", incidentID)
		}
		nodes = append(nodes, GraphNode{ID: incNodeID, Label: incidentTitle, Type: "incident", Count: incidentID})
		// Edge from each rule to the incident
		for nodeID := range rulesSeen {
			edges = append(edges, GraphEdge{Source: nodeID, Target: incNodeID})
		}
	}

	if nodes == nil {
		nodes = []GraphNode{}
	}
	if edges == nil {
		edges = []GraphEdge{}
	}
	c.JSON(http.StatusOK, gin.H{"nodes": nodes, "edges": edges})
}

// ── GetClusterAnalytics ────────────────────────────────────────────────────────

func GetClusterAnalytics(c *gin.Context) {
	tid := tenantIDFromContext(c)

	type SizeBucket struct {
		Bucket string `json:"bucket"`
		Count  int    `json:"count"`
	}
	type CampBucket struct {
		Technique string `json:"technique"`
		Campaign  string `json:"campaign"`
		Clusters  int    `json:"clusters"`
		Alerts    int    `json:"alerts"`
	}
	type TopCluster struct {
		ID         int    `json:"id"`
		RuleName   string `json:"rule_name"`
		AlertCount int    `json:"alert_count"`
		Status     string `json:"status"`
		Technique  string `json:"technique"`
	}
	sizeDist := []SizeBucket{}
	campaigns := []CampBucket{}
	topClusters := []TopCluster{}
	var mttrHours float64

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		// Size distribution
		sizeRows, _ := tx.Query(`
			SELECT
			  CASE
			    WHEN alert_count=1 THEN '1'
			    WHEN alert_count BETWEEN 2 AND 4 THEN '2-4'
			    WHEN alert_count BETWEEN 5 AND 9 THEN '5-9'
			    WHEN alert_count BETWEEN 10 AND 24 THEN '10-24'
			    ELSE '25+'
			  END AS bucket,
			  COUNT(*)::int
			FROM alert_clusters
			WHERE tenant_id=$1
			GROUP BY 1
			ORDER BY MIN(alert_count)`, tid)
		if sizeRows != nil {
			defer sizeRows.Close()
			for sizeRows.Next() {
				var b SizeBucket
				sizeRows.Scan(&b.Bucket, &b.Count)
				sizeDist = append(sizeDist, b)
			}
		}

		// Campaign breakdown
		campRows, _ := tx.Query(`
			SELECT COALESCE(mitre_technique,''), COUNT(*)::int, SUM(alert_count)::int
			FROM alert_clusters
			WHERE tenant_id=$1 AND status='open'
			GROUP BY mitre_technique
			ORDER BY 2 DESC LIMIT 15`, tid)
		if campRows != nil {
			defer campRows.Close()
			for campRows.Next() {
				var tech string
				var clusters, alerts int
				campRows.Scan(&tech, &clusters, &alerts)
				campaigns = append(campaigns, CampBucket{
					Technique: tech,
					Campaign:  campaignFromTechnique(tech),
					Clusters:  clusters,
					Alerts:    alerts,
				})
			}
		}

		// MTTR: average age of closed/suppressed clusters in hours
		tx.QueryRow(`
			SELECT COALESCE(AVG(EXTRACT(EPOCH FROM (last_seen - first_seen))/3600),0)
			FROM alert_clusters
			WHERE tenant_id=$1 AND status NOT IN ('open')`, tid).Scan(&mttrHours)

		// Top clusters by alert count
		topRows, _ := tx.Query(`
			SELECT id, rule_name, alert_count, status, COALESCE(mitre_technique,'')
			FROM alert_clusters WHERE tenant_id=$1
			ORDER BY alert_count DESC LIMIT 10`, tid)
		if topRows != nil {
			defer topRows.Close()
			for topRows.Next() {
				var tc TopCluster
				topRows.Scan(&tc.ID, &tc.RuleName, &tc.AlertCount, &tc.Status, &tc.Technique)
				topClusters = append(topClusters, tc)
			}
		}
		return nil
	})
	if sizeDist == nil {
		sizeDist = []SizeBucket{}
	}
	if campaigns == nil {
		campaigns = []CampBucket{}
	}
	if topClusters == nil {
		topClusters = []TopCluster{}
	}

	c.JSON(http.StatusOK, gin.H{
		"size_distribution": sizeDist,
		"campaigns":         campaigns,
		"top_clusters":      topClusters,
		"mttr_hours":        fmt.Sprintf("%.1f", mttrHours),
	})
}

// ── GetClusterCampaigns ────────────────────────────────────────────────────────

func GetClusterCampaigns(c *gin.Context) {
	tid := tenantIDFromContext(c)

	type CampaignRow struct {
		Technique    string    `json:"technique"`
		Campaign     string    `json:"campaign"`
		ClusterCount int       `json:"cluster_count"`
		TotalAlerts  int       `json:"total_alerts"`
		Latest       time.Time `json:"latest"`
		HasOpen      bool      `json:"has_open"`
		RiskLevel    string    `json:"risk_level"`
	}
	out := []CampaignRow{}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT COALESCE(NULLIF(mitre_technique,''),'Unknown'),
			       COUNT(*)::int AS cluster_count,
			       SUM(alert_count)::int AS total_alerts,
			       MAX(last_seen) AS latest,
			       MAX(
			           CASE status WHEN 'open' THEN 1 ELSE 0 END
			       )::int AS has_open
			FROM alert_clusters
			WHERE tenant_id=$1
			GROUP BY mitre_technique
			ORDER BY total_alerts DESC
			LIMIT 20`, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r CampaignRow
			var hasOpen int
			rows.Scan(&r.Technique, &r.ClusterCount, &r.TotalAlerts, &r.Latest, &hasOpen)
			r.HasOpen = hasOpen == 1
			r.Campaign = campaignFromTechnique(r.Technique)
			switch {
			case r.TotalAlerts >= 20:
				r.RiskLevel = "critical"
			case r.TotalAlerts >= 10:
				r.RiskLevel = "high"
			case r.TotalAlerts >= 5:
				r.RiskLevel = "medium"
			default:
				r.RiskLevel = "low"
			}
			out = append(out, r)
		}
		return nil
	})
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	if out == nil {
		out = []CampaignRow{}
	}
	c.JSON(http.StatusOK, gin.H{"campaigns": out})
}

// ── PostClusterAI ──────────────────────────────────────────────────────────────

func PostClusterAI(c *gin.Context) {
	tid := tenantIDFromContext(c)
	var body struct {
		Action    string `json:"action"` // summarize, root_cause, chain, campaign_detect
		ClusterID int    `json:"cluster_id"`
		Context   string `json:"context"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": "invalid request"})
		return
	}

	// The frontend's cluster selector explicitly promises "uses most recent
	// if blank" (cluster_id=0) — but nothing here ever implemented that
	// fallback, so a blank selection sent zero real context to the LLM,
	// which then hallucinated a plausible-looking but entirely fictional
	// analysis (verified live: invented systems "DBS1"/"WAS1" that don't
	// exist anywhere in this tenant's real agents). Resolve to the tenant's
	// most recently active cluster first.
	// Build context from cluster data
	var clusterContext string
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		if body.ClusterID <= 0 {
			tx.QueryRow(`SELECT id FROM alert_clusters WHERE tenant_id=$1 ORDER BY last_seen DESC LIMIT 1`, tid).Scan(&body.ClusterID)
		}
		if body.ClusterID > 0 {
			rows, _ := tx.Query(`
				SELECT a.rule_name, a.severity, COALESCE(a.mitre_technique,''),
				       COALESCE(ag.hostname,'unknown'), a.created_at
				FROM alert_cluster_members acm
				JOIN alerts a ON a.id=acm.alert_id
				LEFT JOIN agents ag ON ag.id=a.agent_id
				WHERE acm.cluster_id=$1 AND a.tenant_id=$2
				ORDER BY a.created_at LIMIT 30`, body.ClusterID, tid)
			lines := []string{}
			if rows != nil {
				for rows.Next() {
					var rname, sev, tech, host string
					var t time.Time
					rows.Scan(&rname, &sev, &tech, &host, &t)
					lines = append(lines, fmt.Sprintf("[%s] %s | sev=%s tech=%s host=%s",
						t.Format("15:04:05"), rname, sev, tech, host))
				}
				rows.Close()
			}
			if len(lines) > 0 {
				clusterContext = "Cluster alerts (chronological):\n" + strings.Join(lines, "\n")
			}
		}
		return nil
	})

	if body.Context != "" {
		clusterContext = clusterContext + "\n\nAdditional context: " + body.Context
	}

	var prompt string
	switch body.Action {
	case "summarize":
		prompt = fmt.Sprintf(`You are a SOC analyst. Analyze this alert cluster and write a concise executive summary (2-3 sentences) explaining what happened, which systems were affected, and the likely impact. Be specific and actionable. Output ONLY a JSON object: {"summary": "...", "severity": "critical|high|medium|low", "affected_systems": ["..."], "recommendation": "..."}

%s`, clusterContext)
	case "root_cause":
		prompt = fmt.Sprintf(`You are a threat hunter. Identify the root cause and attack progression for this alert cluster. Explain: (1) initial access method, (2) entry point, (3) lateral movement technique, (4) final objective, (5) estimated business impact. Output ONLY a JSON object: {"initial_access": "...", "entry_point": "...", "lateral_movement": "...", "final_objective": "...", "impact": "...", "confidence": "high|medium|low"}

%s`, clusterContext)
	case "chain":
		prompt = fmt.Sprintf(`You are a MITRE ATT&CK expert. Map this alert sequence to an ATT&CK kill chain. Identify each stage and its technique. Output ONLY a JSON object: {"kill_chain": [{"stage": "...", "technique": "T1xxx", "evidence": "...", "tactic": "..."}], "campaign_type": "...", "threat_actor_profile": "..."}

%s`, clusterContext)
	case "campaign_detect":
		prompt = fmt.Sprintf(`You are a threat intelligence analyst. Based on these alerts, determine if this represents a known campaign. Identify: campaign type, likely threat actor, similar past campaigns, IOC patterns, and recommended response. Output ONLY a JSON object: {"campaign_name": "...", "threat_actor": "...", "confidence": "high|medium|low", "similar_campaigns": ["..."], "ioc_patterns": ["..."], "recommended_response": "..."}

%s`, clusterContext)
	default:
		c.JSON(400, gin.H{"error": "unknown action"})
		return
	}

	raw, err := services.CallLLM(prompt)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}

	// Strip markdown fences
	if idx := strings.Index(raw, "```json"); idx != -1 {
		raw = raw[idx+7:]
	} else if idx := strings.Index(raw, "```"); idx != -1 {
		raw = raw[idx+3:]
	}
	if idx := strings.LastIndex(raw, "```"); idx != -1 {
		raw = raw[:idx]
	}
	c.Data(http.StatusOK, "application/json", []byte(strings.TrimSpace(raw)))
}

// ── PostClusterBulkAction ──────────────────────────────────────────────────────

func PostClusterBulkAction(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	tid := tenantIDFromContext(c)
	var body struct {
		Action     string `json:"action"` // create_incident, close, reopen, promote
		PlaybookID int    `json:"playbook_id"`
		Note       string `json:"note"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": "invalid request"})
		return
	}

	switch body.Action {
	case "close":
		database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
			tx.Exec(`UPDATE alert_clusters SET status='closed' WHERE id=$1 AND tenant_id=$2`, id, tid)
			return nil
		})
	case "reopen":
		database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
			tx.Exec(`UPDATE alert_clusters SET status='open' WHERE id=$1 AND tenant_id=$2`, id, tid)
			return nil
		})
	case "promote":
		// Force promote to incident (re-uses existing service)
		var promoteErr error
		database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
			var alertCount int
			var ruleName, tech string
			tx.QueryRow(`SELECT alert_count, rule_name, COALESCE(mitre_technique,'') FROM alert_clusters WHERE id=$1 AND tenant_id=$2`, id, tid).
				Scan(&alertCount, &ruleName, &tech)
			title := fmt.Sprintf("[Cluster] %s × %d alerts", ruleName, alertCount)
			if tech != "" {
				title = fmt.Sprintf("[Cluster] %s (%s) × %d alerts", ruleName, tech, alertCount)
			}
			var maxSev string
			tx.QueryRow(`
				SELECT COALESCE(severity,'high') FROM alerts a
				JOIN alert_cluster_members acm ON acm.alert_id=a.id
				WHERE acm.cluster_id=$1
				ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END
				LIMIT 1`, id).Scan(&maxSev)
			if maxSev == "" {
				maxSev = "high"
			}
			var incidentID int
			if err := tx.QueryRow(`INSERT INTO incidents (tenant_id, title, severity, status) VALUES ($1,$2,$3,'open') RETURNING id`,
				tid, title, maxSev).Scan(&incidentID); err != nil {
				promoteErr = err
				return nil
			}
			tx.Exec(`UPDATE alert_clusters SET auto_incident_id=$1, status='promoted' WHERE id=$2 AND tenant_id=$3`, incidentID, id, tid)
			return nil
		})
		if promoteErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to promote cluster to incident: " + promoteErr.Error()})
			return
		}
	default:
		c.JSON(400, gin.H{"error": "unknown action"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "action completed", "action": body.Action})
}

// ── PostClusterMerge ───────────────────────────────────────────────────────────

func PostClusterMerge(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	tid := tenantIDFromContext(c)
	var body struct {
		MergeIntoID int    `json:"merge_into_id"`
		Note        string `json:"note"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.MergeIntoID == 0 {
		c.JSON(400, gin.H{"error": "merge_into_id required"})
		return
	}

	// Verify target cluster belongs to same tenant
	var targetCount int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		tx.QueryRow(`SELECT COUNT(*) FROM alert_clusters WHERE id=$1 AND tenant_id=$2`, body.MergeIntoID, tid).Scan(&targetCount)
		return nil
	})
	if targetCount == 0 {
		c.JSON(404, gin.H{"error": "target cluster not found"})
		return
	}

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		// Move all members from source → target
		tx.Exec(`
			INSERT INTO alert_cluster_members (cluster_id, alert_id)
			SELECT $1, alert_id FROM alert_cluster_members WHERE cluster_id=$2
			ON CONFLICT DO NOTHING`, body.MergeIntoID, id)

		// Update target alert_count
		tx.Exec(`
			UPDATE alert_clusters SET
			  alert_count=(SELECT COUNT(*) FROM alert_cluster_members WHERE cluster_id=$1),
			  last_seen=GREATEST(last_seen,(SELECT MAX(a.created_at) FROM alert_cluster_members acm JOIN alerts a ON a.id=acm.alert_id WHERE acm.cluster_id=$1))
			WHERE id=$1`, body.MergeIntoID)

		// Mark source as suppressed (merged)
		tx.Exec(`UPDATE alert_clusters SET status='suppressed' WHERE id=$1 AND tenant_id=$2`, id, tid)
		return nil
	})

	c.JSON(http.StatusOK, gin.H{"message": "clusters merged", "merged_into": body.MergeIntoID})
}
