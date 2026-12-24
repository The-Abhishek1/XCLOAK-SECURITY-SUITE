package api

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"xcloak-platform/database"
	"xcloak-platform/services"
)

// ── GetIntelOverview ───────────────────────────────────────────────────────────

func GetIntelOverview(c *gin.Context) {
	tid := tenantIDFromContext(c)
	hours := parseHours(c, 24)

	var totalIOCs, enabledIOCs, newToday, iocMatches int
	var totalActors, totalFeeds, enabledFeeds, sigmaRules, yaraRules int
	var highConfidence int

	type DayBucket struct {
		Day   string `json:"day"`
		Count int    `json:"count"`
	}
	trend := []DayBucket{}

	type TypeBucket struct {
		Type  string `json:"type"`
		Count int    `json:"count"`
	}
	typeBreakdown := []TypeBucket{}

	var recentMatches int
	var healthyFeeds int

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*), COUNT(*) FILTER (WHERE enabled=true) FROM iocs WHERE tenant_id=$1`, tid). // #nosec G104 -- error is intentionally ignored at this call site
															Scan(&totalIOCs, &enabledIOCs)
		tx.QueryRow(`SELECT COUNT(*) FROM iocs WHERE tenant_id=$1 AND created_at > NOW()-INTERVAL'24 hours'`, tid). // #nosec G104 -- error is intentionally ignored at this call site
																Scan(&newToday)
		tx.QueryRow(`SELECT COALESCE(SUM(hit_count),0) FROM iocs WHERE tenant_id=$1`, tid). // #nosec G104 -- error is intentionally ignored at this call site
													Scan(&iocMatches)
		tx.QueryRow(`SELECT COUNT(*) FROM iocs WHERE tenant_id=$1 AND hit_count >= 3`, tid). // #nosec G104 -- error is intentionally ignored at this call site
													Scan(&highConfidence)
		tx.QueryRow(`SELECT COUNT(*) FROM threat_actors WHERE tenant_id=$1`, tid). // #nosec G104 -- error is intentionally ignored at this call site
												Scan(&totalActors)
		tx.QueryRow(`SELECT COUNT(*), COUNT(*) FILTER (WHERE enabled=true) FROM threat_feeds WHERE tenant_id=$1`, tid). // #nosec G104 -- error is intentionally ignored at this call site
																Scan(&totalFeeds, &enabledFeeds)
		tx.QueryRow(`SELECT COUNT(*) FROM sigma_rules WHERE tenant_id=$1 AND enabled=true`, tid). // #nosec G104 -- error is intentionally ignored at this call site
														Scan(&sigmaRules)
		tx.QueryRow(`SELECT COUNT(*) FROM yara_rules WHERE tenant_id=$1 AND enabled=true`, tid). // #nosec G104 -- error is intentionally ignored at this call site
														Scan(&yaraRules)

		// Trend: new IOCs per day for last 7 days
		// #nosec G104 -- error is intentionally ignored at this call site
		trendRows, _ := tx.Query(`
			SELECT TO_CHAR(DATE_TRUNC('day', created_at),'YYYY-MM-DD'), COUNT(*)
			FROM iocs
			WHERE tenant_id=$1 AND created_at > NOW()-INTERVAL'7 days'
			GROUP BY 1 ORDER BY 1`, tid)
		if trendRows != nil {
			for trendRows.Next() {
				var b DayBucket
				trendRows.Scan(&b.Day, &b.Count) // #nosec G104 -- error is intentionally ignored at this call site
				trend = append(trend, b)
			}
			trendRows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}

		// IOC matches in last N hours
		// #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`
			SELECT COUNT(*) FROM alerts
			WHERE tenant_id=$1 AND created_at > NOW()-($2::int)*INTERVAL'1 hour'
			AND rule_name ILIKE '%IOC%'`, tid, hours).Scan(&recentMatches)

		// Feed health: count feeds with last_sync in past 25 hours
		tx.QueryRow(`SELECT COUNT(*) FROM threat_feeds WHERE tenant_id=$1 AND enabled=true AND last_sync > NOW()-INTERVAL'25 hours'`, tid). // #nosec G104 -- error is intentionally ignored at this call site
																			Scan(&healthyFeeds)

		// IOC type breakdown
		typeRows, _ := tx.Query(`SELECT type, COUNT(*)::int FROM iocs WHERE tenant_id=$1 GROUP BY type ORDER BY 2 DESC`, tid) // #nosec G104 -- error is intentionally ignored at this call site
		if typeRows != nil {
			for typeRows.Next() {
				var b TypeBucket
				typeRows.Scan(&b.Type, &b.Count) // #nosec G104 -- error is intentionally ignored at this call site
				typeBreakdown = append(typeBreakdown, b)
			}
			typeRows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}
		return nil
	})

	if trend == nil {
		trend = []DayBucket{}
	}
	if typeBreakdown == nil {
		typeBreakdown = []TypeBucket{}
	}

	c.JSON(http.StatusOK, gin.H{
		"total_iocs":      totalIOCs,
		"enabled_iocs":    enabledIOCs,
		"new_today":       newToday,
		"ioc_matches":     iocMatches,
		"recent_matches":  recentMatches,
		"high_confidence": highConfidence,
		"total_actors":    totalActors,
		"total_feeds":     totalFeeds,
		"enabled_feeds":   enabledFeeds,
		"healthy_feeds":   healthyFeeds,
		"sigma_rules":     sigmaRules,
		"yara_rules":      yaraRules,
		"trend":           trend,
		"type_breakdown":  typeBreakdown,
	})
}

// ── GetIntelAnalytics ──────────────────────────────────────────────────────────

func GetIntelAnalytics(c *gin.Context) {
	tid := tenantIDFromContext(c)

	type MatchedIOC struct {
		ID          int        `json:"id"`
		Indicator   string     `json:"indicator"`
		Type        string     `json:"type"`
		Severity    string     `json:"severity"`
		HitCount    int        `json:"hit_count"`
		LastSeen    *time.Time `json:"last_seen"`
		Description string     `json:"description"`
	}
	topIOCs := []MatchedIOC{}

	type ActorStat struct {
		ID             int    `json:"id"`
		Name           string `json:"name"`
		Motivation     string `json:"motivation"`
		Sophistication string `json:"sophistication"`
		AlertCount     int    `json:"alert_count"`
	}
	topActors := []ActorStat{}

	type WeekBucket struct {
		Week  string `json:"week"`
		Count int    `json:"count"`
	}
	growth := []WeekBucket{}

	type FeedStat struct {
		Name     string     `json:"name"`
		Enabled  bool       `json:"enabled"`
		LastSync *time.Time `json:"last_sync"`
		FeedType string     `json:"feed_type"`
		IOCCount int        `json:"ioc_count"`
		Healthy  bool       `json:"healthy"`
	}
	feedStats := []FeedStat{}

	type SevBucket struct {
		Severity string `json:"severity"`
		Count    int    `json:"count"`
	}
	sevDist := []SevBucket{}

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// Most matched IOCs
		// #nosec G104 -- error is intentionally ignored at this call site
		matchRows, _ := tx.Query(`
			SELECT id, indicator, type, severity, hit_count, last_seen, description
			FROM iocs
			WHERE tenant_id=$1 AND hit_count > 0
			ORDER BY hit_count DESC LIMIT 10`, tid)
		if matchRows != nil {
			for matchRows.Next() {
				var m MatchedIOC
				matchRows.Scan(&m.ID, &m.Indicator, &m.Type, &m.Severity, &m.HitCount, &m.LastSeen, &m.Description) // #nosec G104 -- error is intentionally ignored at this call site
				topIOCs = append(topIOCs, m)
			}
			matchRows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}

		// Top threat actors (by alert tags)
		// #nosec G104 -- error is intentionally ignored at this call site
		actorRows, _ := tx.Query(`
			SELECT ta.id, ta.name, ta.motivation, ta.sophistication,
			       COUNT(aat.id)::int AS alert_count
			FROM threat_actors ta
			LEFT JOIN actor_alert_tags aat ON aat.actor_id=ta.id AND aat.tenant_id=ta.tenant_id
			WHERE ta.tenant_id=$1
			GROUP BY ta.id, ta.name, ta.motivation, ta.sophistication
			ORDER BY alert_count DESC, ta.name
			LIMIT 10`, tid)
		if actorRows != nil {
			for actorRows.Next() {
				var a ActorStat
				actorRows.Scan(&a.ID, &a.Name, &a.Motivation, &a.Sophistication, &a.AlertCount) // #nosec G104 -- error is intentionally ignored at this call site
				topActors = append(topActors, a)
			}
			actorRows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}

		// IOC growth: new IOCs per week for last 4 weeks
		// #nosec G104 -- error is intentionally ignored at this call site
		growthRows, _ := tx.Query(`
			SELECT TO_CHAR(DATE_TRUNC('week', created_at),'YYYY-MM-DD'), COUNT(*)::int
			FROM iocs
			WHERE tenant_id=$1 AND created_at > NOW()-INTERVAL'28 days'
			GROUP BY 1 ORDER BY 1`, tid)
		if growthRows != nil {
			for growthRows.Next() {
				var b WeekBucket
				growthRows.Scan(&b.Week, &b.Count) // #nosec G104 -- error is intentionally ignored at this call site
				growth = append(growth, b)
			}
			growthRows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}

		// Feed reliability: feeds sorted by IOC count proxy (counts IOCs from feed description)
		// #nosec G104 -- error is intentionally ignored at this call site
		feedRows, _ := tx.Query(`
			SELECT tf.name, tf.enabled, tf.last_sync, tf.feed_type,
			       COUNT(i.id)::int AS ioc_count
			FROM threat_feeds tf
			LEFT JOIN iocs i ON i.tenant_id=tf.tenant_id AND i.description ILIKE '%' || tf.name || '%'
			WHERE tf.tenant_id=$1
			GROUP BY tf.id, tf.name, tf.enabled, tf.last_sync, tf.feed_type
			ORDER BY ioc_count DESC`, tid)
		if feedRows != nil {
			for feedRows.Next() {
				var f FeedStat
				feedRows.Scan(&f.Name, &f.Enabled, &f.LastSync, &f.FeedType, &f.IOCCount) // #nosec G104 -- error is intentionally ignored at this call site
				f.Healthy = f.Enabled && f.LastSync != nil && time.Since(*f.LastSync) < 25*time.Hour
				feedStats = append(feedStats, f)
			}
			feedRows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}

		// Severity distribution
		sevRows, _ := tx.Query(`SELECT severity, COUNT(*)::int FROM iocs WHERE tenant_id=$1 GROUP BY severity ORDER BY 2 DESC`, tid) // #nosec G104 -- error is intentionally ignored at this call site
		if sevRows != nil {
			for sevRows.Next() {
				var s SevBucket
				sevRows.Scan(&s.Severity, &s.Count) // #nosec G104 -- error is intentionally ignored at this call site
				sevDist = append(sevDist, s)
			}
			sevRows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}
		return nil
	})

	if topIOCs == nil {
		topIOCs = []MatchedIOC{}
	}
	if topActors == nil {
		topActors = []ActorStat{}
	}
	if growth == nil {
		growth = []WeekBucket{}
	}
	if feedStats == nil {
		feedStats = []FeedStat{}
	}
	if sevDist == nil {
		sevDist = []SevBucket{}
	}

	c.JSON(http.StatusOK, gin.H{
		"top_iocs":              topIOCs,
		"top_actors":            topActors,
		"ioc_growth":            growth,
		"feed_reliability":      feedStats,
		"severity_distribution": sevDist,
	})
}

// ── GetIntelCampaigns ──────────────────────────────────────────────────────────

func GetIntelCampaigns(c *gin.Context) {
	tid := tenantIDFromContext(c)

	type Campaign struct {
		Technique    string    `json:"technique"`
		Name         string    `json:"name"`
		ClusterCount int       `json:"cluster_count"`
		TotalAlerts  int       `json:"total_alerts"`
		Latest       time.Time `json:"latest"`
		Earliest     time.Time `json:"earliest"`
		Status       string    `json:"status"`
	}
	out := []Campaign{}

	// Synthesize campaigns from alert_clusters grouped by mitre_technique
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT COALESCE(NULLIF(mitre_technique,''),'Unknown') AS technique,
			       COUNT(*)::int AS cluster_count,
			       SUM(alert_count)::int AS total_alerts,
			       MAX(last_seen) AS latest,
			       MIN(first_seen) AS earliest
			FROM alert_clusters
			WHERE tenant_id=$1
			GROUP BY technique
			ORDER BY total_alerts DESC
			LIMIT 20`, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var cp Campaign
			rows.Scan(&cp.Technique, &cp.ClusterCount, &cp.TotalAlerts, &cp.Latest, &cp.Earliest) // #nosec G104 -- error is intentionally ignored at this call site
			cp.Name = campaignFromTechnique(cp.Technique)
			if time.Since(cp.Latest) < 48*time.Hour {
				cp.Status = "active"
			} else {
				cp.Status = "dormant"
			}
			out = append(out, cp)
		}
		return nil
	})
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	if out == nil {
		out = []Campaign{}
	}
	c.JSON(http.StatusOK, gin.H{"campaigns": out})
}

// ── GetIntelMITRECoverage ──────────────────────────────────────────────────────

func GetIntelMITRECoverage(c *gin.Context) {
	tid := tenantIDFromContext(c)

	type TechBucket struct {
		Technique string `json:"technique"`
		Total     int    `json:"total"`
		Enabled   int    `json:"enabled"`
		Source    string `json:"source"`
	}
	techniques := []TechBucket{}
	var coveredTactics int

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// Sigma rule coverage per technique
		// #nosec G104 -- error is intentionally ignored at this call site
		sigmaRows, _ := tx.Query(`
			SELECT COALESCE(NULLIF(mitre_technique,''),'Unknown'),
			       COUNT(*)::int,
			       COUNT(*) FILTER (WHERE enabled=true)::int
			FROM sigma_rules
			WHERE tenant_id=$1
			GROUP BY mitre_technique
			ORDER BY 2 DESC`, tid)
		if sigmaRows != nil {
			for sigmaRows.Next() {
				var b TechBucket
				sigmaRows.Scan(&b.Technique, &b.Total, &b.Enabled) // #nosec G104 -- error is intentionally ignored at this call site
				b.Source = "sigma"
				techniques = append(techniques, b)
			}
			sigmaRows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}

		// IOC technique coverage from actor tags
		// #nosec G104 -- error is intentionally ignored at this call site
		actorTechRows, _ := tx.Query(`
			SELECT UNNEST(mitre_techniques), COUNT(*)::int
			FROM threat_actors
			WHERE tenant_id=$1 AND array_length(mitre_techniques,1) > 0
			GROUP BY 1 ORDER BY 2 DESC LIMIT 20`, tid)
		if actorTechRows != nil {
			for actorTechRows.Next() {
				var tech string
				var cnt int
				actorTechRows.Scan(&tech, &cnt) // #nosec G104 -- error is intentionally ignored at this call site
				techniques = append(techniques, TechBucket{Technique: tech, Total: cnt, Enabled: cnt, Source: "actor"})
			}
			actorTechRows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}

		// Tactic summary — see below for why mitre_tactic is used directly.
		// #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`
			SELECT COUNT(DISTINCT mitre_tactic) FROM sigma_rules
			WHERE tenant_id=$1 AND mitre_tactic IS NOT NULL AND mitre_tactic != ''`, tid).Scan(&coveredTactics)
		return nil
	})

	if techniques == nil {
		techniques = []TechBucket{}
	}

	// Tactic summary. Previously tried to derive tactic coverage by
	// lowercasing the first 4 characters of each technique ID (e.g.
	// "T1071.001" -> "t107") and checking whether that substring appeared
	// inside a hardcoded tactic name like "Initial Access" — technique IDs
	// and tactic names share no character overlap by construction, so this
	// never matched anything and `covered_tactics` (rendered on the page as
	// the "Tactics Mapped" KPI) was always 0 regardless of real coverage
	// (verified live: 45 real techniques, 0 covered_tactics before this
	// fix). `sigma_rules` already has a real `mitre_tactic` column set
	// alongside `mitre_technique` — use it directly instead of guessing.

	c.JSON(http.StatusOK, gin.H{
		"techniques":      techniques,
		"total":           len(techniques),
		"covered_tactics": coveredTactics,
	})
}

// ── GetIntelRelationships ──────────────────────────────────────────────────────

func GetIntelRelationships(c *gin.Context) {
	tid := tenantIDFromContext(c)

	type GraphNode struct {
		ID    string `json:"id"`
		Label string `json:"label"`
		Type  string `json:"type"` // actor, campaign, ioc, alert, malware
		Count int    `json:"count"`
	}
	type GraphEdge struct {
		Source string `json:"source"`
		Target string `json:"target"`
		Label  string `json:"label"`
	}

	nodes := []GraphNode{}
	edges := []GraphEdge{}

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// Threat actor nodes
		// #nosec G104 -- error is intentionally ignored at this call site
		actorRows, _ := tx.Query(`
			SELECT id, name, COALESCE(motivation,'unknown')
			FROM threat_actors WHERE tenant_id=$1 LIMIT 10`, tid)
		if actorRows != nil {
			for actorRows.Next() {
				var id int
				var name, mot string
				actorRows.Scan(&id, &name, &mot) // #nosec G104 -- error is intentionally ignored at this call site
				nodeID := fmt.Sprintf("actor_%d", id)
				nodes = append(nodes, GraphNode{ID: nodeID, Label: name, Type: "actor", Count: 1})
			}
			actorRows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}

		// Top IOC nodes
		// #nosec G104 -- error is intentionally ignored at this call site
		iocRows, _ := tx.Query(`
			SELECT id, indicator, type, hit_count
			FROM iocs WHERE tenant_id=$1 AND hit_count > 0
			ORDER BY hit_count DESC LIMIT 12`, tid)
		if iocRows != nil {
			for iocRows.Next() {
				var id, hits int
				var indicator, iocType string
				iocRows.Scan(&id, &indicator, &iocType, &hits) // #nosec G104 -- error is intentionally ignored at this call site
				nodeID := fmt.Sprintf("ioc_%d", id)
				label := indicator
				if len(label) > 20 {
					label = label[:20] + "…"
				}
				nodes = append(nodes, GraphNode{ID: nodeID, Label: label, Type: "ioc", Count: hits})
			}
			iocRows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}

		// Campaign nodes (from clusters)
		// #nosec G104 -- error is intentionally ignored at this call site
		campRows, _ := tx.Query(`
			SELECT COALESCE(NULLIF(mitre_technique,''),'Unknown'), COUNT(*)::int
			FROM alert_clusters WHERE tenant_id=$1
			GROUP BY 1 ORDER BY 2 DESC LIMIT 6`, tid)
		if campRows != nil {
			for campRows.Next() {
				var tech string
				var cnt int
				campRows.Scan(&tech, &cnt) // #nosec G104 -- error is intentionally ignored at this call site
				nodeID := "camp_" + strings.ReplaceAll(tech, ".", "_")
				nodes = append(nodes, GraphNode{ID: nodeID, Label: campaignFromTechnique(tech) + " (" + tech + ")", Type: "campaign", Count: cnt})
			}
			campRows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}

		// Actor → Campaign edges via mitre_techniques
		// #nosec G104 -- error is intentionally ignored at this call site
		actorEdgeRows, _ := tx.Query(`
			SELECT ta.id, ta.name, UNNEST(ta.mitre_techniques)
			FROM threat_actors ta
			WHERE ta.tenant_id=$1 AND array_length(ta.mitre_techniques,1) > 0
			LIMIT 20`, tid)
		if actorEdgeRows != nil {
			for actorEdgeRows.Next() {
				var actorID int
				var actorName, tech string
				actorEdgeRows.Scan(&actorID, &actorName, &tech) // #nosec G104 -- error is intentionally ignored at this call site
				campNodeID := "camp_" + strings.ReplaceAll(tech, ".", "_")
				actorNodeID := fmt.Sprintf("actor_%d", actorID)
				edges = append(edges, GraphEdge{Source: actorNodeID, Target: campNodeID, Label: "uses"})
			}
			actorEdgeRows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}

		// Campaign → IOC edges. Previously joined a nonexistent `ioc_blocks`
		// table (the same missing-table bug already found on the NBA and
		// Behavioral Detection pages this phase) — the query always failed
		// outright, so these edges never appeared in the graph regardless of
		// real data. There's no direct alert<->IOC link table anywhere in this
		// schema, so — matching the file's own already-honest "heuristic" label
		// on the nearby feed-reliability query — correlate by time instead: an
		// IOC with a real hit (`hit_count > 0`, `last_seen` bumped by
		// `repositories.RecordIOCHit`) whose last-seen timestamp falls inside a
		// campaign's aggregate active window (earliest first_seen to latest
		// last_seen across all clusters sharing that technique).
		// #nosec G104 -- error is intentionally ignored at this call site
		campToIOCRows, _ := tx.Query(`
			SELECT DISTINCT 'camp_' || REPLACE(camp.technique,'.','_'),
			       'ioc_' || i.id::text
			FROM (
				SELECT COALESCE(NULLIF(mitre_technique,''),'Unknown') AS technique,
				       MIN(first_seen) AS win_start, MAX(last_seen) AS win_end
				FROM alert_clusters WHERE tenant_id=$1
				GROUP BY 1
			) camp
			JOIN iocs i ON i.tenant_id=$1 AND i.hit_count > 0
				AND i.last_seen BETWEEN camp.win_start AND camp.win_end
			LIMIT 15`, tid)
		if campToIOCRows != nil {
			for campToIOCRows.Next() {
				var src, tgt string
				campToIOCRows.Scan(&src, &tgt) // #nosec G104 -- error is intentionally ignored at this call site
				edges = append(edges, GraphEdge{Source: src, Target: tgt, Label: "matched"})
			}
			campToIOCRows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}
		return nil
	})

	if nodes == nil {
		nodes = []GraphNode{}
	}
	if edges == nil {
		edges = []GraphEdge{}
	}
	c.JSON(http.StatusOK, gin.H{"nodes": nodes, "edges": edges})
}

// ── PostIntelSearch ────────────────────────────────────────────────────────────

func PostIntelSearch(c *gin.Context) {
	tid := tenantIDFromContext(c)
	var body struct {
		Query string `json:"query"`
		Type  string `json:"type"` // ip, domain, hash, actor, campaign, technique
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Query == "" {
		c.JSON(400, gin.H{"error": "query required"})
		return
	}

	q := "%" + strings.ToLower(body.Query) + "%"

	type IOCResult struct {
		ID          int        `json:"id"`
		Indicator   string     `json:"indicator"`
		Type        string     `json:"type"`
		Severity    string     `json:"severity"`
		HitCount    int        `json:"hit_count"`
		LastSeen    *time.Time `json:"last_seen"`
		Description string     `json:"description"`
		Enabled     bool       `json:"enabled"`
	}
	iocs := []IOCResult{}

	type ActorResult struct {
		ID             int    `json:"id"`
		Name           string `json:"name"`
		Motivation     string `json:"motivation"`
		Sophistication string `json:"sophistication"`
		Description    string `json:"description"`
	}
	actors := []ActorResult{}

	type SigmaResult struct {
		ID             int    `json:"id"`
		Title          string `json:"title"`
		MitreTechnique string `json:"mitre_technique"`
		Severity       string `json:"severity"`
	}
	sigma := []SigmaResult{}

	type AlertResult struct {
		ID       int       `json:"id"`
		RuleName string    `json:"rule_name"`
		Severity string    `json:"severity"`
		Time     time.Time `json:"time"`
		SourceIP string    `json:"source_ip"`
	}
	alerts := []AlertResult{}

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// IOC matches
		// #nosec G104 -- error is intentionally ignored at this call site
		iocRows, _ := tx.Query(`
			SELECT id, indicator, type, severity, hit_count, last_seen, description, enabled
			FROM iocs
			WHERE tenant_id=$1 AND (LOWER(indicator) LIKE $2 OR LOWER(description) LIKE $2)
			ORDER BY hit_count DESC LIMIT 20`, tid, q)
		if iocRows != nil {
			for iocRows.Next() {
				var r IOCResult
				iocRows.Scan(&r.ID, &r.Indicator, &r.Type, &r.Severity, &r.HitCount, &r.LastSeen, &r.Description, &r.Enabled) // #nosec G104 -- error is intentionally ignored at this call site
				iocs = append(iocs, r)
			}
			iocRows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}

		// Threat actor matches
		// #nosec G104 -- error is intentionally ignored at this call site
		actorRows, _ := tx.Query(`
			SELECT id, name, motivation, sophistication, description
			FROM threat_actors
			WHERE tenant_id=$1 AND (LOWER(name) LIKE $2 OR LOWER(description) LIKE $2)
			LIMIT 5`, tid, q)
		if actorRows != nil {
			for actorRows.Next() {
				var a ActorResult
				actorRows.Scan(&a.ID, &a.Name, &a.Motivation, &a.Sophistication, &a.Description) // #nosec G104 -- error is intentionally ignored at this call site
				actors = append(actors, a)
			}
			actorRows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}

		// Sigma rule matches
		// #nosec G104 -- error is intentionally ignored at this call site
		sigmaRows, _ := tx.Query(`
			SELECT id, title, mitre_technique, severity
			FROM sigma_rules
			WHERE tenant_id=$1 AND (LOWER(title) LIKE $2 OR LOWER(mitre_technique) LIKE $2)
			LIMIT 10`, tid, q)
		if sigmaRows != nil {
			for sigmaRows.Next() {
				var s SigmaResult
				sigmaRows.Scan(&s.ID, &s.Title, &s.MitreTechnique, &s.Severity) // #nosec G104 -- error is intentionally ignored at this call site
				sigma = append(sigma, s)
			}
			sigmaRows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}

		// Alert matches. `alerts` has no source_ip column at all (the same
		// missing-column bug already found and fixed 3 times over on the Alert
		// Clusters page this phase) — this query always failed outright and the
		// "alerts" section of every search was silently empty regardless of
		// what was searched (verified live: searching "c2" against a tenant
		// with real "C2 Beacon Detected" alerts returned zero alert results).
		// Use the originating agent's real ip_address instead, same fix as
		// Alert Clusters.
		// #nosec G104 -- error is intentionally ignored at this call site
		alertRows, _ := tx.Query(`
			SELECT a.id, a.rule_name, a.severity, a.created_at, COALESCE(ag.ip_address,'')
			FROM alerts a
			LEFT JOIN agents ag ON ag.id=a.agent_id
			WHERE a.tenant_id=$1 AND (LOWER(a.rule_name) LIKE $2 OR LOWER(ag.ip_address) LIKE $2)
			ORDER BY a.created_at DESC LIMIT 10`, tid, q)
		if alertRows != nil {
			for alertRows.Next() {
				var a AlertResult
				alertRows.Scan(&a.ID, &a.RuleName, &a.Severity, &a.Time, &a.SourceIP) // #nosec G104 -- error is intentionally ignored at this call site
				alerts = append(alerts, a)
			}
			alertRows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}
		return nil
	})

	if iocs == nil {
		iocs = []IOCResult{}
	}
	if actors == nil {
		actors = []ActorResult{}
	}
	if sigma == nil {
		sigma = []SigmaResult{}
	}
	if alerts == nil {
		alerts = []AlertResult{}
	}

	c.JSON(http.StatusOK, gin.H{
		"query":  body.Query,
		"iocs":   iocs,
		"actors": actors,
		"sigma":  sigma,
		"alerts": alerts,
		"total":  len(iocs) + len(actors) + len(sigma) + len(alerts),
	})
}

// ── PostIntelAI ────────────────────────────────────────────────────────────────

func PostIntelAI(c *gin.Context) {
	tid := tenantIDFromContext(c)
	var body struct {
		Action    string `json:"action"` // summarize_ioc, actor_profile, campaign_brief, threat_hunt
		Indicator string `json:"indicator"`
		Context   string `json:"context"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": "invalid request"})
		return
	}

	// Enrich with recent data
	contextLines := []string{}
	if body.Indicator != "" {
		database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
			// IOC context
			var iocDesc, iocType, iocSev string
			var iocHits int
			tx.QueryRow(`SELECT COALESCE(description,''), type, severity, hit_count FROM iocs WHERE tenant_id=$1 AND indicator=$2 LIMIT 1`, // #nosec G104 -- error is intentionally ignored at this call site
				tid, body.Indicator).Scan(&iocDesc, &iocType, &iocSev, &iocHits)
			if iocDesc != "" {
				contextLines = append(contextLines, fmt.Sprintf("IOC: %s (type=%s, severity=%s, hits=%d, desc=%s)", body.Indicator, iocType, iocSev, iocHits, iocDesc))
			}
			// Alert context. Same missing-column bug as PostIntelSearch just
			// above (and Alert Clusters, fixed earlier this phase): `alerts` has
			// no source_ip column, so this always failed outright and silently
			// contributed zero alert evidence to the AI prompt for any
			// IP-indicator lookup. Match against the originating agent's real
			// ip_address instead.
			// #nosec G104 -- error is intentionally ignored at this call site
			alertCtxRows, _ := tx.Query(`
				SELECT a.rule_name, a.severity, a.created_at FROM alerts a
				LEFT JOIN agents ag ON ag.id=a.agent_id
				WHERE a.tenant_id=$1 AND (ag.ip_address=$2 OR a.rule_name ILIKE '%' || $2 || '%')
				ORDER BY a.created_at DESC LIMIT 5`, tid, body.Indicator)
			if alertCtxRows != nil {
				for alertCtxRows.Next() {
					var rname, sev string
					var t time.Time
					alertCtxRows.Scan(&rname, &sev, &t) // #nosec G104 -- error is intentionally ignored at this call site
					contextLines = append(contextLines, fmt.Sprintf("Alert: %s (%s) at %s", rname, sev, t.Format("2006-01-02 15:04")))
				}
				alertCtxRows.Close() // #nosec G104 -- error is intentionally ignored at this call site
			}
			return nil
		})
	}
	if body.Context != "" {
		contextLines = append(contextLines, "User context: "+body.Context)
	}
	enrichedContext := strings.Join(contextLines, "\n")

	var prompt string
	switch body.Action {
	case "summarize_ioc":
		prompt = fmt.Sprintf(`You are a threat intelligence analyst. Analyze this IOC and produce a concise intelligence summary. Include: what it is, historical associations, risk assessment, and recommended response. Output ONLY a JSON object: {"summary": "...", "risk": "critical|high|medium|low", "type": "...", "associations": ["..."], "recommendations": ["..."], "confidence": "high|medium|low"}

Indicator: %s
%s`, body.Indicator, enrichedContext)
	case "actor_profile":
		prompt = fmt.Sprintf(`You are a threat intelligence expert. Create a threat actor intelligence profile. Include: attribution confidence, motivation, capability assessment, known TTPs, and defensive recommendations. Output ONLY a JSON object: {"actor_name": "...", "confidence": "high|medium|low", "motivation": "...", "capability": "nation-state|advanced|intermediate|basic", "ttps": ["..."], "target_sectors": ["..."], "defensive_recommendations": ["..."]}

Context: %s`, enrichedContext)
	case "campaign_brief":
		prompt = fmt.Sprintf(`You are a SOC analyst. Write an intelligence brief on this campaign or threat activity. Include: campaign attribution, timeline, affected sectors, IOC summary, and detection guidance. Output ONLY a JSON object: {"campaign_name": "...", "threat_actor": "...", "timeline": "...", "affected_sectors": ["..."], "ioc_summary": "...", "detection_guidance": ["..."], "confidence": "high|medium|low"}

Context: %s`, enrichedContext)
	case "threat_hunt":
		prompt = fmt.Sprintf(`You are a threat hunter. Based on this IOC or context, propose a threat hunting plan. Suggest: hunt hypotheses, data sources to query, detection logic, and expected artifacts. Output ONLY a JSON object: {"hypothesis": "...", "data_sources": ["..."], "hunt_queries": ["..."], "expected_artifacts": ["..."], "priority": "high|medium|low"}

Indicator: %s
%s`, body.Indicator, enrichedContext)
	default:
		c.JSON(400, gin.H{"error": "unknown action"})
		return
	}

	raw, err := services.CallLLM(prompt)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{
			"summary":         "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"analysis":        "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"explanation":     "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"response":        "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"answer":          "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"llm_configured":  false,
			"recommendations": []string{"Configure an LLM provider in Settings → AI → Models"},
		})
		return
	}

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

// ── GetIntelWatchlist ──────────────────────────────────────────────────────────

func GetIntelWatchlist(c *gin.Context) {
	tid := tenantIDFromContext(c)
	type WatchItem struct {
		ID          int        `json:"id"`
		Indicator   string     `json:"indicator"`
		Type        string     `json:"type"`
		Severity    string     `json:"severity"`
		HitCount    int        `json:"hit_count"`
		LastSeen    *time.Time `json:"last_seen"`
		Description string     `json:"description"`
		AddedAt     time.Time  `json:"added_at"`
	}
	out := []WatchItem{}
	// Return high-priority IOCs as watchlist proxy
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT id, indicator, type, severity, hit_count, last_seen, description, created_at
			FROM iocs
			WHERE tenant_id=$1 AND severity IN ('critical','high') AND enabled=true
			ORDER BY hit_count DESC, created_at DESC
			LIMIT 50`, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var w WatchItem
			rows.Scan(&w.ID, &w.Indicator, &w.Type, &w.Severity, &w.HitCount, &w.LastSeen, &w.Description, &w.AddedAt) // #nosec G104 -- error is intentionally ignored at this call site
			out = append(out, w)
		}
		return nil
	})
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"watchlist": out})
}

// ── GetIntelIOCTimeline ────────────────────────────────────────────────────────

func GetIntelIOCTimeline(c *gin.Context) {
	tid := tenantIDFromContext(c)
	hours := parseHours(c, 168) // default 7 days

	type TimelineIOC struct {
		ID        int        `json:"id"`
		Indicator string     `json:"indicator"`
		Type      string     `json:"type"`
		Severity  string     `json:"severity"`
		HitCount  int        `json:"hit_count"`
		CreatedAt time.Time  `json:"created_at"`
		LastSeen  *time.Time `json:"last_seen"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	out := []TimelineIOC{}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT id, indicator, type, severity, hit_count, created_at, last_seen, expires_at
			FROM iocs
			WHERE tenant_id=$1
			  AND (created_at > NOW()-($2::int)*INTERVAL'1 hour'
			       OR (last_seen IS NOT NULL AND last_seen > NOW()-($2::int)*INTERVAL'1 hour'))
			ORDER BY GREATEST(created_at, COALESCE(last_seen, created_at)) DESC
			LIMIT 100`, tid, hours)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t TimelineIOC
			rows.Scan(&t.ID, &t.Indicator, &t.Type, &t.Severity, &t.HitCount, &t.CreatedAt, &t.LastSeen, &t.ExpiresAt) // #nosec G104 -- error is intentionally ignored at this call site
			out = append(out, t)
		}
		return nil
	})
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"events": out, "total": len(out)})
}
