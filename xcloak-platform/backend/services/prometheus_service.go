package services

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"xcloak-platform/database"
)

// ── Gauge metrics (current state) ────────────────────────────
var (
	AgentsTotal = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "xcloak_agents_total",
		Help: "Total registered agents",
	})
	AgentsOnline = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "xcloak_agents_online",
		Help: "Agents currently online",
	})
	AlertsTotal = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "xcloak_alerts_total",
		Help: "Total alerts in database",
	})
	AlertsCritical = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "xcloak_alerts_critical",
		Help: "Critical severity alerts",
	})
	AlertsHigh = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "xcloak_alerts_high",
		Help: "High severity alerts",
	})
	IncidentsOpen = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "xcloak_incidents_open",
		Help: "Open + investigating incidents",
	})
	VulnerabilitiesCritical = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "xcloak_vulnerabilities_critical",
		Help: "Critical unpatched CVEs",
	})
	IOCsActive = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "xcloak_iocs_active",
		Help: "Enabled IOC indicators",
	})
	QuarantinedFiles = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "xcloak_quarantined_files",
		Help: "Files currently in quarantine",
	})
	ThreatScore = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "xcloak_threat_score",
		Help: "Platform-wide threat score 0-100",
	})
	SigmaRulesActive = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "xcloak_sigma_rules_active",
		Help: "Enabled Sigma detection rules",
	})
	YaraRulesActive = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "xcloak_yara_rules_active",
		Help: "Enabled YARA rules",
	})
	AgentTasksPending = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "xcloak_agent_tasks_pending",
		Help: "Agent tasks queued but not yet running",
	})
	FIMViolations24h = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "xcloak_fim_violations_24h",
		Help: "File integrity violations in last 24 hours",
	})
	YARAMatches24h = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "xcloak_yara_matches_24h",
		Help: "YARA rule matches in last 24 hours",
	})
	SOARExecutions24h = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "xcloak_soar_executions_24h",
		Help: "Playbook executions in last 24 hours",
	})
	KafkaIOCConsumerLag = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "xcloak_kafka_ioc_consumer_lag",
		Help: "Unconsumed messages on xcloak.ioc_match_jobs (xcloak-ioc-matcher consumer group)",
	})
	KafkaAlertConsumerLag = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "xcloak_kafka_alert_consumer_lag",
		Help: "Unconsumed messages on xcloak.alerts (xcloak-alert-consumer group)",
	})
	KafkaIncidentConsumerLag = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "xcloak_kafka_incident_consumer_lag",
		Help: "Unconsumed messages on xcloak.incidents (xcloak-incident-consumer group)",
	})
	KafkaTaskConsumerLag = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "xcloak_kafka_task_consumer_lag",
		Help: "Unconsumed messages on xcloak.agent_tasks (xcloak-task-consumer group)",
	})
	KafkaAuditConsumerLag = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "xcloak_kafka_audit_consumer_lag",
		Help: "Unconsumed messages on xcloak.audit (xcloak-audit-consumer group)",
	})
	KafkaFIMConsumerLag = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "xcloak_kafka_fim_consumer_lag",
		Help: "Unconsumed messages on xcloak.fim_alerts (xcloak-fim-consumer group)",
	})
	KafkaYARAConsumerLag = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "xcloak_kafka_yara_consumer_lag",
		Help: "Unconsumed messages on xcloak.yara_matches (xcloak-yara-consumer group)",
	})
)

// ── Per-detector counters ────────────────────────────────────
var (
	// DetectorAlertsTotal counts alerts fired by each detection engine.
	// The `detector` label is the normalised detector name (e.g. "beacon",
	// "ransomware", "sigma"). Increment via RecordDetectorAlert.
	DetectorAlertsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "xcloak_detector_alerts_total",
		Help: "Alerts created, partitioned by detector and severity",
	}, []string{"detector", "severity"})

	// DetectorRunsTotal counts scheduled detector ticks (success + error).
	// Populate via RunDetector() or a detector's own call to RecordDetectorRun.
	DetectorRunsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "xcloak_detector_runs_total",
		Help: "Detector execution ticks by detector name and status (ok|error)",
	}, []string{"detector", "status"})

	// DetectorRunDurationSeconds records per-tick wall-clock time.
	DetectorRunDurationSeconds = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "xcloak_detector_run_duration_seconds",
		Help:    "Duration of each detector tick in seconds",
		Buckets: []float64{0.1, 0.5, 1, 5, 15, 30, 60, 120, 300},
	}, []string{"detector"})
)

// ── Counter metrics (monotonically increasing) ───────────────
var (
	AlertsCreatedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "xcloak_alerts_created_total",
		Help: "Alerts created by severity",
	}, []string{"severity"})

	PlaybooksFiredTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "xcloak_playbooks_fired_total",
		Help: "Playbook executions by status",
	}, []string{"status"})

	IOCMatchesTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "xcloak_ioc_matches_total",
		Help: "Total IOC matches triggered",
	})

	AgentTasksDispatchedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "xcloak_agent_tasks_dispatched_total",
		Help: "Agent tasks dispatched by type",
	}, []string{"task_type"})

	// WebhookDeliveriesTotal counts every outbound webhook/Slack/PagerDuty/etc.
	// delivery attempt. Labels: integration name, event type, outcome (success|failure).
	// Increment via logDelivery() in webhook_service.go.
	WebhookDeliveriesTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "xcloak_webhook_deliveries_total",
		Help: "Outbound webhook delivery attempts by integration, event type, and outcome",
	}, []string{"integration", "event_type", "outcome"})
)

// RefreshMetrics queries the DB across all active tenants (under per-tenant
// RLS context so production xcloak_app connections report real fleet totals)
// and updates all Prometheus gauges. Call periodically from the scheduler.
func RefreshMetrics() {
	db := database.DB
	if db == nil {
		return
	}
	tenantIDs, err := database.AllActiveTenantIDs()
	if err != nil || len(tenantIDs) == 0 {
		return
	}

	var (
		agentsTotal, agentsOnline                         int
		alertsTotal, alertsCrit, alertsHigh               int
		incidentsOpen, vulnsCrit, iocsActive, quarantined int
		sigmaActive, yaraActive, tasksPending             int
		fim24h, yaraMatches24h, soar24h                   int
	)
	countInTx := func(tx *sql.Tx, q string) int {
		var n int
		if err := tx.QueryRow(q).Scan(&n); err != nil {
			return 0
		}
		return n
	}

	ctx := context.Background()
	for _, tid := range tenantIDs {
		_ = database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
			agentsTotal += countInTx(tx, `SELECT COUNT(*) FROM agents WHERE COALESCE(status, '') NOT IN ('revoked', 'unenrolled')`)
			agentsOnline += countInTx(tx, `SELECT COUNT(*) FROM agents WHERE (status='online' OR last_seen > now() - INTERVAL '5 minutes') AND COALESCE(status, '') NOT IN ('revoked', 'unenrolled', 'blocked')`)
			alertsTotal += countInTx(tx, `SELECT COUNT(*) FROM alerts`)
			alertsCrit += countInTx(tx, `SELECT COUNT(*) FROM alerts WHERE severity='critical' AND COALESCE(status, 'open') != 'resolved'`)
			alertsHigh += countInTx(tx, `SELECT COUNT(*) FROM alerts WHERE severity='high' AND COALESCE(status, 'open') != 'resolved'`)
			incidentsOpen += countInTx(tx, `SELECT COUNT(*) FROM incidents WHERE status IN ('open','investigating')`)
			vulnsCrit += countInTx(tx, `SELECT COUNT(*) FROM vulnerabilities WHERE severity='critical'`)
			iocsActive += countInTx(tx, `SELECT COUNT(*) FROM iocs WHERE enabled=TRUE`)
			quarantined += countInTx(tx, `SELECT COUNT(*) FROM quarantined_files`)
			sigmaActive += countInTx(tx, `SELECT COUNT(*) FROM sigma_rules WHERE enabled=TRUE`)
			yaraActive += countInTx(tx, `SELECT COUNT(*) FROM yara_rules WHERE enabled=TRUE`)
			tasksPending += countInTx(tx, `SELECT COUNT(*) FROM agent_tasks WHERE status='pending'`)
			fim24h += countInTx(tx, `SELECT COUNT(*) FROM fim_alerts WHERE created_at > now() - INTERVAL '24h'`)
			yaraMatches24h += countInTx(tx, `SELECT COUNT(*) FROM yara_matches WHERE created_at > now() - INTERVAL '24h'`)
			soar24h += countInTx(tx, `SELECT COUNT(*) FROM playbook_executions WHERE created_at > now() - INTERVAL '24h'`)
			return nil
		})
	}

	AgentsTotal.Set(float64(agentsTotal))
	AgentsOnline.Set(float64(agentsOnline))
	AlertsTotal.Set(float64(alertsTotal))
	AlertsCritical.Set(float64(alertsCrit))
	AlertsHigh.Set(float64(alertsHigh))
	IncidentsOpen.Set(float64(incidentsOpen))
	VulnerabilitiesCritical.Set(float64(vulnsCrit))
	IOCsActive.Set(float64(iocsActive))
	QuarantinedFiles.Set(float64(quarantined))
	SigmaRulesActive.Set(float64(sigmaActive))
	YaraRulesActive.Set(float64(yaraActive))
	AgentTasksPending.Set(float64(tasksPending))
	FIMViolations24h.Set(float64(fim24h))
	YARAMatches24h.Set(float64(yaraMatches24h))
	SOARExecutions24h.Set(float64(soar24h))

	score := alertsCrit*15 + alertsHigh*8 + incidentsOpen*20 + vulnsCrit*5
	if score > 100 {
		score = 100
	}
	ThreatScore.Set(float64(score))
}

// normaliseDetector converts a raw rule name / source string into a short,
// stable Prometheus label value.  The mapping is intentionally lossy —
// we want "beacon", not "C2 Beacon — agent 7, process=chrome.exe (score 92)".
func normaliseDetector(source string) string {
	s := strings.ToLower(source)
	for prefix, label := range map[string]string{
		"sigma":        "sigma",
		"ioc":          "ioc",
		"beacon":       "beacon",
		"dns":          "dns",
		"port scan":    "port_scan",
		"exfil":        "exfil",
		"data exfil":   "exfil",
		"ja3":          "ja3",
		"credential":   "credential",
		"brute":        "credential",
		"priv":         "privesc",
		"ransomware":   "ransomware",
		"lotl":         "lotl",
		"living":       "lotl",
		"impossible":   "impossible_travel",
		"web attack":   "web_attack",
		"sql":          "web_attack",
		"xss":          "web_attack",
		"persistence":  "persistence",
		"insider":      "insider_threat",
		"cloud":        "cloud",
		"email":        "email",
		"container":    "container",
		"kubernetes":   "container",
		"active dir":   "ad_attack",
		"dcsync":       "ad_attack",
		"kerberoast":   "ad_attack",
		"supply chain": "supply_chain",
		"process inj":  "process_injection",
		"defense evas": "defense_evasion",
		"amsi":         "defense_evasion",
		"yara":         "yara",
		"fim":          "fim",
		"ueba":         "ueba",
		"nba":          "nba",
		"itdr":         "itdr",
	} {
		if strings.Contains(s, prefix) {
			return label
		}
	}
	if s == "" {
		return "unknown"
	}
	// Fallback: take the first word, truncate to 32 chars, replace spaces.
	words := strings.Fields(s)
	label := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			return r
		}
		return '_'
	}, words[0])
	if len(label) > 32 {
		label = label[:32]
	}
	return label
}

// RecordDetectorAlert increments the per-detector alert counter.
// source is the raw RuleName / detector identifier from the alert.
func RecordDetectorAlert(source, severity string) {
	DetectorAlertsTotal.WithLabelValues(normaliseDetector(source), strings.ToLower(severity)).Inc()
}

// RunDetector wraps a detector tick function with Prometheus instrumentation.
// Usage inside a detector's scheduler loop:
//
//	RunDetector("beacon", runBeaconAnalysisAll)
func RunDetector(name string, fn func()) {
	timer := prometheus.NewTimer(DetectorRunDurationSeconds.WithLabelValues(name))
	defer timer.ObserveDuration()

	defer func() {
		if r := recover(); r != nil {
			slog.Error("detector panic recovered", "detector", name, "panic", fmt.Sprintf("%v", r))
			DetectorRunsTotal.WithLabelValues(name, "error").Inc()
		}
	}()

	fn()
	DetectorRunsTotal.WithLabelValues(name, "ok").Inc()
}

// IncrementAlertCounter is called from CreateAlert — increments the counter by severity.
func IncrementAlertCounter(severity string) {
	AlertsCreatedTotal.WithLabelValues(severity).Inc()
}

// IncrementPlaybookCounter is called from playbook_engine.go
func IncrementPlaybookCounter(status string) {
	PlaybooksFiredTotal.WithLabelValues(status).Inc()
}

// IncrementTaskCounter is called from CreateTask
func IncrementTaskCounter(taskType string) {
	AgentTasksDispatchedTotal.WithLabelValues(taskType).Inc()
}
