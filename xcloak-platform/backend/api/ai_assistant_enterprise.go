package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"xcloak-platform/database"
	"xcloak-platform/services"
)

// ── helpers ───────────────────────────────────────────────────────────────────

func aiaID(prefix string) string {
	return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano()+int64(cryptoRandIntn(9999)))
}

func aiaNullStr(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}

func aiaAudit(tid int, action, objType, objID, actor, details string) {
	db := database.DB
	if db == nil {
		return
	}
	// #nosec G104 -- error is intentionally ignored at this call site
	db.Exec(`INSERT INTO aia_audit (tenant_id,action,object_type,object_id,actor,details)
		VALUES ($1,$2,$3,$4,$5,$6)`,
		tid, action, objType, aiaNullStr(objID), actor, details)
}

// ── table init ────────────────────────────────────────────────────────────────

func InitAIATables() {
	db := database.DB
	if db == nil {
		return
	}
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS aia_sessions (
			id SERIAL PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			session_id TEXT NOT NULL UNIQUE,
			title TEXT NOT NULL,
			mode TEXT NOT NULL DEFAULT 'chat',
			model TEXT DEFAULT 'claude-sonnet-4-6',
			context TEXT DEFAULT '{}',
			message_count INTEGER DEFAULT 0,
			bookmarked BOOLEAN DEFAULT FALSE,
			status TEXT NOT NULL DEFAULT 'active',
			created_by TEXT NOT NULL,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW())`,

		`CREATE TABLE IF NOT EXISTS aia_messages (
			id SERIAL PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			session_id TEXT NOT NULL,
			role TEXT NOT NULL,
			content TEXT NOT NULL,
			model TEXT,
			tokens_used INTEGER DEFAULT 0,
			latency_ms INTEGER DEFAULT 0,
			actions_taken TEXT DEFAULT '[]',
			created_at TIMESTAMP DEFAULT NOW())`,

		`CREATE TABLE IF NOT EXISTS aia_prompts (
			id SERIAL PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			prompt_id TEXT NOT NULL UNIQUE,
			title TEXT NOT NULL,
			content TEXT NOT NULL,
			category TEXT NOT NULL DEFAULT 'general',
			is_template BOOLEAN DEFAULT TRUE,
			variables TEXT DEFAULT '[]',
			usage_count INTEGER DEFAULT 0,
			created_by TEXT NOT NULL,
			created_at TIMESTAMP DEFAULT NOW())`,

		`CREATE TABLE IF NOT EXISTS aia_recommendations (
			id SERIAL PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			rec_id TEXT NOT NULL UNIQUE,
			title TEXT NOT NULL,
			description TEXT NOT NULL,
			category TEXT NOT NULL DEFAULT 'detection',
			priority TEXT NOT NULL DEFAULT 'medium',
			status TEXT NOT NULL DEFAULT 'open',
			impact TEXT,
			effort TEXT,
			source_session_id TEXT,
			accepted_by TEXT,
			accepted_at TIMESTAMP,
			created_at TIMESTAMP DEFAULT NOW())`,

		`CREATE TABLE IF NOT EXISTS aia_actions (
			id SERIAL PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			action_id TEXT NOT NULL UNIQUE,
			action_type TEXT NOT NULL,
			description TEXT NOT NULL,
			status TEXT NOT NULL DEFAULT 'pending_approval',
			requested_by TEXT NOT NULL,
			approved_by TEXT,
			executed_at TIMESTAMP,
			result TEXT,
			session_id TEXT,
			created_at TIMESTAMP DEFAULT NOW())`,

		`CREATE TABLE IF NOT EXISTS aia_reports (
			id SERIAL PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			report_id TEXT NOT NULL UNIQUE,
			title TEXT NOT NULL,
			report_type TEXT NOT NULL,
			content TEXT,
			generated_by TEXT NOT NULL,
			format TEXT DEFAULT 'markdown',
			session_id TEXT,
			created_at TIMESTAMP DEFAULT NOW())`,

		`CREATE TABLE IF NOT EXISTS aia_audit (
			id SERIAL PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			action TEXT NOT NULL,
			object_type TEXT NOT NULL,
			object_id TEXT,
			actor TEXT NOT NULL,
			details TEXT,
			created_at TIMESTAMP DEFAULT NOW())`,
	}
	for _, s := range stmts {
		db.Exec(s) // #nosec G104 -- error is intentionally ignored at this call site
	}
}

func init() {
	services.DefaultLLMConfigResolver = func() *services.LLMConfig {
		db := database.DB
		if db == nil {
			return nil
		}
		var prov, model string
		var keyEnc, ep *string
		var maxTok int
		var temp float64
		err := db.QueryRow(`SELECT provider, model, api_key_secret, endpoint, COALESCE(max_tokens, 1536), COALESCE(temperature, 0.3)
			FROM stte_ai_config
			WHERE enabled=TRUE
			ORDER BY is_default DESC, updated_at DESC LIMIT 1`).
			Scan(&prov, &model, &keyEnc, &ep, &maxTok, &temp)
		if err != nil || strings.TrimSpace(prov) == "" {
			return nil
		}
		cfg := &services.LLMConfig{
			Provider:    strings.ToLower(strings.TrimSpace(prov)),
			Model:       strings.TrimSpace(model),
			MaxTokens:   maxTok,
			Temperature: temp,
		}
		if ep != nil {
			cfg.Endpoint = strings.TrimSpace(*ep)
		}
		if keyEnc != nil && strings.TrimSpace(*keyEnc) != "" {
			if dec, derr := services.DecryptTOTPSecret(*keyEnc); derr == nil {
				cfg.APIKey = strings.TrimSpace(dec)
			} else {
				cfg.APIKey = strings.TrimSpace(*keyEnc)
			}
		}
		if cfg.Provider == "ollama" || cfg.Provider == "local" || cfg.APIKey != "" {
			return cfg
		}
		return nil
	}
}

// resolveTenantLLMConfig checks Settings -> AI -> Models (stte_ai_config) for
// an enabled provider for this tenant and falls back to server env vars.
func resolveTenantLLMConfig(tid int) (*services.LLMConfig, bool) {
	db := database.DB
	tidStr := fmt.Sprintf("%d", tid)
	if db != nil {
		var prov, model string
		var keyEnc, ep *string
		var maxTok int
		var temp float64
		err := db.QueryRow(`SELECT provider, model, api_key_secret, endpoint, COALESCE(max_tokens, 1536), COALESCE(temperature, 0.3)
			FROM stte_ai_config
			WHERE tenant_id=$1 AND enabled=TRUE
			ORDER BY is_default DESC, updated_at DESC LIMIT 1`, tidStr).
			Scan(&prov, &model, &keyEnc, &ep, &maxTok, &temp)
		if err == nil && strings.TrimSpace(prov) != "" {
			cfg := &services.LLMConfig{
				Provider:    strings.ToLower(strings.TrimSpace(prov)),
				Model:       strings.TrimSpace(model),
				MaxTokens:   maxTok,
				Temperature: temp,
			}
			if ep != nil {
				cfg.Endpoint = strings.TrimSpace(*ep)
			}
			if keyEnc != nil && strings.TrimSpace(*keyEnc) != "" {
				if dec, derr := services.DecryptTOTPSecret(*keyEnc); derr == nil {
					cfg.APIKey = strings.TrimSpace(dec)
				} else {
					cfg.APIKey = strings.TrimSpace(*keyEnc)
				}
			}
			if cfg.Provider == "ollama" || cfg.Provider == "local" || cfg.APIKey != "" {
				return cfg, true
			}
		}
	}

	// Environment fallback
	envProv := strings.ToLower(strings.TrimSpace(os.Getenv("LLM_PROVIDER")))
	if envProv == "ollama" {
		model := strings.TrimSpace(os.Getenv("OLLAMA_MODEL"))
		if model == "" {
			model = "qwen2.5:3b"
		}
		ep := strings.TrimSpace(os.Getenv("OLLAMA_URL"))
		if ep == "" {
			ep = "http://localhost:11434"
		}
		return &services.LLMConfig{Provider: "ollama", Model: model, Endpoint: ep}, true
	}
	if key := strings.TrimSpace(os.Getenv("ANTHROPIC_API_KEY")); key != "" {
		model := strings.TrimSpace(os.Getenv("ANTHROPIC_MODEL"))
		if model == "" {
			model = "claude-haiku-4-5-20251001"
		}
		return &services.LLMConfig{Provider: "anthropic", Model: model, APIKey: key}, true
	}
	if key := strings.TrimSpace(os.Getenv("OPENAI_API_KEY")); key != "" {
		return &services.LLMConfig{Provider: "openai", Model: "gpt-4o-mini", APIKey: key}, true
	}
	if key := strings.TrimSpace(os.Getenv("GEMINI_API_KEY")); key != "" {
		return &services.LLMConfig{Provider: "gemini", Model: "gemini-2.0-flash", APIKey: key}, true
	}
	return nil, false
}

// callTenantLLM invokes the LLM configured in Settings -> AI -> Models for tid
// (falling back to environment variables). Returns an error if unconfigured or unreachable.
func callTenantLLM(tid int, prompt string) (string, error) {
	cfg, ok := resolveTenantLLMConfig(tid)
	if !ok || cfg == nil {
		return "", fmt.Errorf("no LLM provider configured")
	}
	return services.CallLLMWithConfig(prompt, cfg)
}

// ── Dashboard ─────────────────────────────────────────────────────────────────

func GetAIADashboard(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)

	var totalSessions, activeSessions, completedSessions, totalMessages, savedPrompts int
	var openRecs, openActions int
	db.QueryRow(`SELECT COUNT(*) FROM aia_sessions WHERE tenant_id=$1`, tidStr).Scan(&totalSessions)                            // #nosec G104 -- error is intentionally ignored at this call site
	db.QueryRow(`SELECT COUNT(*) FROM aia_sessions WHERE tenant_id=$1 AND status='active'`, tidStr).Scan(&activeSessions)       // #nosec G104 -- error is intentionally ignored at this call site
	db.QueryRow(`SELECT COUNT(*) FROM aia_sessions WHERE tenant_id=$1 AND status='completed'`, tidStr).Scan(&completedSessions) // #nosec G104 -- error is intentionally ignored at this call site
	db.QueryRow(`SELECT COUNT(*) FROM aia_messages WHERE tenant_id=$1`, tidStr).Scan(&totalMessages)                            // #nosec G104 -- error is intentionally ignored at this call site
	db.QueryRow(`SELECT COUNT(*) FROM aia_prompts WHERE tenant_id=$1`, tidStr).Scan(&savedPrompts)                              // #nosec G104 -- error is intentionally ignored at this call site
	db.QueryRow(`SELECT COUNT(*) FROM aia_recommendations WHERE tenant_id=$1 AND status='open'`, tidStr).Scan(&openRecs)        // #nosec G104 -- error is intentionally ignored at this call site
	db.QueryRow(`SELECT COUNT(*) FROM aia_actions WHERE tenant_id=$1 AND status='pending_approval'`, tidStr).Scan(&openActions) // #nosec G104 -- error is intentionally ignored at this call site

	// recent sessions
	recent := []map[string]interface{}{}
	// #nosec G104 -- error is intentionally ignored at this call site
	rows, _ := db.Query(`SELECT session_id,title,mode,model,message_count,status,created_by,updated_at
		FROM aia_sessions WHERE tenant_id=$1 ORDER BY updated_at DESC LIMIT 8`, tidStr)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id, title, mode, model, by, st string
			var cnt int
			var ua *string
			if err := rows.Scan(&id, &title, &mode, &model, &cnt, &st, &by, &ua); err == nil {
				recent = append(recent, map[string]interface{}{
					"session_id": id, "title": title, "mode": mode, "model": model,
					"message_count": cnt, "status": st, "created_by": by, "updated_at": ua,
				})
			}
		}
	}

	// by mode
	modes := []map[string]interface{}{}
	mr, _ := db.Query(`SELECT mode, COUNT(*) FROM aia_sessions WHERE tenant_id=$1 GROUP BY mode ORDER BY COUNT(*) DESC`, tidStr) // #nosec G104 -- error is intentionally ignored at this call site
	if mr != nil {
		defer mr.Close()
		for mr.Next() {
			var m string
			var cnt int
			mr.Scan(&m, &cnt) // #nosec G104 -- error is intentionally ignored at this call site
			modes = append(modes, map[string]interface{}{"mode": m, "count": cnt})
		}
	}

	// top prompts
	topPrompts := []map[string]interface{}{}
	pr, _ := db.Query(`SELECT prompt_id, title, content, category, usage_count FROM aia_prompts WHERE tenant_id=$1 ORDER BY usage_count DESC, created_at DESC LIMIT 6`, tidStr) // #nosec G104 -- error is intentionally ignored at this call site
	if pr != nil {
		defer pr.Close()
		for pr.Next() {
			var pid, title, content, cat string
			var cnt int
			if err := pr.Scan(&pid, &title, &content, &cat, &cnt); err == nil {
				topPrompts = append(topPrompts, map[string]interface{}{
					"prompt_id": pid, "title": title, "content": content, "category": cat, "usage_count": cnt,
				})
			}
		}
	}

	// connected data sources — real count of enrolled endpoint agents + configured log sources for this tenant
	var enrolledAgents, enabledLogSources, sigmaRules int
	db.QueryRow(`SELECT COUNT(*) FROM agents WHERE tenant_id=$1`, tid).Scan(&enrolledAgents)                          // #nosec G104 -- error is intentionally ignored at this call site
	db.QueryRow(`SELECT COUNT(*) FROM log_sources WHERE tenant_id=$1 AND enabled=TRUE`, tid).Scan(&enabledLogSources) // #nosec G104 -- error is intentionally ignored at this call site
	db.QueryRow(`SELECT COUNT(*) FROM sigma_rules WHERE tenant_id=$1 OR tenant_id IS NULL`, tid).Scan(&sigmaRules)    // #nosec G104 -- error is intentionally ignored at this call site
	connectedSources := enrolledAgents + enabledLogSources

	// avg assistant response latency — real, from stored message latencies
	var avgLatency float64
	db.QueryRow(`SELECT COALESCE(AVG(latency_ms),0) FROM aia_messages WHERE tenant_id=$1 AND role='assistant'`, tidStr).Scan(&avgLatency) // #nosec G104 -- error is intentionally ignored at this call site

	// queries today — real count of user messages sent today
	var queriesToday int
	db.QueryRow(`SELECT COUNT(*) FROM aia_messages WHERE tenant_id=$1 AND role='user' AND created_at::date=CURRENT_DATE`, tidStr).Scan(&queriesToday) // #nosec G104 -- error is intentionally ignored at this call site

	// action approval/execution stats — real, from aia_actions
	var approvedActions, rejectedActions, executedActions int
	db.QueryRow(`SELECT COUNT(*) FROM aia_actions WHERE tenant_id=$1 AND status='approved'`, tidStr).Scan(&approvedActions)
	db.QueryRow(`SELECT COUNT(*) FROM aia_actions WHERE tenant_id=$1 AND status='rejected'`, tidStr).Scan(&rejectedActions)
	db.QueryRow(`SELECT COUNT(*) FROM aia_actions WHERE tenant_id=$1 AND status='approved' AND executed_at IS NOT NULL`, tidStr).Scan(&executedActions)
	successRate := 100
	if approvedActions+rejectedActions > 0 {
		successRate = int(100 * float64(approvedActions) / float64(approvedActions+rejectedActions))
	}

	// health score & configured LLM info — real, from Settings -> AI -> Models or env
	llmCfg, llmConfigured := resolveTenantLLMConfig(tid)
	healthScore := 0
	activeProvider := ""
	activeModel := ""
	if llmConfigured && llmCfg != nil {
		healthScore = 100
		activeProvider = llmCfg.Provider
		activeModel = llmCfg.Model
	}

	c.JSON(http.StatusOK, gin.H{
		"total_sessions": totalSessions, "active_sessions": activeSessions,
		"completed_sessions": completedSessions, "total_messages": totalMessages,
		"saved_prompts": savedPrompts, "open_recommendations": openRecs,
		"pending_actions":   openActions,
		"connected_sources": connectedSources,
		"enrolled_agents":   enrolledAgents,
		"sigma_rules":       sigmaRules,
		"health_score":      healthScore,
		"llm_configured":    llmConfigured,
		"provider":          activeProvider,
		"model":             activeModel,
		"recent_sessions":   recent, "by_mode": modes, "top_prompts": topPrompts,
		// automation_rate and analyst_hours_saved were dropped rather than
		// left hardcoded at 0 — no real formula or tracked signal exists
		// anywhere in this codebase for either.
		"stats": gin.H{
			"avg_response_ms": int(avgLatency),
			"queries_today":   queriesToday, "actions_executed": executedActions, "success_rate": successRate,
		},
	})
}

// ── Sessions ──────────────────────────────────────────────────────────────────

func GetAIASessions(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	mode := c.Query("mode")
	limit := parseLimit(c, 50)

	where := []string{"tenant_id=$1"}
	args := []interface{}{tidStr}
	i := 2
	if mode != "" {
		where = append(where, fmt.Sprintf("mode=$%d", i))
		args = append(args, mode)
		i++
	}
	args = append(args, limit)

	var sessions []map[string]interface{}
	// #nosec G104 G201 -- SQL text is built from internal identifiers or intervals; user values stay parameterized
	rows, _ := db.Query(fmt.Sprintf(`SELECT session_id,title,mode,model,message_count,bookmarked,status,created_by,created_at,updated_at
		FROM aia_sessions WHERE %s ORDER BY updated_at DESC LIMIT $%d`, strings.Join(where, " AND "), i), args...)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id, title, mode2, model, by, st string
			var cnt int
			var bm bool
			var ca, ua *string
			if err := rows.Scan(&id, &title, &mode2, &model, &cnt, &bm, &st, &by, &ca, &ua); err == nil {
				sessions = append(sessions, map[string]interface{}{
					"session_id": id, "title": title, "mode": mode2, "model": model,
					"message_count": cnt, "bookmarked": bm, "status": st,
					"created_by": by, "created_at": ca, "updated_at": ua,
				})
			}
		}
	}
	if sessions == nil {
		sessions = []map[string]interface{}{}
	}
	c.JSON(http.StatusOK, sessions)
}

func PostAIASession(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	actor := usernameFromContext(c)

	var body struct {
		Title string `json:"title"`
		Mode  string `json:"mode"`
		Model string `json:"model"`
	}
	c.BindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site
	if body.Title == "" {
		body.Title = "New Session"
	}
	if body.Mode == "" {
		body.Mode = "chat"
	}
	if body.Model == "" {
		body.Model = "claude-sonnet-4-6"
	}
	id := aiaID("AIA-SES")
	// #nosec G104 -- error is intentionally ignored at this call site
	db.Exec(`INSERT INTO aia_sessions (tenant_id,session_id,title,mode,model,created_by)
		VALUES ($1,$2,$3,$4,$5,$6)`, tidStr, id, body.Title, body.Mode, body.Model, actor)
	aiaAudit(tid, "session_created", "session", id, actor, fmt.Sprintf("mode:%s model:%s", body.Mode, body.Model))
	c.JSON(http.StatusOK, gin.H{"session_id": id, "title": body.Title})
}

func GetAIASessionMessages(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	sessionID := c.Param("id")

	var msgs []map[string]interface{}
	// #nosec G104 -- error is intentionally ignored at this call site
	rows, _ := db.Query(`SELECT role,content,model,tokens_used,latency_ms,created_at
		FROM aia_messages WHERE tenant_id=$1 AND session_id=$2
		ORDER BY created_at ASC`, tidStr, sessionID)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var role, content string
			var model *string
			var tokens, latency int
			var ca *string
			if err := rows.Scan(&role, &content, &model, &tokens, &latency, &ca); err == nil {
				msgs = append(msgs, map[string]interface{}{
					"role": role, "content": content, "model": model,
					"tokens_used": tokens, "latency_ms": latency, "created_at": ca,
				})
			}
		}
	}
	if msgs == nil {
		msgs = []map[string]interface{}{}
	}
	c.JSON(http.StatusOK, msgs)
}

func PatchAIASession(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	sessionID := c.Param("id")

	var body struct {
		Title      string `json:"title"`
		Bookmarked *bool  `json:"bookmarked"`
		Status     string `json:"status"`
	}
	c.BindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site
	if body.Title != "" {
		db.Exec(`UPDATE aia_sessions SET title=$1,updated_at=NOW() WHERE tenant_id=$2 AND session_id=$3`, body.Title, tidStr, sessionID) // #nosec G104 -- error is intentionally ignored at this call site
	}
	if body.Bookmarked != nil {
		db.Exec(`UPDATE aia_sessions SET bookmarked=$1,updated_at=NOW() WHERE tenant_id=$2 AND session_id=$3`, *body.Bookmarked, tidStr, sessionID) // #nosec G104 -- error is intentionally ignored at this call site
	}
	if body.Status != "" {
		db.Exec(`UPDATE aia_sessions SET status=$1,updated_at=NOW() WHERE tenant_id=$2 AND session_id=$3`, body.Status, tidStr, sessionID) // #nosec G104 -- error is intentionally ignored at this call site
	}
	c.JSON(http.StatusOK, gin.H{"status": "updated"})
}

func DeleteAIASession(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	sessionID := c.Param("id")
	actor := usernameFromContext(c)

	db.Exec(`DELETE FROM aia_messages WHERE tenant_id=$1 AND session_id=$2`, tidStr, sessionID) // #nosec G104 -- error is intentionally ignored at this call site
	db.Exec(`DELETE FROM aia_sessions WHERE tenant_id=$1 AND session_id=$2`, tidStr, sessionID) // #nosec G104 -- error is intentionally ignored at this call site
	aiaAudit(tid, "session_deleted", "session", sessionID, actor, "")
	c.JSON(http.StatusOK, gin.H{"status": "deleted"})
}

// ── Chat (enterprise) ─────────────────────────────────────────────────────────

func PostAIAChat(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	actor := usernameFromContext(c)

	var body struct {
		SessionID string `json:"session_id"`
		Message   string `json:"message"`
		Mode      string `json:"mode"`
		Model     string `json:"model"`
	}
	if err := c.BindJSON(&body); err != nil || body.Message == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "message required"})
		return
	}

	// Enforce tenant AI guardrails (allowed_roles + max_tokens_per_request)
	var rbacEn bool
	var maxTokReq int
	var allowedRolesRaw *string
	if db != nil && db.QueryRow(`SELECT COALESCE(rbac_enabled,TRUE), COALESCE(max_tokens_per_request,0), allowed_roles
		FROM stte_ai_guardrails WHERE tenant_id=$1`, tidStr).Scan(&rbacEn, &maxTokReq, &allowedRolesRaw) == nil {
		if rbacEn && allowedRolesRaw != nil && strings.TrimSpace(*allowedRolesRaw) != "" {
			var allowed []string
			if json.Unmarshal([]byte(*allowedRolesRaw), &allowed) != nil {
				for _, p := range strings.Split(*allowedRolesRaw, ",") {
					if s := strings.TrimSpace(p); s != "" {
						allowed = append(allowed, s)
					}
				}
			}
			if len(allowed) > 0 {
				userRole := strings.ToLower(strings.TrimSpace(c.GetString("role")))
				if userRole != "" {
					ok := false
					for _, r := range allowed {
						if strings.EqualFold(strings.TrimSpace(r), userRole) {
							ok = true
							break
						}
					}
					if !ok {
						c.JSON(http.StatusForbidden, gin.H{"error": "Your role is not permitted to use AI Assistant by tenant AI Guardrails"})
						return
					}
				}
			}
		}
	}

	llmCfg, llmConfigured := resolveTenantLLMConfig(tid)
	if llmCfg != nil && maxTokReq > 0 && (llmCfg.MaxTokens == 0 || llmCfg.MaxTokens > maxTokReq) {
		llmCfg.MaxTokens = maxTokReq
	}
	if body.Model == "" {
		if llmCfg != nil && llmCfg.Model != "" {
			body.Model = llmCfg.Model
		} else {
			body.Model = "unconfigured"
		}
	}
	if body.Mode == "" {
		body.Mode = "chat"
	}

	// create session if needed
	sessionID := body.SessionID
	if sessionID == "" {
		sessionID = aiaID("AIA-SES")
		title := body.Message
		if len(title) > 60 {
			title = title[:57] + "…"
		}
		// #nosec G104 -- error is intentionally ignored at this call site
		db.Exec(`INSERT INTO aia_sessions (tenant_id,session_id,title,mode,model,created_by)
			VALUES ($1,$2,$3,$4,$5,$6)`, tidStr, sessionID, title, body.Mode, body.Model, actor)
		aiaAudit(tid, "session_created", "session", sessionID, actor, fmt.Sprintf("mode:%s model:%s", body.Mode, body.Model))
	}

	// load recent conversation history for multi-turn context before inserting current user message
	history := aiaLoadRecentHistory(tidStr, sessionID, 6)

	// store user message
	// #nosec G104 -- error is intentionally ignored at this call site
	db.Exec(`INSERT INTO aia_messages (tenant_id,session_id,role,content,model)
		VALUES ($1,$2,'user',$3,$4)`, tidStr, sessionID, body.Message, body.Model)

	// build a real prompt grounded in this tenant's live security data + recent turns
	prompt := aiaBuildPrompt(tid, body.Message, body.Mode, history)
	start := time.Now()
	var response string
	if !llmConfigured {
		ctxStr := aiaGatherContext(tid)
		response = fmt.Sprintf("## No AI Provider Configured\n\nTo enable live AI responses, configure an LLM provider (Anthropic Claude, OpenAI, Google Gemini, or local Ollama) in **Settings → AI → Models**, or set `LLM_PROVIDER=ollama` / `ANTHROPIC_API_KEY` on the server.\n\n### Live Workspace Snapshot\n%s", ctxStr)
	} else {
		resp, err := services.CallLLMWithConfig(prompt, llmCfg)
		if err != nil {
			response = fmt.Sprintf("### AI Provider Unreachable\n\nI couldn't reach `%s` (%s): %s\n\nCheck your provider credentials or endpoint in **Settings → AI → Models**.", llmCfg.Provider, llmCfg.Model, err.Error())
		} else {
			response = resp
		}
	}
	latency := int(time.Since(start).Milliseconds())
	tokens := (len(prompt) + len(response)) / 4

	// store assistant response
	// #nosec G104 -- error is intentionally ignored at this call site
	db.Exec(`INSERT INTO aia_messages (tenant_id,session_id,role,content,model,tokens_used,latency_ms)
		VALUES ($1,$2,'assistant',$3,$4,$5,$6)`, tidStr, sessionID, response, body.Model, tokens, latency)

	// update session
	db.Exec(`UPDATE aia_sessions SET message_count=message_count+2,updated_at=NOW() WHERE tenant_id=$1 AND session_id=$2`, tidStr, sessionID) // #nosec G104 -- error is intentionally ignored at this call site

	aiaAudit(tid, "message_sent", "session", sessionID, actor, fmt.Sprintf("mode:%s tokens:%d", body.Mode, tokens))

	c.JSON(http.StatusOK, gin.H{
		"session_id": sessionID, "response": response,
		"model": body.Model, "tokens_used": tokens, "latency_ms": latency,
	})
}

func aiaLoadRecentHistory(tidStr, sessionID string, limit int) string {
	db := database.DB
	if db == nil || sessionID == "" {
		return ""
	}
	rows, err := db.Query(`SELECT role, content FROM (
		SELECT role, content, created_at FROM aia_messages
		WHERE tenant_id=$1 AND session_id=$2
		ORDER BY created_at DESC LIMIT $3
	) sub ORDER BY created_at ASC`, tidStr, sessionID, limit)
	if err != nil || rows == nil {
		return ""
	}
	defer rows.Close()
	var b strings.Builder
	for rows.Next() {
		var role, content string
		if rows.Scan(&role, &content) == nil {
			if len(content) > 600 {
				content = content[:597] + "…"
			}
			fmt.Fprintf(&b, "[%s]: %s\n", role, content)
		}
	}
	return b.String()
}

// aiaGatherContext collects real per-tenant security context (open alerts,
// incidents, agent/coverage counts) shared by both live chat prompts and
// report generation, so both stay grounded in the same real data.
func aiaGatherContext(tid int) string {
	db := database.DB
	var ctx strings.Builder

	var totalAlerts, openAlerts, criticalAlerts int
	db.QueryRow(`SELECT COUNT(*) FROM alerts WHERE tenant_id=$1`, tid).Scan(&totalAlerts)                                                                    // #nosec G104 -- error is intentionally ignored at this call site
	db.QueryRow(`SELECT COUNT(*) FROM alerts WHERE tenant_id=$1 AND status NOT IN ('closed','resolved')`, tid).Scan(&openAlerts)                             // #nosec G104 -- error is intentionally ignored at this call site
	db.QueryRow(`SELECT COUNT(*) FROM alerts WHERE tenant_id=$1 AND severity='critical' AND status NOT IN ('closed','resolved')`, tid).Scan(&criticalAlerts) // #nosec G104 -- error is intentionally ignored at this call site
	fmt.Fprintf(&ctx, "Alerts: %d total, %d open (%d critical)\n", totalAlerts, openAlerts, criticalAlerts)

	var openIncidents int
	db.QueryRow(`SELECT COUNT(*) FROM incidents WHERE tenant_id=$1 AND status NOT IN ('closed','resolved')`, tid).Scan(&openIncidents) // #nosec G104 -- error is intentionally ignored at this call site
	fmt.Fprintf(&ctx, "Open incidents: %d\n", openIncidents)

	var totalAgents int
	db.QueryRow(`SELECT COUNT(*) FROM agents WHERE tenant_id=$1`, tid).Scan(&totalAgents) // #nosec G104 -- error is intentionally ignored at this call site
	fmt.Fprintf(&ctx, "Enrolled endpoint agents: %d\n", totalAgents)

	// #nosec G104 -- error is intentionally ignored at this call site
	irows, _ := db.Query(`SELECT title, severity, status FROM incidents WHERE tenant_id=$1
		AND status NOT IN ('closed','resolved') ORDER BY severity DESC LIMIT 5`, tid)
	if irows != nil {
		ctx.WriteString("Open incident details:\n")
		for irows.Next() {
			var title, sev, status string
			irows.Scan(&title, &sev, &status) // #nosec G104 -- error is intentionally ignored at this call site
			fmt.Fprintf(&ctx, "- [%s] %s (%s)\n", sev, title, status)
		}
		irows.Close() // #nosec G104 -- error is intentionally ignored at this call site
	}

	// #nosec G104 -- error is intentionally ignored at this call site
	arows, _ := db.Query(`SELECT rule_name, severity, log_message FROM alerts WHERE tenant_id=$1
		AND status NOT IN ('closed','resolved') ORDER BY severity DESC, created_at DESC LIMIT 8`, tid)
	if arows != nil {
		ctx.WriteString("Recent open alerts:\n")
		for arows.Next() {
			var rule, sev, msg string
			arows.Scan(&rule, &sev, &msg) // #nosec G104 -- error is intentionally ignored at this call site
			fmt.Fprintf(&ctx, "- [%s] %s — %s\n", sev, rule, msg)
		}
		arows.Close() // #nosec G104 -- error is intentionally ignored at this call site
	}

	return ctx.String()
}

// aiaBuildPrompt combines the real per-tenant context above with the
// analyst's question and recent conversation history so the LLM answers
// grounded in this tenant's actual environment rather than fabricating one.
func aiaBuildPrompt(tid int, message, mode, history string) string {
	ctxStr := aiaGatherContext(tid)

	var task string
	switch mode {
	case "investigate":
		task = "You are assisting a SOC analyst with an incident investigation. Analyze the environment data below and answer their question with concrete findings, root-cause reasoning where possible, and recommended containment steps."
	case "copilot":
		task = "You are XCloak's Security Copilot. Explain alerts, detection rules, log entries, MITRE ATT&CK techniques, and response playbooks clearly in plain English with actionable analyst guidance."
	case "automation":
		task = "You are XCloak's Detection & Automation Engineer. Produce clean, production-ready Sigma rules, YARA signatures, SOAR playbooks, queries, or scripts inside properly formatted fenced markdown code blocks."
	case "executive":
		task = "You are XCloak's Executive Security Advisor. Produce clear, board-ready summaries focused on business risk, posture trends, and prioritized investments strictly grounded in the real metrics below."
	case "threat_intel", "hunt":
		task = "You are assisting with proactive threat hunting and threat intelligence analysis. Map activity to MITRE ATT&CK where applicable and call out concrete indicators or hunt hypotheses worth pursuing."
	default:
		task = "You are XCloak's AI security assistant embedded in a SOC platform. Answer the analyst's question using the real environment data below. If the data doesn't contain enough information to answer confidently, say so plainly rather than inventing details."
	}

	histSection := ""
	if strings.TrimSpace(history) != "" {
		histSection = "\nRecent conversation history:\n" + history
	}

	return fmt.Sprintf("%s\n\nCurrent environment data for this tenant:\n%s%s\nAnalyst question: %s\n\nRespond in concise markdown.",
		task, ctxStr, histSection, message)
}

// ── Recommendations ───────────────────────────────────────────────────────────

func GetAIARecommendations(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)

	var recs []map[string]interface{}
	// #nosec G104 -- error is intentionally ignored at this call site
	rows, _ := db.Query(`SELECT rec_id,title,description,category,priority,status,impact,effort,created_at
		FROM aia_recommendations WHERE tenant_id=$1
		ORDER BY CASE priority WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END,
		CASE status WHEN 'open' THEN 1 WHEN 'accepted' THEN 2 ELSE 3 END,
		created_at DESC`, tidStr)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id, title, desc, cat, pri, st, impact, effort string
			var ca *string
			if err := rows.Scan(&id, &title, &desc, &cat, &pri, &st, &impact, &effort, &ca); err == nil {
				recs = append(recs, map[string]interface{}{
					"rec_id": id, "title": title, "description": desc, "category": cat,
					"priority": pri, "status": st, "impact": impact, "effort": effort, "created_at": ca,
				})
			}
		}
	}
	if recs == nil {
		recs = []map[string]interface{}{}
	}
	c.JSON(http.StatusOK, recs)
}

func PatchAIARecommendation(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	recID := c.Param("id")
	actor := usernameFromContext(c)

	var body struct {
		Status string `json:"status"`
	}
	c.BindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site
	if body.Status == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "status required"})
		return
	}
	// #nosec G104 -- error is intentionally ignored at this call site
	db.Exec(`UPDATE aia_recommendations SET status=$1,accepted_by=$2,accepted_at=NOW()
		WHERE tenant_id=$3 AND rec_id=$4`, body.Status, actor, tidStr, recID)
	aiaAudit(tid, "recommendation_updated", "recommendation", recID, actor, fmt.Sprintf("status→%s", body.Status))
	c.JSON(http.StatusOK, gin.H{"status": "updated"})
}

// PostAIARecommendationsGenerate analyzes this tenant's live security posture
// (alerts, incidents, agents, log sources, vulnerabilities, MFA/AI setup) and
// creates deduplicated, actionable recommendations in aia_recommendations.
func PostAIARecommendationsGenerate(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	actor := usernameFromContext(c)

	type candidate struct {
		title    string
		desc     string
		category string
		priority string
		impact   string
		effort   string
	}
	var candidates []candidate

	var openCritAlerts, openHighAlerts, openIncidents, totalAgents, offlineAgents, enabledLogSources, unpatchedCritVulns int
	db.QueryRow(`SELECT COUNT(*) FROM alerts WHERE tenant_id=$1 AND severity='critical' AND status NOT IN ('closed','resolved')`, tid).Scan(&openCritAlerts)                                       // #nosec G104 -- error is intentionally ignored at this call site
	db.QueryRow(`SELECT COUNT(*) FROM alerts WHERE tenant_id=$1 AND severity='high' AND status NOT IN ('closed','resolved')`, tid).Scan(&openHighAlerts)                                           // #nosec G104 -- error is intentionally ignored at this call site
	db.QueryRow(`SELECT COUNT(*) FROM incidents WHERE tenant_id=$1 AND status NOT IN ('closed','resolved')`, tid).Scan(&openIncidents)                                                             // #nosec G104 -- error is intentionally ignored at this call site
	db.QueryRow(`SELECT COUNT(*) FROM agents WHERE tenant_id=$1`, tid).Scan(&totalAgents)                                                                                                          // #nosec G104 -- error is intentionally ignored at this call site
	db.QueryRow(`SELECT COUNT(*) FROM agents WHERE tenant_id=$1 AND (last_seen IS NULL OR last_seen < NOW() - INTERVAL '15 minutes')`, tid).Scan(&offlineAgents)                                   // #nosec G104 -- error is intentionally ignored at this call site
	db.QueryRow(`SELECT COUNT(*) FROM log_sources WHERE tenant_id=$1 AND enabled=TRUE`, tid).Scan(&enabledLogSources)                                                                              // #nosec G104 -- error is intentionally ignored at this call site
	db.QueryRow(`SELECT COUNT(*) FROM vulnerabilities WHERE tenant_id=$1 AND LOWER(severity)='critical' AND status NOT IN ('resolved','patched','false_positive')`, tid).Scan(&unpatchedCritVulns) // #nosec G104 -- error is intentionally ignored at this call site

	if openCritAlerts > 0 {
		candidates = append(candidates, candidate{
			title:    fmt.Sprintf("Triage %d open critical alert(s)", openCritAlerts),
			desc:     fmt.Sprintf("There are %d unresolved critical alerts in your queue. Escalate confirmed threats to incidents and apply containment playbooks.", openCritAlerts),
			category: "detection", priority: "critical", impact: "High risk reduction", effort: "15-30 min",
		})
	}
	if openIncidents > 0 {
		candidates = append(candidates, candidate{
			title:    fmt.Sprintf("Review %d active security incident(s)", openIncidents),
			desc:     fmt.Sprintf("You have %d open incident(s) awaiting investigation or containment. Use Investigation mode to trace root cause and assign owners.", openIncidents),
			category: "investigation", priority: "high", impact: "Faster MTTR", effort: "30-60 min",
		})
	}
	if unpatchedCritVulns > 0 {
		candidates = append(candidates, candidate{
			title:    fmt.Sprintf("Remediate %d critical vulnerability finding(s)", unpatchedCritVulns),
			desc:     fmt.Sprintf("Package and endpoint scans identified %d unpatched critical CVEs. Prioritize internet-facing and privileged hosts first.", unpatchedCritVulns),
			category: "compliance", priority: "critical", impact: "Shrink attack surface", effort: "1-2 hours",
		})
	}
	if offlineAgents > 0 {
		candidates = append(candidates, candidate{
			title:    fmt.Sprintf("Investigate %d offline endpoint agent(s)", offlineAgents),
			desc:     fmt.Sprintf("%d of %d enrolled endpoint(s) have not sent a heartbeat in over 15 minutes. Verify network reachability and xcloak-agent service status.", offlineAgents, totalAgents),
			category: "detection", priority: "medium", impact: "Restore telemetry coverage", effort: "10-20 min",
		})
	}
	if enabledLogSources == 0 {
		candidates = append(candidates, candidate{
			title:    "Connect external SIEM log sources (Syslog / HTTP)",
			desc:     "Only endpoint agent telemetry is currently active. Configure firewall, identity provider, or cloud log sources under Log Sources to broaden correlation coverage.",
			category: "detection", priority: "medium", impact: "Broader visibility", effort: "15 min",
		})
	}
	if openHighAlerts > 0 {
		candidates = append(candidates, candidate{
			title:    fmt.Sprintf("Tune or triage %d high-severity open alert(s)", openHighAlerts),
			desc:     "Review recurring high-severity rules to suppress confirmed benign activity or promote true positives into automated SOAR playbooks.",
			category: "automation", priority: "high", impact: "Lower alert fatigue", effort: "20-40 min",
		})
	}
	if _, llmReady := resolveTenantLLMConfig(tid); !llmReady {
		candidates = append(candidates, candidate{
			title:    "Configure an LLM provider for AI-assisted investigations",
			desc:     "Connect Anthropic Claude, OpenAI, Google Gemini, or a private local Ollama instance in Settings → AI → Models to unlock natural-language investigations and automated Sigma/YARA authoring.",
			category: "automation", priority: "low", impact: "Accelerate SOC workflows", effort: "5 min",
		})
	}
	if len(candidates) == 0 {
		candidates = append(candidates, candidate{
			title:    "Schedule recurring compliance & posture snapshots",
			desc:     "Your alert and incident queues are clear. Run a periodic compliance evaluation and verify automated backup schedules under Settings → System → Backup & Recovery.",
			category: "compliance", priority: "low", impact: "Audit readiness", effort: "10 min",
		})
	}

	created := 0
	for _, item := range candidates {
		var exists int
		db.QueryRow(`SELECT COUNT(*) FROM aia_recommendations WHERE tenant_id=$1 AND title=$2 AND status='open'`, tidStr, item.title).Scan(&exists) // #nosec G104 -- error is intentionally ignored at this call site
		if exists > 0 {
			continue
		}
		id := aiaID("AIA-REC")
		if _, err := db.Exec(`INSERT INTO aia_recommendations (tenant_id,rec_id,title,description,category,priority,status,impact,effort)
			VALUES ($1,$2,$3,$4,$5,$6,'open',$7,$8)`,
			tidStr, id, item.title, item.desc, item.category, item.priority, item.impact, item.effort); err == nil {
			created++
		}
	}

	aiaAudit(tid, "recommendations_generated", "recommendation", "", actor, fmt.Sprintf("created:%d", created))
	c.JSON(http.StatusOK, gin.H{"created": created, "evaluated": len(candidates)})
}

// ── AI Actions ────────────────────────────────────────────────────────────────

func GetAIAActions(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)

	var actions []map[string]interface{}
	// #nosec G104 -- error is intentionally ignored at this call site
	rows, _ := db.Query(`SELECT action_id,action_type,description,status,requested_by,approved_by,result,created_at
		FROM aia_actions WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT 50`, tidStr)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id, atype, desc, st, by string
			var approvedBy, result, ca *string
			if err := rows.Scan(&id, &atype, &desc, &st, &by, &approvedBy, &result, &ca); err == nil {
				actions = append(actions, map[string]interface{}{
					"action_id": id, "action_type": atype, "description": desc,
					"status": st, "requested_by": by, "approved_by": approvedBy,
					"result": result, "created_at": ca,
				})
			}
		}
	}
	if actions == nil {
		actions = []map[string]interface{}{}
	}
	c.JSON(http.StatusOK, actions)
}

func PostAIAAction(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	actor := usernameFromContext(c)

	var body struct {
		ActionType  string `json:"action_type"`
		Description string `json:"description"`
		SessionID   string `json:"session_id"`
	}
	c.BindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site
	if body.ActionType == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "action_type required"})
		return
	}
	id := aiaID("AIA-ACT")
	// #nosec G104 -- error is intentionally ignored at this call site
	db.Exec(`INSERT INTO aia_actions (tenant_id,action_id,action_type,description,requested_by,session_id)
		VALUES ($1,$2,$3,$4,$5,$6)`, tidStr, id, body.ActionType, body.Description, actor, aiaNullStr(body.SessionID))
	aiaAudit(tid, "action_requested", "action", id, actor, fmt.Sprintf("type:%s", body.ActionType))
	c.JSON(http.StatusOK, gin.H{"action_id": id, "status": "pending_approval"})
}

func PatchAIAActionApprove(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	actionID := c.Param("id")
	actor := usernameFromContext(c)

	var body struct {
		Approve bool `json:"approve"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	status := "rejected"
	if body.Approve {
		status = "approved"
	}

	// Atomically claim the pending action and enforce 4-eyes (requester != actor)
	// before performing any side effects.
	var actType, actDesc string
	err := db.QueryRow(
		`UPDATE aia_actions
		 SET status=$1, approved_by=$2, executed_at=CASE WHEN $1='approved' THEN NOW() ELSE NULL END
		 WHERE tenant_id=$3 AND action_id=$4
		   AND status='pending_approval'
		   AND COALESCE(requested_by, '') <> $2
		 RETURNING action_type, description`,
		status, actor, tidStr, actionID,
	).Scan(&actType, &actDesc)
	if err != nil {
		if err == sql.ErrNoRows {
			c.JSON(http.StatusConflict, gin.H{"error": "Four-eyes policy: another approver must decide this pending AI action"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to decide AI action"})
		return
	}

	execResult := "Rejected by " + actor
	if body.Approve {
		execResult = "Approved by " + actor
		switch actType {
		case "create_incident":
			var incID int
			if err := db.QueryRow(`INSERT INTO incidents (tenant_id, title, description, severity, status)
				VALUES ($1,$2,$3,'high','open') RETURNING id`, tid, truncateStr(actDesc, 120), actDesc).Scan(&incID); err == nil {
				execResult = fmt.Sprintf("Created Incident #%d", incID)
			}
		case "create_case":
			var caseID int
			if err := db.QueryRow(`INSERT INTO cases (tenant_id, title, description, severity, status, assigned_to_name)
				VALUES ($1,$2,$3,'medium','open',$4) RETURNING id`, tid, truncateStr(actDesc, 120), actDesc, actor).Scan(&caseID); err == nil {
				execResult = fmt.Sprintf("Created Case #%d", caseID)
			}
		case "generate_report":
			repID := aiaID("AIA-RPT")
			content := generateAIAReportContent(tid, truncateStr(actDesc, 100), "executive_summary", "")
			if _, err := db.Exec(`INSERT INTO aia_reports (tenant_id,report_id,title,report_type,content,generated_by,format)
				VALUES ($1,$2,$3,'executive_summary',$4,$5,'markdown')`, tidStr, repID, truncateStr(actDesc, 100), content, actor); err == nil {
				execResult = fmt.Sprintf("Generated report %s", repID)
			}
		default:
			execResult = fmt.Sprintf("Approved for execution (%s)", strings.ReplaceAll(actType, "_", " "))
		}
	}
	db.Exec(`UPDATE aia_actions SET result=$1 WHERE tenant_id=$2 AND action_id=$3`, // #nosec G104 -- error is intentionally ignored at this call site
		execResult, tidStr, actionID)
	aiaAudit(tid, "action_"+status, "action", actionID, actor, execResult)
	c.JSON(http.StatusOK, gin.H{"status": status, "result": execResult})
}

func truncateStr(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}

// ── Prompt Library ────────────────────────────────────────────────────────────

func GetAIAPrompts(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	category := c.Query("category")

	where := []string{"tenant_id=$1"}
	args := []interface{}{tidStr}
	i := 2
	if category != "" {
		where = append(where, fmt.Sprintf("category=$%d", i))
		args = append(args, category)
		i++
	}

	var prompts []map[string]interface{}
	// #nosec G104 G201 -- SQL text is built from internal identifiers or intervals; user values stay parameterized
	rows, _ := db.Query(fmt.Sprintf(`SELECT prompt_id,title,content,category,is_template,variables,usage_count,created_by,created_at
		FROM aia_prompts WHERE %s ORDER BY usage_count DESC, created_at DESC`, strings.Join(where, " AND ")), args...)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id, title, content, cat, by string
			var isTemplate bool
			var vars *string
			var usage int
			var ca *string
			if err := rows.Scan(&id, &title, &content, &cat, &isTemplate, &vars, &usage, &by, &ca); err == nil {
				prompts = append(prompts, map[string]interface{}{
					"prompt_id": id, "title": title, "content": content, "category": cat,
					"is_template": isTemplate, "variables": vars, "usage_count": usage,
					"created_by": by, "created_at": ca,
				})
			}
		}
	}
	if prompts == nil {
		prompts = []map[string]interface{}{}
	}
	c.JSON(http.StatusOK, prompts)
}

func PostAIAPrompt(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	actor := usernameFromContext(c)

	var body struct {
		Title      string `json:"title"`
		Content    string `json:"content"`
		Category   string `json:"category"`
		IsTemplate bool   `json:"is_template"`
		Variables  string `json:"variables"`
	}
	if err := c.BindJSON(&body); err != nil || body.Title == "" || body.Content == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "title and content required"})
		return
	}
	if body.Category == "" {
		body.Category = "general"
	}
	vars := body.Variables
	if vars == "" {
		vars = "[]"
	}
	id := aiaID("AIA-PRM")
	// #nosec G104 -- error is intentionally ignored at this call site
	db.Exec(`INSERT INTO aia_prompts (tenant_id,prompt_id,title,content,category,is_template,variables,created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, tidStr, id, body.Title, body.Content, body.Category, body.IsTemplate, vars, actor)
	aiaAudit(tid, "prompt_created", "prompt", id, actor, body.Title)
	c.JSON(http.StatusOK, gin.H{"prompt_id": id})
}

func DeleteAIAPrompt(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	promptID := c.Param("id")
	actor := usernameFromContext(c)

	db.Exec(`DELETE FROM aia_prompts WHERE tenant_id=$1 AND prompt_id=$2`, tidStr, promptID) // #nosec G104 -- error is intentionally ignored at this call site
	aiaAudit(tid, "prompt_deleted", "prompt", promptID, actor, "")
	c.JSON(http.StatusOK, gin.H{"status": "deleted"})
}

func PostAIAPromptUse(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	promptID := c.Param("id")

	db.Exec(`UPDATE aia_prompts SET usage_count=usage_count+1 WHERE tenant_id=$1 AND prompt_id=$2`, tidStr, promptID) // #nosec G104 -- error is intentionally ignored at this call site
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

// ── Analytics ─────────────────────────────────────────────────────────────────

func GetAIAAnalytics(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)

	// mode breakdown
	modes := []map[string]interface{}{}
	mr, _ := db.Query(`SELECT mode, COUNT(*) FROM aia_sessions WHERE tenant_id=$1 GROUP BY mode ORDER BY COUNT(*) DESC`, tidStr) // #nosec G104 -- error is intentionally ignored at this call site
	if mr != nil {
		defer mr.Close()
		for mr.Next() {
			var m string
			var cnt int
			mr.Scan(&m, &cnt) // #nosec G104 -- error is intentionally ignored at this call site
			modes = append(modes, map[string]interface{}{"mode": m, "count": cnt})
		}
	}

	// category breakdown for prompts
	cats := []map[string]interface{}{}
	cr, _ := db.Query(`SELECT category, COUNT(*) FROM aia_prompts WHERE tenant_id=$1 GROUP BY category ORDER BY COUNT(*) DESC`, tidStr) // #nosec G104 -- error is intentionally ignored at this call site
	if cr != nil {
		defer cr.Close()
		for cr.Next() {
			var cat string
			var cnt int
			cr.Scan(&cat, &cnt) // #nosec G104 -- error is intentionally ignored at this call site
			cats = append(cats, map[string]interface{}{"category": cat, "count": cnt})
		}
	}

	var totalSessions, totalMessages int
	db.QueryRow(`SELECT COUNT(*) FROM aia_sessions WHERE tenant_id=$1`, tidStr).Scan(&totalSessions) // #nosec G104 -- error is intentionally ignored at this call site
	db.QueryRow(`SELECT COUNT(*) FROM aia_messages WHERE tenant_id=$1`, tidStr).Scan(&totalMessages) // #nosec G104 -- error is intentionally ignored at this call site

	// usage_trend: real, bucketed by the last 7 real calendar days from
	// aia_sessions/aia_messages/aia_actions created_at.
	usageTrend := []map[string]interface{}{}
	for i := 6; i >= 0; i-- {
		dayStart := time.Now().AddDate(0, 0, -i).Truncate(24 * time.Hour)
		dayEnd := dayStart.Add(24 * time.Hour)
		var sessCnt, msgCnt, actCnt int
		db.QueryRow(`SELECT COUNT(*) FROM aia_sessions WHERE tenant_id=$1 AND created_at>=$2 AND created_at<$3`, tidStr, dayStart, dayEnd).Scan(&sessCnt) // #nosec G104 -- error is intentionally ignored at this call site
		db.QueryRow(`SELECT COUNT(*) FROM aia_messages WHERE tenant_id=$1 AND created_at>=$2 AND created_at<$3`, tidStr, dayStart, dayEnd).Scan(&msgCnt)  // #nosec G104 -- error is intentionally ignored at this call site
		db.QueryRow(`SELECT COUNT(*) FROM aia_actions WHERE tenant_id=$1 AND created_at>=$2 AND created_at<$3`, tidStr, dayStart, dayEnd).Scan(&actCnt)   // #nosec G104 -- error is intentionally ignored at this call site
		usageTrend = append(usageTrend, map[string]interface{}{
			"date": dayStart.Format("Mon"), "sessions": sessCnt, "messages": msgCnt, "actions": actCnt,
		})
	}

	// response_quality: avg_latency_ms is real (same aia_messages.latency_ms
	// column Dashboard already averages). accuracy_rate/hallucination_rate/
	// user_rating_avg/correction_rate have no real source anywhere — no
	// message ever collects a user rating or correction flag — omitted
	// rather than faked.
	var avgLatency float64
	db.QueryRow(`SELECT COALESCE(AVG(latency_ms),0) FROM aia_messages WHERE tenant_id=$1 AND role='assistant'`, tidStr).Scan(&avgLatency) // #nosec G104 -- error is intentionally ignored at this call site

	// top_analysts: real, from aia_sessions grouped by created_by (sessions,
	// messages via the real per-session message_count) left-joined against
	// aia_actions grouped by requested_by for a real executed-action count.
	topAnalysts := []map[string]interface{}{}
	// #nosec G104 -- error is intentionally ignored at this call site
	tar, _ := db.Query(`SELECT s.created_by, COUNT(*), COALESCE(SUM(s.message_count),0),
		COALESCE((SELECT COUNT(*) FROM aia_actions a WHERE a.tenant_id=$1 AND a.requested_by=s.created_by AND a.status='approved' AND a.executed_at IS NOT NULL),0)
		FROM aia_sessions s WHERE s.tenant_id=$1 GROUP BY s.created_by ORDER BY COUNT(*) DESC LIMIT 10`, tidStr)
	if tar != nil {
		defer tar.Close()
		for tar.Next() {
			var analyst string
			var sessCnt, msgCnt, actExec int
			tar.Scan(&analyst, &sessCnt, &msgCnt, &actExec) // #nosec G104 -- error is intentionally ignored at this call site
			topAnalysts = append(topAnalysts, map[string]interface{}{
				"analyst": analyst, "sessions": sessCnt, "messages": msgCnt, "actions_executed": actExec,
			})
		}
	}

	// automation_stats: reports_generated is a real aia_reports count;
	// playbooks_generated and detection_rules_generated are real
	// aia_actions counts by action_type (sigma vs. yara can't be split —
	// both go through the same generic 'create_detection_rule' action
	// type, so they're combined rather than guessed at). scripts_generated/
	// queries_generated/analyst_hours_saved have no matching action_type
	// or formula anywhere and were dropped rather than faked.
	var reportsGenerated, playbooksGenerated, detectionRulesGenerated int
	db.QueryRow(`SELECT COUNT(*) FROM aia_reports WHERE tenant_id=$1`, tidStr).Scan(&reportsGenerated)                                                // #nosec G104 -- error is intentionally ignored at this call site
	db.QueryRow(`SELECT COUNT(*) FROM aia_actions WHERE tenant_id=$1 AND action_type='create_playbook'`, tidStr).Scan(&playbooksGenerated)            // #nosec G104 -- error is intentionally ignored at this call site
	db.QueryRow(`SELECT COUNT(*) FROM aia_actions WHERE tenant_id=$1 AND action_type='create_detection_rule'`, tidStr).Scan(&detectionRulesGenerated) // #nosec G104 -- error is intentionally ignored at this call site

	c.JSON(http.StatusOK, gin.H{
		"total_sessions": totalSessions, "total_messages": totalMessages,
		"by_mode": modes, "prompt_categories": cats,
		"usage_trend": usageTrend,
		"response_quality": gin.H{
			"avg_latency_ms": int(avgLatency),
		},
		"top_analysts": topAnalysts,
		"automation_stats": gin.H{
			"reports_generated":         reportsGenerated,
			"playbooks_generated":       playbooksGenerated,
			"detection_rules_generated": detectionRulesGenerated,
		},
	})
}

// ── Reports ───────────────────────────────────────────────────────────────────

func GetAIAReports(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)

	var reports []map[string]interface{}
	// #nosec G104 -- error is intentionally ignored at this call site
	rows, _ := db.Query(`SELECT report_id,title,report_type,generated_by,format,session_id,created_at,COALESCE(content,'')
		FROM aia_reports WHERE tenant_id=$1 ORDER BY created_at DESC`, tidStr)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id, title, rtype, by, format, content string
			var sid, ca *string
			if err := rows.Scan(&id, &title, &rtype, &by, &format, &sid, &ca, &content); err == nil {
				reports = append(reports, map[string]interface{}{
					"report_id": id, "title": title, "report_type": rtype,
					"generated_by": by, "format": format, "session_id": sid, "created_at": ca,
					"content": content,
				})
			}
		}
	}
	if reports == nil {
		reports = []map[string]interface{}{}
	}
	c.JSON(http.StatusOK, reports)
}

// generateAIAReportContent writes real report content grounded in this
// tenant's actual data: if a source session was given, it summarizes that
// real conversation; otherwise it grounds in the same real fleet-wide
// security context aiaBuildPrompt gathers for chat.
func generateAIAReportContent(tid int, title, reportType, sessionID string) string {
	db := database.DB
	tidStr := fmt.Sprintf("%d", tid)
	var ctx strings.Builder
	if sessionID != "" {
		rows, _ := db.Query(`SELECT role, content FROM aia_messages WHERE tenant_id=$1 AND session_id=$2 ORDER BY created_at ASC`, tidStr, sessionID) // #nosec G104 -- error is intentionally ignored at this call site
		if rows != nil {
			ctx.WriteString("Source conversation:\n")
			for rows.Next() {
				var role, content string
				rows.Scan(&role, &content) // #nosec G104 -- error is intentionally ignored at this call site
				fmt.Fprintf(&ctx, "[%s]: %s\n", role, content)
			}
			rows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}
	}
	if ctx.Len() == 0 {
		ctx.WriteString(aiaGatherContext(tid))
	}

	prompt := fmt.Sprintf(`Write a %s titled %q for a SOC platform's AI Assistant. Ground it strictly in the real data below — do not invent incidents, CVEs, or figures not present.

%s

Respond in concise markdown suitable for direct display.`, strings.ReplaceAll(reportType, "_", " "), title, ctx.String())

	if llmCfg, ok := resolveTenantLLMConfig(tid); ok {
		if resp, err := services.CallLLMWithConfig(prompt, llmCfg); err == nil && strings.TrimSpace(resp) != "" {
			return strings.TrimSpace(resp)
		}
	}
	return fmt.Sprintf("# %s\n\n**Report Type:** %s  \n**Generated:** %s\n\n## Live Workspace Telemetry\n\n%s\n---\n\n*Note: Generated directly from live workspace telemetry. Configure an LLM provider in Settings → AI → Models to include an AI-authored executive narrative.*",
		title, strings.ReplaceAll(reportType, "_", " "), time.Now().UTC().Format("2006-01-02 15:04 UTC"), ctx.String())
}

func DeleteAIAReport(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	reportID := c.Param("id")
	actor := usernameFromContext(c)

	db.Exec(`DELETE FROM aia_reports WHERE tenant_id=$1 AND report_id=$2`, tidStr, reportID) // #nosec G104 -- error is intentionally ignored at this call site
	aiaAudit(tid, "report_deleted", "report", reportID, actor, "")
	c.JSON(http.StatusOK, gin.H{"status": "deleted"})
}

func PostAIAReport(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	actor := usernameFromContext(c)

	var body struct {
		Title      string `json:"title"`
		ReportType string `json:"report_type"`
		Format     string `json:"format"`
		SessionID  string `json:"session_id"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.Title) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "title is required"})
		return
	}
	body.Title = strings.TrimSpace(body.Title)
	if strings.TrimSpace(body.ReportType) == "" {
		body.ReportType = "executive_summary"
	}
	if body.Format == "" {
		body.Format = "markdown"
	}
	id := aiaID("AIA-RPT")
	content := generateAIAReportContent(tid, body.Title, body.ReportType, body.SessionID)
	// #nosec G104 -- error is intentionally ignored at this call site
	db.Exec(`INSERT INTO aia_reports (tenant_id,report_id,title,report_type,content,generated_by,format,session_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, tidStr, id, body.Title, body.ReportType, content, actor, body.Format, aiaNullStr(body.SessionID))
	aiaAudit(tid, "report_generated", "report", id, actor, fmt.Sprintf("type:%s", body.ReportType))
	c.JSON(http.StatusOK, gin.H{"report_id": id, "content": content})
}

// ── Audit ─────────────────────────────────────────────────────────────────────

func GetAIAAudit(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	limit := parseLimit(c, 100)

	var entries []map[string]interface{}
	// #nosec G104 -- error is intentionally ignored at this call site
	rows, _ := db.Query(`SELECT action,object_type,object_id,actor,details,created_at
		FROM aia_audit WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT $2`, tidStr, limit)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var action, otype, actor string
			var oid, details, ca *string
			if err := rows.Scan(&action, &otype, &oid, &actor, &details, &ca); err == nil {
				entries = append(entries, map[string]interface{}{
					"action": action, "object_type": otype, "object_id": oid,
					"actor": actor, "details": details, "created_at": ca,
				})
			}
		}
	}
	if entries == nil {
		entries = []map[string]interface{}{}
	}
	c.JSON(http.StatusOK, entries)
}
