package services

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode/utf16"

	"xcloak-platform/models"
	"xcloak-platform/repositories"
)

// ─────────────────────────────────────────────────────────────────────────────
// EvaluateRules runs every enabled Sigma rule against an incoming log line.
// If parsed_fields JSON is present, field-level matching is used.
// Matches that pass logsource filtering are recorded as hits and fire alerts.
// ─────────────────────────────────────────────────────────────────────────────

func EvaluateRules(log models.Log) {
	tenantID := log.TenantID
	if tenantID <= 0 {
		var err error
		tenantID, err = repositories.GetTenantIDByAgentID(log.AgentID)
		if err != nil {
			return
		}
	}

	entry, err := getSigmaCacheEntry(tenantID)
	if err != nil {
		return
	}

	messageLower := strings.ToLower(log.LogMessage)

	pf := sigmaEventFields(log)

	// Pre-filter rules by logsource product using the cache's bucket index.
	// This skips rules whose product is incompatible with this log's format
	// (e.g. Windows-only rules on a Linux syslog line) without any extra DB
	// query. The service-level check still runs per-rule below.
	candidates := getRulesForFormat(entry, pf.Format)

	for _, rule := range candidates {
		if !sigmaCandidateEligible(rule, log.LogSource, pf) {
			continue
		}
		if !matchSigmaRuleWithFields(rule, messageLower, pf) {
			continue
		}

		alert := models.Alert{
			AgentID:        log.AgentID,
			RuleName:       rule.Title,
			Severity:       rule.Severity,
			MitreTactic:    rule.MitreTactic,
			MitreTechnique: rule.MitreTechnique,
			MitreName:      rule.MitreName,
			Fingerprint: fmt.Sprintf("%d-%s", log.AgentID,
				strings.ReplaceAll(rule.Title, " ", "-")),
			LogMessage: log.LogMessage,
		}

		CreateAlert(alert) // #nosec G104 -- error is intentionally ignored at this call site
		CorrelateAlert(alert)

		// Record the hit asynchronously — must not block the ingestion pipeline.
		go repositories.RecordSigmaHit(rule.ID, log.AgentID, tenantID)
	}
}

func sigmaEventFields(log models.Log) ParsedFields {
	var fields ParsedFields
	if log.ParsedFields != "" && log.ParsedFields != "{}" {
		_ = json.Unmarshal([]byte(log.ParsedFields), &fields) // #nosec G104 -- error is intentionally ignored at this call site
	}
	return fields
}

// The caller has already applied getRulesForFormat's product filter.
func sigmaCandidateEligible(rule models.SigmaRule, source string, fields ParsedFields) bool {
	return ruleMatchesLogSourceOrigin(rule, source) && ruleMatchesLogsourceService(rule, fields)
}

// ─────────────────────────────────────────────────────────────────────────────
// Logsource matching
// ─────────────────────────────────────────────────────────────────────────────

// ruleMatchesLogsource returns false only when the rule has an explicit product
// or service constraint that is incompatible with the log's parsed format.
// Used by the rule-tester API which evaluates a single rule against a message.
// EvaluateRules uses getRulesForFormat + ruleMatchesLogsourceService instead
// so it can skip the product check (already handled by bucket pre-filtering).
func ruleMatchesLogsource(rule models.SigmaRule, pf ParsedFields) bool {
	if rule.LogsourceProduct == "" && rule.LogsourceCategory == "" && rule.LogsourceService == "" {
		return true // unconstrained — applies to everything
	}

	prod := strings.ToLower(rule.LogsourceProduct)
	svc := strings.ToLower(rule.LogsourceService)
	format := strings.ToLower(pf.Format)

	// Generic JSON logs (e.g. Windows Event JSON, CloudTrail, Kubernetes audit)
	// can originate from any product, matching getRulesForFormat's default case.
	switch prod {
	case "windows":
		if format != "" && format != "winevent" && format != "json" {
			return false
		}
	case "linux", "unix":
		if format != "" && format != "syslog3164" && format != "syslog5424" && format != "raw" && format != "json" {
			return false
		}
	case "network":
		if format != "" && format != "cef" && format != "raw" && format != "json" {
			return false
		}
	}

	// Service-level filter: check process name
	if svc != "" && pf.Process != "" {
		if !strings.Contains(strings.ToLower(pf.Process), svc) {
			return false
		}
	}

	return true
}

// ruleMatchesLogSourceOrigin excludes rules whose logsource_cat is known to
// be incompatible with the log's actual origin. Currently only enforces the
// mobile/android case; every other origin is unaffected (returns true).
//
// getRulesForFormat's product-bucketing treats any rule with an empty
// logsource_prod as "unconstrained" and includes it in every format bucket —
// including "raw", which is exactly what a mobile logcat line normalizes to
// when it matches none of the structured parsers. That let category-only
// rules (78 of them platform-wide have logsource_prod == "" and rely
// entirely on logsource_cat, e.g. "SQL Injection in HTTP POST" with
// cat="web") apply to literally any log regardless of origin — a benign
// logcat buffer-separator line ("--------- beginning of crash") matched
// that rule's "--" keyword and fired a fake high-severity alert on every
// mobile device, every ~10-minute log-forward cycle.
//
// This only scopes the mobile-origin case (the reported, verified bug) —
// deny-by-default for any category that isn't empty (truly unconstrained)
// or "android", rather than an allow-list of known-incompatible categories,
// so a category value added later is excluded by default too. It does not
// attempt full category-based bucketing for every other logsource_cat value
// across desktop/network log sources, which would be a much larger change.
// Two sigma_rules already carry logsource_cat="android" and were previously
// dead weight (never reachable) since nothing scoped mobile logs to them;
// this fix makes them the only category-labelled rules that actually apply
// to mobile logs.
func ruleMatchesLogSourceOrigin(rule models.SigmaRule, logSource string) bool {
	if logSource != "android_agent" {
		return true
	}
	cat := strings.ToLower(rule.LogsourceCategory)
	return cat == "" || cat == "android"
}

// ruleMatchesLogsourceService is the service-level half of ruleMatchesLogsource.
// Called in EvaluateRules after product-level pre-filtering via getRulesForFormat,
// so only the process-name check (which depends on per-log data) remains.
func ruleMatchesLogsourceService(rule models.SigmaRule, pf ParsedFields) bool {
	svc := strings.ToLower(rule.LogsourceService)
	if svc == "" || pf.Process == "" {
		return true
	}
	return strings.Contains(strings.ToLower(pf.Process), svc)
}

// ─────────────────────────────────────────────────────────────────────────────
// Rule matching
// ─────────────────────────────────────────────────────────────────────────────

func MatchSigmaRule(rule models.SigmaRule, messageLower string) bool {
	return matchSigmaRuleWithFields(rule, messageLower, ParsedFields{})
}

func matchSigmaRuleWithFields(rule models.SigmaRule, messageLower string, pf ParsedFields) bool {
	selections := rule.Selections
	if len(selections) == 0 {
		if len(rule.Keywords) == 0 {
			return false
		}
		selections = map[string][]string{"selection1": rule.Keywords}
	}

	results := make(map[string]bool, len(selections))

	for name, keywords := range selections {
		results[name] = evalSelection(keywords, messageLower, pf)
	}

	condition := rule.Condition
	if condition == "" && len(rule.Selections) == 0 {
		condition = "selection1"
	}

	return EvaluateCondition(condition, results)
}

// evalSelection evaluates a selection's keyword list against the log.
// If all keywords carry the "__ALL__" prefix the selection requires every
// keyword to match (AND); otherwise any match suffices (OR).
func evalSelection(keywords []string, messageLower string, pf ParsedFields) bool {
	if len(keywords) == 0 {
		return false
	}

	allRequired := strings.HasPrefix(keywords[0], "__ALL__")

	if allRequired {
		for _, kw := range keywords {
			kw = strings.TrimPrefix(kw, "__ALL__")
			if !matchKeyword(kw, messageLower, pf) {
				return false
			}
		}
		return true
	}

	for _, kw := range keywords {
		if matchKeyword(kw, messageLower, pf) {
			return true
		}
	}
	return false
}

// ─────────────────────────────────────────────────────────────────────────────
// Keyword matching with full Sigma modifier chain support
//
// Keyword syntax: field|mod1|mod2:value   OR   plain keyword
//
// Transform modifiers (applied to value before comparison):
//   base64        — base64-encode the value
//   base64offset  — generate 3 base64 variants covering alignment offsets
//   windash       — expand to -, /, – (en-dash), — (em-dash) variants
//   utf16le       — encode value as UTF-16LE bytes (typically chained with base64)
//   utf16be       — encode value as UTF-16BE bytes
//
// Comparison modifiers:
//   contains      — substring match (case-insensitive)
//   startswith    — prefix match
//   endswith      — suffix match
//   re            — regex (case-sensitive; add (?i) for insensitivity)
//   cidr          — CIDR range (field must be an IP address)
//   lt / lte / gt / gte — numeric comparison
//   (default)     — exact match (case-insensitive)
// ─────────────────────────────────────────────────────────────────────────────

func matchPlainKeyword(keyword, messageLower string, pf ParsedFields) bool {
	kwLower := strings.ToLower(keyword)
	if strings.Contains(messageLower, kwLower) {
		return true
	}
	// JSON-encoded logs escape backslashes (e.g. "HKLM\\SAM"), while the
	// normalized CommandLine/Image/RegistryKey fields contain unescaped paths.
	if pf.CommandLine != "" && strings.Contains(strings.ToLower(pf.CommandLine), kwLower) {
		return true
	}
	if pf.Image != "" && strings.Contains(strings.ToLower(pf.Image), kwLower) {
		return true
	}
	if pf.RegistryKey != "" && strings.Contains(strings.ToLower(pf.RegistryKey), kwLower) {
		return true
	}
	return false
}

func matchKeyword(keyword, messageLower string, pf ParsedFields) bool {
	colonIdx := strings.Index(keyword, ":")
	if colonIdx <= 0 {
		// Plain keyword → substring match against full message (and unescaped parsed fields).
		return matchPlainKeyword(keyword, messageLower, pf)
	}

	lhs := keyword[:colonIdx]
	rhsRaw := keyword[colonIdx+1:]

	// Plain keywords frequently contain colons (e.g. "${jndi:ldap",
	// "sekurlsa::logonpasswords", "http://...", "mshta vbscript:", "wmic /node:").
	// Only treat `lhs:rhs` as a structured Sigma field expression when `lhs` is
	// a valid field[|modifier...] identifier and `rhs` is not a `::` C++/Mimikatz
	// namespace or `://` URL scheme.
	parts := strings.Split(lhs, "|")
	fieldName := parts[0]
	modifiers := parts[1:]
	if !isSigmaFieldSelector(fieldName, modifiers, rhsRaw) {
		return matchPlainKeyword(keyword, messageLower, pf)
	}

	// Separate transform modifiers from the comparison modifier.
	transforms := []string{}
	comparison := "exact"
	for _, mod := range modifiers {
		switch strings.ToLower(mod) {
		case "base64", "base64offset", "windash", "utf16le", "utf16be":
			transforms = append(transforms, strings.ToLower(mod))
		case "contains", "startswith", "endswith", "re", "cidr",
			"lt", "lte", "gt", "gte":
			comparison = strings.ToLower(mod)
		case "all", "exact":
			// "all" handled by __ALL__ prefix at import time; "exact" is default
		}
	}

	fieldVal, exists := GetFieldValue(pf, strings.ToLower(fieldName))
	if !exists {
		return false
	}

	// Apply value transforms to generate the set of candidate values to match against.
	candidates := applyTransforms(rhsRaw, transforms)

	// For regex, don't lowercase.
	if comparison == "re" {
		re, err := compileSigmaRegex(rhsRaw)
		if err != nil {
			return false
		}
		return re.MatchString(fieldVal)
	}

	fvLower := strings.ToLower(fieldVal)

	for _, cand := range candidates {
		candLower := strings.ToLower(cand)
		switch comparison {
		case "exact":
			if fvLower == candLower {
				return true
			}
		case "contains":
			if strings.Contains(fvLower, candLower) {
				return true
			}
		case "startswith":
			if strings.HasPrefix(fvLower, candLower) {
				return true
			}
		case "endswith":
			if strings.HasSuffix(fvLower, candLower) {
				return true
			}
		case "cidr":
			_, network, err := net.ParseCIDR(cand)
			if err == nil {
				ip := net.ParseIP(fieldVal)
				if ip != nil && network.Contains(ip) {
					return true
				}
			}
		case "lt", "lte", "gt", "gte":
			f, err1 := strconv.ParseFloat(fieldVal, 64)
			v, err2 := strconv.ParseFloat(cand, 64)
			if err1 == nil && err2 == nil {
				switch comparison {
				case "lt":
					if f < v {
						return true
					}
				case "lte":
					if f <= v {
						return true
					}
				case "gt":
					if f > v {
						return true
					}
				case "gte":
					if f >= v {
						return true
					}
				}
			}
		}
	}
	return false
}

// applyTransforms applies a chain of transform modifiers to a raw value and
// returns all candidate values that should be tested against the field.
func applyTransforms(value string, transforms []string) []string {
	values := []string{value}
	for _, t := range transforms {
		next := []string{}
		switch t {
		case "base64":
			for _, v := range values {
				next = append(next, base64.StdEncoding.EncodeToString([]byte(v)))
			}
		case "base64offset":
			// Generate 3 variants to cover alignment at byte offsets 0, 1, 2.
			for _, v := range values {
				for _, pad := range []string{"", "A", "AA"} {
					padded := []byte(pad + v)
					encoded := base64.StdEncoding.EncodeToString(padded)
					// Strip the base64 chars that encode the padding prefix.
					skip := (len(pad) * 4) / 3
					if skip > 0 && skip < len(encoded) {
						encoded = encoded[skip:]
					}
					next = append(next, encoded)
				}
			}
		case "windash":
			for _, v := range values {
				next = append(next,
					v,
					strings.ReplaceAll(v, "-", "/"),
					strings.ReplaceAll(v, "-", "–"), // en-dash
					strings.ReplaceAll(v, "-", "—"), // em-dash
				)
			}
		case "utf16le":
			for _, v := range values {
				next = append(next, encodeUTF16(v, binary.LittleEndian))
			}
		case "utf16be":
			for _, v := range values {
				next = append(next, encodeUTF16(v, binary.BigEndian))
			}
		default:
			next = values
		}
		values = next
	}
	return values
}

// encodeUTF16 returns a string of the UTF-16 byte sequence of s.
func encodeUTF16(s string, order binary.ByteOrder) string {
	runes := utf16.Encode([]rune(s))
	buf := make([]byte, len(runes)*2)
	for i, r := range runes {
		order.PutUint16(buf[i*2:], r)
	}
	return string(buf)
}

var sigmaFieldNameRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.]*$`)

// isSigmaFieldSelector reports whether `fieldName|modifiers:rhsRaw` is a
// structured Sigma field expression rather than a plain keyword that happens
// to contain a colon (such as `${jndi:ldap`, `sekurlsa::logonpasswords`, or
// `http://...`).
func isSigmaFieldSelector(fieldName string, modifiers []string, rhsRaw string) bool {
	if !sigmaFieldNameRE.MatchString(fieldName) {
		return false
	}
	if strings.HasPrefix(rhsRaw, ":") || strings.HasPrefix(rhsRaw, "//") {
		return false
	}
	for _, mod := range modifiers {
		switch strings.ToLower(mod) {
		case "exact", "contains", "startswith", "endswith", "re", "cidr",
			"lt", "lte", "gt", "gte", "all",
			"base64", "base64offset", "windash", "utf16le", "utf16be":
		default:
			return false
		}
	}
	return true
}

var sigmaRegexCache sync.Map

func compileSigmaRegex(pattern string) (*regexp.Regexp, error) {
	if cached, ok := sigmaRegexCache.Load(pattern); ok {
		return cached.(*regexp.Regexp), nil
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	sigmaRegexCache.Store(pattern, re)
	return re, nil
}

// EvaluateCondition, tokenizeCondition, and the condition parser live in
// sigma_condition_parser.go.
