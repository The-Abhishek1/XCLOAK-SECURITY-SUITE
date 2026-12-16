package services

import (
	"context"
	"errors"
	"os"
	"strings"
	"time"

	"xcloak-platform/models"
	"xcloak-platform/repositories"
)

const (
	sigmaReplayMaxLogs  = 500
	sigmaReplayMaxRules = 256
)

var ErrReplayRuleNotFound = errors.New("Sigma rule not found")

type SigmaReplaySample struct {
	Source        string `json:"source"`
	Message       string `json:"message"`
	ExpectedMatch *bool  `json:"expected_match"`
}

type SigmaReplayResult struct {
	EventsReplayed int                  `json:"events_replayed"`
	EventsSkipped  int                  `json:"events_skipped"`
	LogLimitHit    bool                 `json:"log_limit_hit"`
	RuleLimitHit   bool                 `json:"rule_limit_hit"`
	Rules          []SigmaReplayRule    `json:"rules"`
	Fixtures       []SigmaReplayFixture `json:"fixtures,omitempty"`
}

type SigmaReplayRule struct {
	ID             int                `json:"id"`
	Title          string             `json:"title"`
	Status         string             `json:"status"`
	Enabled        bool               `json:"enabled"`
	EligibleEvents int                `json:"eligible_events"`
	MatchedEvents  int                `json:"matched_events"`
	Outcomes       *SigmaReplayLabels `json:"outcomes,omitempty"`
}

type SigmaReplayLabels struct {
	ExpectedMatches   int `json:"expected_matches"`
	MissedMatches     int `json:"missed_matches"`
	UnexpectedMatches int `json:"unexpected_matches"`
}

type SigmaReplayFixture struct {
	EventNumber   int  `json:"event_number"`
	ExpectedMatch bool `json:"expected_match"`
	Eligible      bool `json:"eligible"`
	Matched       bool `json:"matched"`
}

// ReplaySigma evaluates the selected rule or the tenant's enabled rules. A
// non-nil set of labeled samples is validated by the API against one rule.
// Replay uses the live engine's filters and matcher without publishing alerts.
func ReplaySigma(ctx context.Context, tenantID, ruleID, hours int, samples []SigmaReplaySample) (SigmaReplayResult, error) {
	rules, err := repositories.GetReplaySigmaRules(ctx, tenantID, ruleID, sigmaReplayMaxRules+1)
	if err != nil {
		return SigmaReplayResult{}, err
	}
	if ruleID > 0 && len(rules) == 0 {
		return SigmaReplayResult{}, ErrReplayRuleNotFound
	}
	result := SigmaReplayResult{RuleLimitHit: len(rules) > sigmaReplayMaxRules}
	if result.RuleLimitHit {
		rules = rules[:sigmaReplayMaxRules]
	}
	if len(rules) == 0 {
		result.Rules = []SigmaReplayRule{}
		return result, nil
	}

	var logs []models.Log
	if samples != nil {
		redact := os.Getenv("XCLOAK_REDACT_LOG_IDENTIFIERS") == "true"
		logs = make([]models.Log, 0, len(samples))
		for _, sample := range samples {
			logs = append(logs, normalizeDetectionLog(models.Log{LogSource: sample.Source, LogMessage: sample.Message}, redact, false))
		}
	} else {
		until := time.Now().UTC()
		logs, result.EventsSkipped, result.LogLimitHit, err = repositories.GetReplayLogs(ctx, tenantID, until.Add(-time.Duration(hours)*time.Hour), until, sigmaReplayMaxLogs)
		if err != nil {
			return SigmaReplayResult{}, err
		}
	}

	result.EventsReplayed = len(logs)
	result.Rules, result.Fixtures, err = replaySigmaEvents(ctx, rules, logs, samples)
	return result, err
}

func replaySigmaEvents(ctx context.Context, rules []models.SigmaRule, logs []models.Log, samples []SigmaReplaySample) ([]SigmaReplayRule, []SigmaReplayFixture, error) {
	results := make([]SigmaReplayRule, len(rules))
	byID := make(map[int]*SigmaReplayRule, len(rules))
	for i, rule := range rules {
		results[i] = SigmaReplayRule{ID: rule.ID, Title: rule.Title, Status: rule.Status, Enabled: rule.Enabled}
		byID[rule.ID] = &results[i]
	}
	entry := &sigmaCacheEntry{rules: rules, byProduct: buildProductIndex(rules)}
	var fixtures []SigmaReplayFixture
	if samples != nil {
		fixtures = make([]SigmaReplayFixture, len(samples))
		results[0].Outcomes = &SigmaReplayLabels{}
	}
	for i, log := range logs {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		fields := sigmaEventFields(log)
		message := strings.ToLower(log.LogMessage)
		eligible, matched := false, false
		for _, rule := range getRulesForFormat(entry, fields.Format) {
			if !sigmaCandidateEligible(rule, log.LogSource, fields) {
				continue
			}
			eligible = true
			result := byID[rule.ID]
			result.EligibleEvents++
			if matchSigmaRuleWithFields(rule, message, fields) {
				result.MatchedEvents++
				matched = true
			}
		}
		if samples != nil {
			expected := *samples[i].ExpectedMatch
			fixtures[i] = SigmaReplayFixture{EventNumber: i + 1, ExpectedMatch: expected, Eligible: eligible, Matched: matched}
			labels := results[0].Outcomes
			if expected {
				labels.ExpectedMatches++
				if !matched {
					labels.MissedMatches++
				}
			} else if matched {
				labels.UnexpectedMatches++
			}
		}
	}
	return results, fixtures, nil
}
