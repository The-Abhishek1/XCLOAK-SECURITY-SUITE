package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"xcloak-agent-desktop/config"
	"xcloak-agent-desktop/models"
)

const yaraCLITimeout = 2 * time.Minute

// remoteYaraRule mirrors the backend's YaraRule JSON shape — only the
// fields the agent needs to write a .yar file.
type remoteYaraRule struct {
	ID          int    `json:"id"`
	Name        string `json:"name"`
	RuleContent string `json:"rule_content"`
	Enabled     bool   `json:"enabled"`
}

// fetchYaraRules pulls all enabled YARA rules from the server. On any error
// (offline, route missing, etc.) it falls back to the bundled local rule
// file (agent/yara/suspicious_shell.yar) so scanning still works.
func fetchYaraRules() []remoteYaraRule {
	req, err := http.NewRequest(
		"GET",
		config.ServerURL()+"/api/yara/rules/enabled",
		nil,
	)
	if err != nil {
		return nil
	}

	req.Header.Set("Authorization", "Bearer "+LoadToken())

	resp, err := Client().Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 10*1024*1024))
	if err != nil {
		return nil
	}

	var rules []remoteYaraRule
	if err := json.Unmarshal(body, &rules); err != nil {
		return nil
	}

	return rules
}

// writeTempRuleFiles writes each remote rule to its own .yar file under a
// temp directory and returns the directory path plus the list of written
// file paths. Caller is responsible for cleanup (os.RemoveAll).
func writeTempRuleFiles(rules []remoteYaraRule) (string, []string) {
	dir, err := os.MkdirTemp("", "xcloak-yara-")
	if err != nil {
		return "", nil
	}
	_ = os.Chmod(dir, 0700)

	var paths []string

	for i, rule := range rules {
		if strings.TrimSpace(rule.RuleContent) == "" {
			continue
		}

		// Sanitize name for filesystem safety.
		safeName := strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
				return r
			}
			return '_'
		}, rule.Name)

		if safeName == "" {
			safeName = fmt.Sprintf("rule_%d", i)
		}

		path := filepath.Join(dir, fmt.Sprintf("%d_%s.yar", rule.ID, safeName))

		if err := os.WriteFile(path, []byte(rule.RuleContent), 0600); err != nil {
			continue
		}

		paths = append(paths, path)
	}

	return dir, paths
}

// defaultScanTargets are the directories scanned when no explicit path is
// given (scheduled/automatic scans) — same convention CollectFileHashes
// already uses for "where malware tends to drop on Linux" (file_hashes.go).
var defaultScanTargets = ScanTargets

// ScanWithYara scans `target` against every enabled YARA rule fetched from
// the server. If target is empty (a scheduled scan, not a one-off task
// against a specific file), it recursively scans defaultScanTargets
// instead. If the server is unreachable or has no rules configured, it
// falls back to the bundled rule at agent/yara/suspicious_shell.yar so the
// agent remains useful offline / before any rules are added via the UI.
func ScanWithYara(agentID int, target string) []models.YaraMatch {
	remoteRules := fetchYaraRules()

	var ruleFiles []string
	var cleanupDir string

	if len(remoteRules) > 0 {
		dir, paths := writeTempRuleFiles(remoteRules)
		cleanupDir = dir
		ruleFiles = paths
		if cleanupDir != "" {
			defer os.RemoveAll(cleanupDir)
		}
	}

	if len(ruleFiles) == 0 {
		// Fallback: bundled local rule.
		if _, err := os.Stat("agent/yara/suspicious_shell.yar"); err == nil {
			ruleFiles = append(ruleFiles, "agent/yara/suspicious_shell.yar")
		}
	}

	if len(ruleFiles) == 0 {
		fmt.Println("YARA: no rules available (server unreachable and no local fallback)")
		return nil
	}

	if target != "" {
		return runYara(agentID, ruleFiles, target, false)
	}

	// No path given — scheduled/automatic scan against the same
	// drop-location directories collect_file_hashes already covers.
	var allMatches []models.YaraMatch
	for _, dir := range defaultScanTargets {
		if _, err := os.Stat(dir); err != nil {
			continue
		}
		allMatches = append(allMatches, runYara(agentID, ruleFiles, dir, true)...)
	}
	return allMatches
}

// buildYaraCLIArgs builds the yara CLI invocation arguments cleanly, without
// the inverted `-z` (--min-size) flag and with a `--` option terminator so
// filenames starting with `-` cannot inject CLI flags.
func buildYaraCLIArgs(ruleFiles []string, target string, recursive bool) []string {
	args := []string{"-s", "-m", "-w"}
	if recursive {
		args = append(args, "-r")
	}
	args = append(args, "--")
	args = append(args, ruleFiles...)
	args = append(args, target)
	return args
}

// runYara invokes the yara CLI once across every rule file at once (the CLI
// accepts multiple RULES_FILE arguments) with a bounded timeout and `--`
// option terminator, falling back to the pure-Go matcher when `yara` is absent.
func runYara(agentID int, ruleFiles []string, target string, recursive bool) []models.YaraMatch {
	if isScanSkipFSPath(target) {
		return nil
	}
	if _, err := exec.LookPath("yara"); err != nil {
		// Native `yara` binary is not installed on this endpoint — fall back
		// to the built-in pure-Go YARA matcher so scanning works out of the box.
		return runYaraPureGo(agentID, ruleFiles, target, recursive)
	}

	ctx, cancel := context.WithTimeout(context.Background(), yaraCLITimeout)
	defer cancel()

	args := buildYaraCLIArgs(ruleFiles, target, recursive)
	cmd := exec.CommandContext(ctx, "yara", args...)

	// Separate stdout/stderr — CombinedOutput would interleave yara's
	// warnings (e.g. deprecated syntax notices) into the match output,
	// corrupting the line-oriented parser below.
	stdout, err := cmd.Output()
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			fmt.Printf("YARA: scan of %q timed out after %s\n", target, yaraCLITimeout)
		} else if len(stdout) == 0 {
			if exitErr, ok := err.(*exec.ExitError); ok && len(exitErr.Stderr) > 0 {
				fmt.Printf("YARA: scan of %q produced no output, stderr: %s\n", target, strings.TrimSpace(string(exitErr.Stderr)))
			}
		}
	}

	return parseYaraOutput(agentID, string(stdout))
}

type yaraParsedMatch struct {
	ruleName string
	meta     map[string]string
	filePath string
	strings  []models.YaraMatchedString
}

// parseYaraOutput parses `yara -s -m` output into structured matches.
func parseYaraOutput(agentID int, output string) []models.YaraMatch {
	var matches []models.YaraMatch
	var current *yaraParsedMatch

	flush := func() {
		if current == nil {
			return
		}
		matches = append(matches, buildYaraMatch(agentID, *current))
	}

	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}

		if strings.HasPrefix(line, "0x") {
			if current == nil {
				continue
			}
			if ms, ok := parseMatchedStringLine(line); ok {
				current.strings = append(current.strings, ms)
			}
			continue
		}

		flush()
		parsed, ok := parseHeaderLine(line)
		if !ok {
			current = nil
			continue
		}
		current = &parsed
	}
	flush()

	return matches
}

// parseHeaderLine parses "RuleName [meta] filepath" into its three parts.
func parseHeaderLine(line string) (yaraParsedMatch, bool) {
	spaceIdx := strings.Index(line, " ")
	if spaceIdx < 0 {
		return yaraParsedMatch{}, false
	}
	ruleName := line[:spaceIdx]
	rest := strings.TrimSpace(line[spaceIdx+1:])

	if !strings.HasPrefix(rest, "[") {
		return yaraParsedMatch{}, false
	}

	closeIdx := findMetaBlockEnd(rest)
	if closeIdx < 0 {
		return yaraParsedMatch{}, false
	}

	metaContent := rest[1:closeIdx]
	filePath := strings.TrimSpace(rest[closeIdx+1:])

	return yaraParsedMatch{
		ruleName: ruleName,
		meta:     parseMetaBlock(metaContent),
		filePath: filePath,
	}, true
}

// findMetaBlockEnd finds the index of the "]" that closes the leading "["
// in s, ignoring any "]" that appears inside a quoted meta string value.
func findMetaBlockEnd(s string) int {
	inQuotes := false
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '"':
			inQuotes = !inQuotes
		case ']':
			if !inQuotes {
				return i
			}
		}
	}
	return -1
}

// parseMetaBlock splits "key=\"val\",key2=val2,key3 =5" into a map, only
// splitting on commas outside quoted values.
func parseMetaBlock(s string) map[string]string {
	out := map[string]string{}
	if strings.TrimSpace(s) == "" {
		return out
	}

	var fields []string
	var buf strings.Builder
	inQuotes := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' {
			inQuotes = !inQuotes
		}
		if c == ',' && !inQuotes {
			fields = append(fields, buf.String())
			buf.Reset()
			continue
		}
		buf.WriteByte(c)
	}
	fields = append(fields, buf.String())

	for _, field := range fields {
		eqIdx := strings.Index(field, "=")
		if eqIdx < 0 {
			continue
		}
		key := strings.TrimSpace(field[:eqIdx])
		val := strings.TrimSpace(field[eqIdx+1:])
		val = strings.Trim(val, `"`)
		if key != "" {
			out[key] = val
		}
	}
	return out
}

// parseMatchedStringLine parses "0xOFFSET:$identifier: data" — data may
// itself contain colons, so only the first two are treated as delimiters.
func parseMatchedStringLine(line string) (models.YaraMatchedString, bool) {
	firstColon := strings.Index(line, ":")
	if firstColon < 0 {
		return models.YaraMatchedString{}, false
	}
	offset := line[:firstColon]
	rest := line[firstColon+1:]

	secondColon := strings.Index(rest, ":")
	if secondColon < 0 {
		return models.YaraMatchedString{}, false
	}
	identifier := rest[:secondColon]
	data := strings.TrimSpace(rest[secondColon+1:])

	return models.YaraMatchedString{
		Offset:     offset,
		Identifier: identifier,
		Data:       data,
	}, true
}

func buildYaraMatch(agentID int, p yaraParsedMatch) models.YaraMatch {
	severity := p.meta["severity"]
	if severity == "" {
		severity = "high"
	}

	description := p.meta["description"]
	if description == "" {
		description = "YARA rule matched: " + p.ruleName
	}

	matchedStringsJSON := "[]"
	if len(p.strings) > 0 {
		if b, err := json.Marshal(p.strings); err == nil {
			matchedStringsJSON = string(b)
		}
	}

	fileHash := ""
	if result, err := hashFile(p.filePath); err == nil {
		fileHash = result.SHA256Hash
	}

	return models.YaraMatch{
		AgentID:        agentID,
		RuleName:       p.ruleName,
		FilePath:       p.filePath,
		Severity:       severity,
		Description:    description,
		MatchedStrings: matchedStringsJSON,
		FileHash:       fileHash,
	}
}
