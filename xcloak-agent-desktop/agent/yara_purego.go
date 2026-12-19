package agent

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"xcloak-agent-desktop/models"
)

type pureYaraString struct {
	ID     string
	Needle []byte
	NoCase bool
}

type pureYaraRule struct {
	Name      string
	Meta      map[string]string
	Strings   []pureYaraString
	Condition string
}

var (
	reRuleHeader = regexp.MustCompile(`(?m)^\s*(?:private\s+|global\s+)?rule\s+([A-Za-z_][A-Za-z0-9_]*)[^{]*\{`)
	reMetaKV     = regexp.MustCompile(`^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"((?:[^"\\]|\\.)*)"`)
	reHexString  = regexp.MustCompile(`^\s*(\$[A-Za-z0-9_]*)\s*=\s*\{\s*([0-9A-Fa-f\s]+)\s*\}`)
	reNOfThem    = regexp.MustCompile(`^(\d+)\s+of\s+them$`)
)

// parsePureYaraFile parses standard YARA rules (meta, text/hex strings, and
// common conditions) into lightweight pure-Go matchers so YARA scanning works
// even on endpoints without the native `yara` CLI package installed.
func parsePureYaraFile(content string) []pureYaraRule {
	var rules []pureYaraRule
	locs := reRuleHeader.FindAllStringSubmatchIndex(content, -1)
	for i, loc := range locs {
		name := content[loc[2]:loc[3]]
		bodyStart := loc[1]
		bodyEnd := len(content)
		if i+1 < len(locs) {
			bodyEnd = locs[i+1][0]
		}
		// Trim to the matching closing brace before the next rule.
		block := content[bodyStart:bodyEnd]
		if lastBrace := strings.LastIndex(block, "}"); lastBrace >= 0 {
			block = block[:lastBrace]
		}
		r := parsePureYaraRuleBlock(name, block)
		if len(r.Strings) > 0 {
			rules = append(rules, r)
		}
	}
	return rules
}

func parsePureYaraRuleBlock(name, block string) pureYaraRule {
	r := pureYaraRule{
		Name: name,
		Meta: make(map[string]string),
	}
	section := ""
	var condLines []string
	for _, rawLine := range strings.Split(block, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		switch strings.ToLower(line) {
		case "meta:":
			section = "meta"
			continue
		case "strings:":
			section = "strings"
			continue
		case "condition:":
			section = "condition"
			continue
		}
		switch section {
		case "meta":
			if m := reMetaKV.FindStringSubmatch(line); len(m) == 3 {
				r.Meta[m[1]] = unescapeYaraQuoted(m[2])
			}
		case "strings":
			if s, ok := parsePureYaraStringLine(line); ok {
				r.Strings = append(r.Strings, s)
			}
		case "condition":
			condLines = append(condLines, line)
		}
	}
	r.Condition = strings.TrimSpace(strings.Join(condLines, " "))
	return r
}

func parsePureYaraStringLine(line string) (pureYaraString, bool) {
	if m := reHexString.FindStringSubmatch(line); len(m) == 3 {
		clean := strings.ReplaceAll(strings.ReplaceAll(m[2], " ", ""), "\t", "")
		if b, err := hex.DecodeString(clean); err == nil && len(b) > 0 {
			return pureYaraString{ID: m[1], Needle: b}, true
		}
		return pureYaraString{}, false
	}
	eq := strings.Index(line, "=")
	if eq < 0 {
		return pureYaraString{}, false
	}
	id := strings.TrimSpace(line[:eq])
	if !strings.HasPrefix(id, "$") {
		return pureYaraString{}, false
	}
	rest := strings.TrimSpace(line[eq+1:])
	if !strings.HasPrefix(rest, `"`) {
		return pureYaraString{}, false
	}
	// Scan to unescaped closing quote.
	var sb strings.Builder
	escaped := false
	endQuote := -1
	for i := 1; i < len(rest); i++ {
		ch := rest[i]
		if escaped {
			switch ch {
			case 'n':
				sb.WriteByte('\n')
			case 'r':
				sb.WriteByte('\r')
			case 't':
				sb.WriteByte('\t')
			case '\\', '"':
				sb.WriteByte(ch)
			default:
				sb.WriteByte('\\')
				sb.WriteByte(ch)
			}
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if ch == '"' {
			endQuote = i
			break
		}
		sb.WriteByte(ch)
	}
	if endQuote < 0 || sb.Len() == 0 {
		return pureYaraString{}, false
	}
	mods := strings.ToLower(rest[endQuote+1:])
	needle := []byte(sb.String())
	nocase := strings.Contains(mods, "nocase")
	if nocase {
		needle = bytes.ToLower(needle)
	}
	return pureYaraString{
		ID:     id,
		Needle: needle,
		NoCase: nocase,
	}, true
}

func unescapeYaraQuoted(s string) string {
	s = strings.ReplaceAll(s, `\"`, `"`)
	s = strings.ReplaceAll(s, `\\`, `\`)
	return s
}

func evalPureYaraRule(r pureYaraRule, data, lower []byte) ([]models.YaraMatchedString, bool) {
	matchedByID := make(map[string]bool, len(r.Strings))
	var hits []models.YaraMatchedString
	for _, s := range r.Strings {
		hay := data
		if s.NoCase {
			hay = lower
		}
		idx := bytes.Index(hay, s.Needle)
		if idx >= 0 {
			matchedByID[s.ID] = true
			end := idx + len(s.Needle)
			if end > len(data) {
				end = len(data)
			}
			snippet := string(data[idx:end])
			if len(snippet) > 120 {
				snippet = snippet[:120] + "…"
			}
			hits = append(hits, models.YaraMatchedString{
				Offset:     fmt.Sprintf("0x%x", idx),
				Identifier: s.ID,
				Data:       snippet,
			})
		}
	}
	if len(hits) == 0 {
		return nil, false
	}

	cond := strings.TrimSpace(strings.ToLower(r.Condition))
	switch {
	case cond == "" || cond == "any of them":
		return hits, len(hits) > 0
	case cond == "all of them":
		return hits, len(matchedByID) == len(r.Strings)
	case reNOfThem.MatchString(cond):
		m := reNOfThem.FindStringSubmatch(cond)
		n, _ := strconv.Atoi(m[1])
		return hits, len(matchedByID) >= n
	case strings.Contains(cond, " and "):
		parts := strings.Split(cond, " and ")
		for _, p := range parts {
			if !matchedByID[strings.TrimSpace(p)] {
				return nil, false
			}
		}
		return hits, true
	case strings.Contains(cond, " or "):
		parts := strings.Split(cond, " or ")
		for _, p := range parts {
			if matchedByID[strings.TrimSpace(p)] {
				return hits, true
			}
		}
		return nil, false
	case strings.HasPrefix(cond, "$"):
		// Case-insensitive lookup against string IDs.
		for id := range matchedByID {
			if strings.ToLower(id) == cond {
				return hits, true
			}
		}
		return nil, false
	default:
		// Fallback for complex expressions when at least one signature matched.
		return hits, len(hits) > 0
	}
}

func runYaraPureGo(agentID int, ruleFiles []string, target string, recursive bool) []models.YaraMatch {
	var rules []pureYaraRule
	for _, rf := range ruleFiles {
		b, err := os.ReadFile(rf)
		if err != nil {
			continue
		}
		rules = append(rules, parsePureYaraFile(string(b))...)
	}
	if len(rules) == 0 {
		return nil
	}

	var files []string
	info, err := os.Stat(target)
	if err != nil {
		return nil
	}
	if !info.IsDir() {
		files = append(files, target)
	} else if recursive {
		_ = filepath.WalkDir(target, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil || d == nil {
				return nil
			}
			if d.IsDir() {
				return nil
			}
			if fi, statErr := d.Info(); statErr == nil && fi.Mode().IsRegular() && fi.Size() > 0 && fi.Size() <= int64(MaxFileSize) {
				files = append(files, p)
			}
			return nil
		})
	} else {
		entries, _ := os.ReadDir(target)
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			if fi, statErr := e.Info(); statErr == nil && fi.Mode().IsRegular() && fi.Size() > 0 && fi.Size() <= int64(MaxFileSize) {
				files = append(files, filepath.Join(target, e.Name()))
			}
		}
	}

	var matches []models.YaraMatch
	for _, path := range files {
		data, readErr := os.ReadFile(path)
		if readErr != nil || len(data) == 0 || len(data) > MaxFileSize {
			continue
		}
		lower := bytes.ToLower(data)
		for _, r := range rules {
			if hits, ok := evalPureYaraRule(r, data, lower); ok {
				matches = append(matches, buildYaraMatch(agentID, yaraParsedMatch{
					ruleName: r.Name,
					meta:     r.Meta,
					filePath: path,
					strings:  hits,
				}))
			}
		}
	}
	return matches
}
