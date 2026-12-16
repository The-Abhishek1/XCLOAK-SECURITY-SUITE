package services

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

var ErrInvalidLogQuery = errors.New("invalid log query")

type logQueryToken struct {
	kind, field, value string
}

// compileLogQuery implements AND, OR, NOT, parentheses, quoted terms and
// '*' wildcards. A typed field is a case-insensitive full-value match.
func compileLogQuery(query string, args []any) (string, []any, error) {
	return compileLogQueryForRole(query, args, false)
}

func compileLogQueryForRole(query string, args []any, viewer bool) (string, []any, error) {
	tokens, err := tokenizeLogQuery(query)
	if err != nil {
		return "", args, err
	}
	if len(tokens) > 0 && tokens[len(tokens)-1].kind == "pipeline" {
		tokens = tokens[:len(tokens)-1]
	}
	if len(tokens) == 0 {
		return "", args, nil
	}
	p := logQueryParser{tokens: tokens, args: args, viewer: viewer}
	sql, err := p.disjunction()
	if err != nil {
		return "", nil, err
	}
	if len(p.tokens) != 0 {
		return "", nil, ErrInvalidLogQuery
	}
	return sql, p.args, nil
}

func ValidateLogQuery(query string) error {
	_, _, err := compileLogQuery(query, nil)
	return err
}

func ValidateViewerLogQuery(query string) error {
	_, _, err := compileLogQueryForRole(query, nil, true)
	return err
}

// ValidateSharedLogQuery accepts explicit, viewer-visible fields. Bare terms
// are ambiguous because they search messages for analysts and sources for viewers.
func ValidateSharedLogQuery(query string) error {
	tokens, err := tokenizeLogQuery(query)
	if err != nil {
		return err
	}
	for _, token := range tokens {
		if token.kind == "pipeline" {
			return fmt.Errorf("%w: remove page pipelines before sharing with viewers", ErrInvalidLogQuery)
		}
		if token.kind == "term" && token.field == "" {
			return fmt.Errorf("%w: use explicit fields such as log_source or severity when sharing with viewers", ErrInvalidLogQuery)
		}
	}
	return ValidateViewerLogQuery(query)
}

func tokenizeLogQuery(input string) ([]logQueryToken, error) {
	if len(input) > 4096 || strings.IndexByte(input, 0) >= 0 {
		return nil, ErrInvalidLogQuery
	}
	var tokens []logQueryToken
	for input = strings.TrimLeft(input, " \r\n\t"); input != ""; input = strings.TrimLeft(input, " \r\n\t") {
		if len(tokens) >= 128 {
			return nil, ErrInvalidLogQuery
		}
		switch input[0] {
		case '|':
			// Pipelines are applied to the current result page by the browser.
			return append(tokens, logQueryToken{kind: "pipeline"}), nil
		case '(', ')', '-':
			tokens = append(tokens, logQueryToken{kind: input[:1]})
			input = input[1:]
			continue
		}
		field := ""
		end := strings.IndexAny(input, " :\t\r\n()|\"")
		if end > 0 && input[end] == ':' {
			field = input[:end]
			if !validLogFieldName(field) {
				return nil, ErrInvalidLogQuery
			}
			input = input[end+1:]
		}
		var value string
		var quoted bool
		if strings.HasPrefix(input, "\"") {
			quoted = true
			var b strings.Builder
			var closed bool
			for i := 1; i < len(input); i++ {
				if input[i] == '"' {
					input, closed = input[i+1:], true
					break
				}
				if input[i] == '\\' && i+1 < len(input) && (input[i+1] == '\\' || input[i+1] == '"') {
					i++
				}
				b.WriteByte(input[i])
			}
			if !closed {
				return nil, ErrInvalidLogQuery
			}
			value = b.String()
		} else {
			end = strings.IndexAny(input, " \r\n\t()|\"")
			if end < 0 {
				end = len(input)
			}
			value, input = input[:end], input[end:]
		}
		if value == "" {
			return nil, ErrInvalidLogQuery
		}
		kind := "term"
		if field == "" && !quoted {
			switch strings.ToUpper(value) {
			case "AND", "OR", "NOT":
				kind = strings.ToUpper(value)
			}
		}
		tokens = append(tokens, logQueryToken{kind: kind, field: field, value: value})
	}
	return tokens, nil
}

func validLogFieldName(field string) bool {
	if len(field) > 60 {
		return false
	}
	for _, r := range field {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

type logQueryParser struct {
	tokens []logQueryToken
	args   []any
	viewer bool
}

func (p *logQueryParser) accept(kind string) bool {
	if len(p.tokens) == 0 || p.tokens[0].kind != kind {
		return false
	}
	p.tokens = p.tokens[1:]
	return true
}

func (p *logQueryParser) disjunction() (string, error) {
	group, err := p.conjunction()
	for err == nil && p.accept("OR") {
		var next string
		next, err = p.conjunction()
		group = "(" + group + " OR " + next + ")"
	}
	return group, err
}

func (p *logQueryParser) conjunction() (string, error) {
	group, err := p.unary()
	for err == nil && len(p.tokens) > 0 && p.tokens[0].kind != ")" && p.tokens[0].kind != "OR" {
		p.accept("AND")
		var next string
		next, err = p.unary()
		group = "(" + group + " AND " + next + ")"
	}
	return group, err
}

func (p *logQueryParser) unary() (string, error) {
	switch {
	case p.accept("NOT") || p.accept("-"):
		part, err := p.unary()
		return "NOT (" + part + ")", err
	case p.accept("("):
		part, err := p.disjunction()
		if err != nil {
			return "", err
		}
		if !p.accept(")") {
			return "", ErrInvalidLogQuery
		}
		return part, nil
	case len(p.tokens) == 0 || p.tokens[0].kind != "term":
		return "", ErrInvalidLogQuery
	}
	t := p.tokens[0]
	p.tokens = p.tokens[1:]
	expr := "l.log_message"
	switch t.field {
	case "":
		if p.viewer {
			expr = "l.log_source"
		}
	case "log_message":
		if p.viewer {
			return "", fmt.Errorf("%w: viewers can search log sources and permitted event fields", ErrInvalidLogQuery)
		}
	case "log_source":
		expr = "l.log_source"
	case "collected_at":
		expr = "l.collected_at::text"
	default:
		if p.viewer && !slices.Contains(viewerLogFields, t.field) {
			return "", fmt.Errorf("%w: field %q is restricted for viewer accounts", ErrInvalidLogQuery, t.field)
		}
		p.args = append(p.args, t.field)
		field := fmt.Sprintf("$%d::text", len(p.args))
		expr = fmt.Sprintf("(l.parsed_fields ->> %s)", field)
		if p.viewer {
			expr = viewerFieldExpression(field)
		}
	}
	pattern := strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`, "*", "%").Replace(t.value)
	if t.field == "" {
		pattern = "%" + pattern + "%"
	}
	p.args = append(p.args, pattern)
	return fmt.Sprintf("COALESCE(%s ILIKE $%d ESCAPE chr(92), false)", expr, len(p.args)), nil
}

func literalLogSearchPattern(value string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(value) + "%"
}

// field is a positional SQL parameter or a fixed field name from the caller.
func viewerFieldExpression(field string) string {
	return fmt.Sprintf("(CASE WHEN jsonb_typeof(l.parsed_fields -> %[1]s) IN ('string', 'number', 'boolean') THEN l.parsed_fields ->> %[1]s END)", field)
}
