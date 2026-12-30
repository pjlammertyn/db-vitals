package security

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"html"
	"regexp"
	"strings"
)

var (
	uuidRE     = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	inputBufRE = regexp.MustCompile(`(?is)(<inputbuf[^>]*>)(.*?)(</inputbuf>)`)
	compValRE  = regexp.MustCompile(`(?i)((?:ParameterCompiledValue|ScalarString|ConstValue)=")([^"]*)(")`)
	stmtTextRE = regexp.MustCompile(`(?i)(StatementText=")([^"]*)(")`)

	pgPlanRedactKeys = map[string]bool{
		"Filter":          true,
		"Index Cond":      true,
		"Recheck Cond":    true,
		"Hash Cond":       true,
		"Join Filter":     true,
		"One-Time Filter": true,
		"Merge Cond":      true,
		"Conflict Filter": true,
		"Query":           true,
	}
)

// RedactSQL deterministically strips string, dollar-quoted, hex/binary, UUID, and numeric literals.
func RedactSQL(sql string) string {
	var out strings.Builder
	out.Grow(len(sql))
	n := len(sql)
	i := 0

	for i < n {
		ch := sql[i]

		// Line comment -- ... (redact body to prevent PII in query comments)
		if ch == '-' && i+1 < n && sql[i+1] == '-' {
			end := i + 2
			for end < n && sql[end] != '\n' {
				end++
			}
			out.WriteString("-- <redacted>")
			i = end
			continue
		}

		// Block comment /* ... */ (redact body to prevent PII in query comments)
		if ch == '/' && i+1 < n && sql[i+1] == '*' {
			end := i + 2
			for end+1 < n && !(sql[end] == '*' && sql[end+1] == '/') {
				end++
			}
			if end+1 < n {
				end += 2
			} else {
				end = n
			}
			out.WriteString("/* <redacted> */")
			i = end
			continue
		}

		// N'...' or E'...' prefixed string literals
		if (ch == 'N' || ch == 'n' || ch == 'E' || ch == 'e') && i+1 < n && sql[i+1] == '\'' {
			if i == 0 || !isIdentChar(sql[i-1]) {
				out.WriteByte(ch)
				out.WriteString("'<redacted>'")
				i = skipSingleQuoted(sql, i+2, ch == 'E' || ch == 'e')
				continue
			}
		}

		// Single-quoted string literal '...'
		if ch == '\'' {
			out.WriteString("'<redacted>'")
			i = skipSingleQuoted(sql, i+1, false)
			continue
		}

		// PostgreSQL dollar-quoted string $tag$...$tag$
		if ch == '$' {
			if tag, ok := matchDollarTag(sql[i:]); ok {
				closeIdx := strings.Index(sql[i+len(tag):], tag)
				if closeIdx >= 0 {
					out.WriteString(tag)
					out.WriteString("<redacted>")
					out.WriteString(tag)
					i += len(tag) + closeIdx + len(tag)
					continue
				}
			}
		}

		// Hex literal 0x...
		if ch == '0' && i+1 < n && (sql[i+1] == 'x' || sql[i+1] == 'X') && (i == 0 || !isIdentChar(sql[i-1])) {
			j := i + 2
			for j < n && isHexChar(sql[j]) {
				j++
			}
			out.WriteString("0x<redacted>")
			i = j
			continue
		}

		// Numeric literal (int, float, scientific) not attached to an identifier.
		if isDigit(ch) && (i == 0 || !isIdentChar(sql[i-1])) {
			j := i
			for j < n && isDigit(sql[j]) {
				j++
			}
			if j < n && sql[j] == '.' {
				j++
				for j < n && isDigit(sql[j]) {
					j++
				}
			}
			if j < n && (sql[j] == 'e' || sql[j] == 'E') {
				k := j + 1
				if k < n && (sql[k] == '+' || sql[k] == '-') {
					k++
				}
				if k < n && isDigit(sql[k]) {
					j = k
					for j < n && isDigit(sql[j]) {
						j++
					}
				}
			}
			out.WriteString("?")
			i = j
			continue
		}

		out.WriteByte(ch)
		i++
	}

	return uuidRE.ReplaceAllString(out.String(), "<redacted:uuid>")
}

func skipSingleQuoted(sql string, i int, allowBackslash bool) int {
	n := len(sql)
	for i < n {
		if allowBackslash && sql[i] == '\\' && i+1 < n {
			i += 2
			continue
		}
		if sql[i] == '\'' {
			if i+1 < n && sql[i+1] == '\'' {
				i += 2
				continue
			}
			return i + 1
		}
		i++
	}
	return n
}

func matchDollarTag(s string) (string, bool) {
	if len(s) < 2 || s[0] != '$' {
		return "", false
	}
	if s[1] == '$' {
		return "$$", true
	}
	if !isAlpha(s[1]) && s[1] != '_' {
		return "", false
	}
	for i := 2; i < len(s) && i < 64; i++ {
		if s[i] == '$' {
			return s[:i+1], true
		}
		if !isIdentChar(s[i]) {
			return "", false
		}
	}
	return "", false
}

func isDigit(b byte) bool     { return b >= '0' && b <= '9' }
func isAlpha(b byte) bool     { return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') }
func isIdentChar(b byte) bool { return isAlpha(b) || isDigit(b) || b == '_' }
func isHexChar(b byte) bool {
	return isDigit(b) || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

// NormalizeAndHashSQL computes a stable SHA-256 hex hash of normalized whitespace-collapsed SQL.
func NormalizeAndHashSQL(sql string) string {
	norm := strings.Join(strings.Fields(strings.ToLower(RedactSQL(sql))), " ")
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:])
}

// CompiledParam describes a compiled execution plan parameter.
type CompiledParam struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

// RedactParamsJSON replaces compiled parameter values with typed placeholders.
func RedactParamsJSON(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return "[]"
	}
	var params []CompiledParam
	if err := json.Unmarshal([]byte(raw), &params); err != nil {
		return "[]"
	}
	for i := range params {
		typ := strings.TrimSpace(params[i].Type)
		if typ == "" {
			typ = "value"
		}
		params[i].Value = "<redacted:" + strings.ToLower(typ) + ">"
	}
	b, err := json.Marshal(params)
	if err != nil {
		return "[]"
	}
	return string(b)
}

// RedactPlanPayload strips compiled parameter values and embedded literals from XML or JSON plans.
func RedactPlanPayload(raw string) string {
	if raw == "" {
		return ""
	}
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, "{") {
		var parsed any
		if err := json.Unmarshal([]byte(raw), &parsed); err == nil {
			redactPGPlanValue(parsed)
			if b, err := json.Marshal(parsed); err == nil {
				return string(b)
			}
		}
	}
	out := compValRE.ReplaceAllString(raw, `${1}<redacted>${3}`)
	out = stmtTextRE.ReplaceAllStringFunc(out, func(match string) string {
		parts := stmtTextRE.FindStringSubmatch(match)
		if len(parts) != 4 {
			return match
		}
		unescaped := html.UnescapeString(parts[2])
		return parts[1] + html.EscapeString(RedactSQL(unescaped)) + parts[3]
	})
	return out
}

func redactPGPlanValue(v any) {
	switch node := v.(type) {
	case map[string]any:
		for k, val := range node {
			if pgPlanRedactKeys[k] {
				if s, ok := val.(string); ok {
					node[k] = RedactSQL(s)
					continue
				}
			}
			redactPGPlanValue(val)
		}
	case []any:
		for _, elem := range node {
			redactPGPlanValue(elem)
		}
	}
}

// RedactDeadlockPayload strips SQL literals from XML <inputbuf> elements and JSON buffers.
func RedactDeadlockPayload(raw string) string {
	if raw == "" {
		return ""
	}
	return inputBufRE.ReplaceAllStringFunc(raw, func(match string) string {
		parts := inputBufRE.FindStringSubmatch(match)
		if len(parts) != 4 {
			return match
		}
		return parts[1] + RedactSQL(parts[2]) + parts[3]
	})
}
