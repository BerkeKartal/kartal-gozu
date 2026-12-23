package pg

import (
	"regexp"
	"strings"
)

// MaskSQL leaves the values out of a statement: strings, numbers and what
// comments say. A statement cut short within a string loses its end.
func MaskSQL(sql string) string {
	var b strings.Builder
	word := func(c byte) bool {
		return c == '_' || c == '$' || c >= 0x80 || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
	}
	for i := 0; i < len(sql); {
		c := sql[i]
		switch {
		case c == '\'':
			// \ escapes in E'...' alone, where the E is a word of its own:
			// like'a\' ends at its second quote.
			escaped := i > 0 && (sql[i-1] == 'E' || sql[i-1] == 'e') && (i == 1 || !word(sql[i-2]))
			for i++; i < len(sql); i++ {
				if escaped && sql[i] == '\\' {
					i++
				} else if sql[i] == '\'' {
					if i+1 < len(sql) && sql[i+1] == '\'' {
						i++
						continue
					}
					break
				}
			}
			i++
			b.WriteString("'?'")
		case c == '$':
			// $1 is a parameter; $tag$...$tag$ a string.
			j := i + 1
			for j < len(sql) && word(sql[j]) && sql[j] != '$' {
				j++
			}
			if j < len(sql) && sql[j] == '$' && (j == i+1 || sql[i+1] < '0' || sql[i+1] > '9') {
				tag := sql[i : j+1]
				if k := strings.Index(sql[j+1:], tag); k >= 0 {
					i = j + 1 + k + len(tag)
				} else {
					i = len(sql)
				}
				b.WriteString("'?'")
				continue
			}
			b.WriteString(sql[i:j])
			i = j
		case strings.HasPrefix(sql[i:], "--"):
			if k := strings.IndexByte(sql[i:], '\n'); k >= 0 {
				i += k
			} else {
				i = len(sql)
			}
		case strings.HasPrefix(sql[i:], "/*"):
			i += CommentLength(sql[i:])
		case c == '"':
			j := strings.IndexByte(sql[i+1:], '"')
			if j < 0 {
				j = len(sql) - i - 2
			}
			b.WriteString(sql[i : i+j+2])
			i += j + 2
		case c >= '0' && c <= '9':
			for i < len(sql) && (word(sql[i]) || sql[i] == '.') {
				i++
			}
			b.WriteByte('?')
		case word(c):
			j := i
			for j < len(sql) && word(sql[j]) {
				j++
			}
			b.WriteString(sql[i:j])
			i = j
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String()
}

// CommentLength is how long the /* comment */ is that a statement starts
// with: comments nest in PostgreSQL. One that does not end is all of it.
func CommentLength(sql string) int {
	depth, i := 1, 2
	for depth > 0 && i < len(sql) {
		switch {
		case strings.HasPrefix(sql[i:], "/*"):
			depth, i = depth+1, i+2
		case strings.HasPrefix(sql[i:], "*/"):
			depth, i = depth-1, i+2
		default:
			i++
		}
	}
	return i
}

// secretive are the words of statements that may hold a password or a key.
var secretive = regexp.MustCompile(`(?i)passw|secret|credential|token|crypt|api_?key|access_?key|identified`)

// MaskSecrets leaves the values out of a statement that may hold a password
// or a key: PostgreSQL shows CREATE ROLE ... PASSWORD '...' as it was typed
// to whoever may see statements, and keeps it in pg_stat_statements.
func MaskSecrets(sql string) string {
	if secretive.MatchString(sql) {
		return MaskSQL(sql)
	}
	return sql
}
