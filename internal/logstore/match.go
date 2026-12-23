package logstore

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// A search's text is words that must all be in a line, case aside:
//
//	timeout "connection refused"   both, the second as a phrase
//	-healthz                       not this
//	/err(or)? [0-9]+/              a regular expression (RE2)
//	status=500 user!=admin         a field of a JSON or logfmt line
//	duration>1.5 code>=400         compared as numbers
//	path~^/api/                    a field matching an expression
//
// A field of a nested JSON object is named by its path, such as
// http.status. On a line that is neither JSON nor logfmt, field=value
// looks for that text.

type condKind int

const (
	condText condKind = iota
	condRegex
	condField
)

type cond struct {
	kind  condKind
	neg   bool
	text  string // lower case
	re    *regexp.Regexp
	field string
	op    string
	value string
	num   float64
	isNum bool
}

// matcher is a parsed search text.
type matcher struct {
	conds  []cond
	fields bool // a condition reads fields
	words  bool // a condition looks for text
}

var fieldCond = regexp.MustCompile(`^([A-Za-z_@][\w.@-]*)(!=|>=|<=|=|>|<|~)(.*)$`)

// parseText reads a search text; it returns nil for an empty one.
func parseText(s string) (*matcher, error) {
	m := &matcher{}
	rs := []rune(s)
	for i := 0; i < len(rs); {
		if unicode.IsSpace(rs[i]) {
			i++
			continue
		}
		neg := false
		if rs[i] == '-' && i+1 < len(rs) && !unicode.IsSpace(rs[i+1]) {
			neg, i = true, i+1
		}
		var c cond
		switch rs[i] {
		case '"':
			text, n := quoted(rs[i:])
			i += n
			c = cond{kind: condText, text: strings.ToLower(text)}
		case '/':
			// An expression ends at a / that ends a word; without one,
			// /api/orders is a path to look for, as it is written.
			if expr, n, ok := slashed(rs[i:]); ok {
				re, err := regexp.Compile(expr)
				if err != nil {
					return nil, fmt.Errorf("the expression /%s/: %v", expr, err)
				}
				i += n
				c = cond{kind: condRegex, re: re}
				break
			}
			fallthrough
		default:
			j := i
			for j < len(rs) && !unicode.IsSpace(rs[j]) {
				if rs[j] == '"' {
					// key="a value with spaces"
					_, n := quoted(rs[j:])
					j += n
					continue
				}
				j++
			}
			tok := string(rs[i:j])
			i = j
			if f := fieldCond.FindStringSubmatch(tok); f != nil {
				value := f[3]
				if strings.HasPrefix(value, `"`) {
					value, _ = quoted([]rune(value))
				}
				c = cond{kind: condField, field: f[1], op: f[2], value: value}
				if c.op == "~" {
					re, err := regexp.Compile(value)
					if err != nil {
						return nil, fmt.Errorf("the expression of %s: %v", f[1], err)
					}
					c.re = re
				}
				if n, err := strconv.ParseFloat(value, 64); err == nil {
					c.num, c.isNum = n, true
				}
				if (c.op == ">" || c.op == "<" || c.op == ">=" || c.op == "<=") && !c.isNum {
					// Not a comparison, such as obj->call: the text itself.
					c = cond{kind: condText, text: strings.ToLower(tok)}
				}
			} else {
				c = cond{kind: condText, text: strings.ToLower(tok)}
			}
		}
		c.neg = neg
		if c.kind == condText && c.text == "" {
			continue
		}
		m.conds = append(m.conds, c)
		m.fields = m.fields || c.kind == condField
		m.words = m.words || c.kind == condText
	}
	if len(m.conds) == 0 {
		return nil, nil
	}
	return m, nil
}

// slashed reads /expression/ at the start of rs: up to a / (\/ is one
// within it) followed by a space or the end. It returns the expression and
// how many runes it took.
func slashed(rs []rune) (string, int, bool) {
	var b strings.Builder
	for j := 1; j < len(rs); j++ {
		switch {
		case rs[j] == '\\' && j+1 < len(rs) && rs[j+1] == '/':
			b.WriteRune('/')
			j++
		case rs[j] == '/' && (j+1 == len(rs) || unicode.IsSpace(rs[j+1])):
			return b.String(), j + 1, j > 1
		default:
			b.WriteRune(rs[j])
		}
	}
	return "", 0, false
}

// quoted reads a quoted string at the start of rs, and how many runes it
// took: \" is a quote in it and \\ a backslash; any other \ is itself, as in
// "C:\temp".
func quoted(rs []rune) (string, int) {
	var b strings.Builder
	i := 1
	for ; i < len(rs) && rs[i] != '"'; i++ {
		if rs[i] == '\\' && i+1 < len(rs) && (rs[i+1] == '"' || rs[i+1] == '\\') {
			i++
		}
		b.WriteRune(rs[i])
	}
	if i < len(rs) {
		i++
	}
	return b.String(), i
}

// match tells whether a line has all the conditions.
func (m *matcher) match(text string) bool {
	if m == nil {
		return true
	}
	var lower string
	if m.words {
		lower = strings.ToLower(text)
	}
	var fields map[string]any
	parsed := false
	for _, c := range m.conds {
		var ok bool
		switch c.kind {
		case condText:
			ok = strings.Contains(lower, c.text)
		case condRegex:
			ok = c.re.MatchString(text)
		case condField:
			if !parsed {
				fields, parsed = fieldsOf(text), true
			}
			ok = c.matchField(fields, text)
		}
		if ok == c.neg {
			return false
		}
	}
	return true
}

func (c cond) matchField(fields map[string]any, text string) bool {
	v, has := fields[c.field]
	if fields == nil {
		// Neither JSON nor logfmt: the pair as text.
		if c.op == "=" {
			return strings.Contains(strings.ToLower(text), strings.ToLower(c.field+"="+c.value))
		}
		return c.op == "!="
	}
	if !has {
		return c.op == "!="
	}
	s := valueText(v)
	switch c.op {
	case "=":
		return s == c.value || (c.isNum && number(v) == c.num)
	case "!=":
		return !(s == c.value || (c.isNum && number(v) == c.num))
	case "~":
		return c.re.MatchString(s)
	}
	n := number(v)
	if n != n { // NaN: not a number
		return false
	}
	switch c.op {
	case ">":
		return n > c.num
	case "<":
		return n < c.num
	case ">=":
		return n >= c.num
	case "<=":
		return n <= c.num
	}
	return false
}

func valueText(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	case nil:
		return ""
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func number(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case string:
		// "1.5s", "250ms" and plain numbers in quotes.
		if d, err := parseDurationSeconds(x); err == nil {
			return d
		}
		if n, err := strconv.ParseFloat(x, 64); err == nil {
			return n
		}
	case bool:
		if x {
			return 1
		}
		return 0
	}
	nan := 0.0
	return nan / nan
}

func parseDurationSeconds(s string) (float64, error) {
	if !strings.ContainsAny(s, "smhuµn") {
		return 0, strconv.ErrSyntax
	}
	d, err := time.ParseDuration(s)
	return d.Seconds(), err
}

// fieldsOf reads a line's fields: a JSON object's, nested ones by their
// path, or logfmt's key=value pairs; nil for a line that has neither.
func fieldsOf(text string) map[string]any {
	t := strings.TrimSpace(text)
	if strings.HasPrefix(t, "{") {
		var obj map[string]any
		if json.Unmarshal([]byte(t), &obj) == nil {
			out := map[string]any{}
			flatten("", obj, out)
			return out
		}
	}
	return logfmt(t)
}

func flatten(prefix string, obj map[string]any, out map[string]any) {
	for k, v := range obj {
		if sub, ok := v.(map[string]any); ok && len(out) < 512 {
			flatten(prefix+k+".", sub, out)
			continue
		}
		out[prefix+k] = v
	}
}

// logfmt reads key=value pairs; a line with fewer than two is no logfmt.
func logfmt(t string) map[string]any {
	out := map[string]any{}
	rs := []rune(t)
	for i := 0; i < len(rs); {
		for i < len(rs) && unicode.IsSpace(rs[i]) {
			i++
		}
		j := i
		for j < len(rs) && rs[j] != '=' && !unicode.IsSpace(rs[j]) {
			j++
		}
		if j >= len(rs) || rs[j] != '=' || j == i {
			for i < len(rs) && !unicode.IsSpace(rs[i]) {
				i++
			}
			continue
		}
		key := string(rs[i:j])
		j++
		var val string
		if j < len(rs) && rs[j] == '"' {
			v, n := quoted(rs[j:])
			val, j = v, j+n
		} else {
			k := j
			for j < len(rs) && !unicode.IsSpace(rs[j]) {
				j++
			}
			val = string(rs[k:j])
		}
		if n, err := strconv.ParseFloat(val, 64); err == nil {
			out[key] = n
		} else {
			out[key] = val
		}
		i = j
	}
	if len(out) < 2 {
		return nil
	}
	return out
}
