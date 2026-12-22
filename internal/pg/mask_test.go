package pg

import "testing"

func TestMaskSQL(t *testing.T) {
	for sql, want := range map[string]string{
		"select 1": "select ?",
		"SELECT a1, \"b 2\" FROM t_3 WHERE x=1.5e3": "SELECT a1, \"b 2\" FROM t_3 WHERE x=?",
		"where a = 'it''s' and b = 'x'":             "where a = '?' and b = '?'",
		`where a = E'it\'s me' and b`:               `where a = E'?' and b`,
		"where a = 'cut sho":                        "where a = '?'",
		"where a = $1 and b = $$x'y$$ and c":        "where a = $1 and b = '?' and c",
		"where a = $tag$ x $$ y $tag$ and c":        "where a = '?' and c",
		"where a = $tag$ cut":                       "where a = '?'",
		"select /* ayse */ a -- mehmet\nfrom t":     "select  a \nfrom t",
		"select a -- mehmet":                        "select a ",
		"select a /* cut":                           "select a ",
		"select \"cut":                              "select \"cut",
		"select 'ü', ş from çay":                    "select '?', ş from çay",
		"":                                          "",
		"'":                                         "'?'",
		"$":                                         "$",
		"\"":                                        "\"",
	} {
		if got := MaskSQL(sql); got != want {
			t.Errorf("%q: %q, want %q", sql, got, want)
		}
	}
}

func FuzzMaskSQL(f *testing.F) {
	f.Add("select 'a', $1, $$b$$, \"c\", 4 -- x")
	f.Fuzz(func(t *testing.T, sql string) { MaskSQL(sql) })
}

func TestMaskSecrets(t *testing.T) {
	for sql, want := range map[string]string{
		"create role kartal login PASSWORD 'hunter" + "2'":                    "create role kartal login PASSWORD '?'",
		"alter user x with encrypted password 'cut sho":                       "alter user x with encrypted password '?'",
		"create subscription s connection 'host=a password=b' publication p":  "create subscription s connection '?' publication p",
		"create user mapping for x server y options (user 'a', password 'b')": "create user mapping for x server y options (user '?', password '?')",
		"select pgp_sym_encrypt('a', 'the key')":                              "select pgp_sym_encrypt('?', '?')",
		"select aws_commons.create_aws_credentials('AK', 'SK', '')":           "select aws_commons.create_aws_credentials('?', '?', '?')",
		"UPDATE stock SET reserved = 1 WHERE sku = 'KG-1042'":                 "UPDATE stock SET reserved = 1 WHERE sku = 'KG-1042'",
		"select name from users where password_hash = 'abc'":                  "select name from users where password_hash = '?'",
	} {
		if got := MaskSecrets(sql); got != want {
			t.Errorf("%q: %q, want %q", sql, got, want)
		}
	}
}
