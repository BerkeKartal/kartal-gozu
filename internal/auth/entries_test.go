package auth

import "testing"

// A scope of the image registry has a colon of its own.
func TestUsersWithRegistryScopes(t *testing.T) {
	const token = "0123456789abcdef01"
	hash, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	users, passwords, err := ParseUsers("ci:operator@registry:team-a:" + token + "1\n" +
		"both:operator@production/team-a+registry:team-a+registry:shared-*:" + token + "2,\n" +
		"all:admin@registry:*:" + token + "3\n" +
		"ali:viewer@registry:team-b:" + hash + "\n" +
		// Clusters may be called so too.
		"old:viewer@registry:" + token + "4\n" +
		"odd:viewer@production:" + "with:colons:" + token)
	if err != nil {
		t.Fatal(err)
	}
	for tok, want := range map[string]string{
		token + "1": "operator@registry:team-a", token + "2": "operator@production/team-a+registry:team-a+registry:shared-*",
		token + "3": "admin@registry:*", token + "4": "viewer@registry/*", "with:colons:" + token: "viewer@production/*",
	} {
		u, ok := users[tok]
		if !ok || len(u.Grants) != 1 || u.Grants[0].String() != want {
			t.Errorf("%s: %+v %v, want %s", tok, u, ok, want)
		}
	}
	if got := passwords.Users(); len(got) != 1 || got[0].Grants[0].String() != "viewer@registry:team-b" {
		t.Errorf("with passwords: %+v", got)
	}
	if u := users[token+"1"]; u.RoleInProject("team-a") != Operator || u.RoleSomewhere("registry") != 0 {
		t.Errorf("what it reaches: %+v", u)
	}
}
