package ldapserver

import "testing"

// LD-6: DN values are escaped per RFC 4514 and the escaping round-trips.
func TestEscapeDNFollowsRFC4514(t *testing.T) {
	for in, want := range map[string]string{
		`#04ab`:   `\23` + `04ab`,
		` lead`:   `\20` + `lead`,
		`trail `:  `trail\20`,
		`a"b`:     `a\22b`,
		"nul\x00": `nul\00`,
		`a,b`:     `a\2cb`,
	} {
		got := escapeDN(in)
		if got != want {
			t.Errorf("escapeDN(%q) = %q, want %q", in, got, want)
		}
		if back := unescapeDN(got); back != in {
			t.Errorf("unescapeDN(%q) = %q, want %q", got, back, in)
		}
	}
}
