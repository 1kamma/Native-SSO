package store

import "testing"

// L-8: one canonical form for usernames that arrive from outside.
func TestNormalizeUsername(t *testing.T) {
	good := map[string]string{"bob": "bob", "  bob ": "bob", "Zoe": "Zoe", "e\u0301": "\u00e9"} // NFC
	for in, want := range good {
		if got, err := NormalizeUsername(in); err != nil || got != want {
			t.Errorf("%q -> %q, %v (want %q)", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "   ", "bob\u200b", "bo\x00b", "bob\u202e", "a\nb", "bob\ufeff", string(make([]rune, 300))} {
		if got, err := NormalizeUsername(bad); err == nil {
			t.Errorf("%q was accepted as %q", bad, got)
		}
	}
	long := make([]rune, MaxUsernameLength+1)
	for i := range long {
		long[i] = 'a'
	}
	if _, err := NormalizeUsername(string(long)); err == nil {
		t.Error("an over-long name was accepted")
	}
}
