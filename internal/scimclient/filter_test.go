package scimclient

import "testing"

// LD-7: filter values are escaped per RFC 7644, not with Go quoting.
func TestFilterQuoting(t *testing.T) {
	if got, want := scimFilterQuote(`a"b\c`), `"a\"b\\c"`; got != want {
		t.Errorf("got %s want %s", got, want)
	}
}
