package httpserver

import (
	"strings"
	"testing"
)

// AU-5, AU-7: a decoy credential ID is never a valid signed CSRF token, and decoys look like real passkey lists.
func TestDecoyCredentialIDsAreNotSignedTokens(t *testing.T) {
	for _, name := range []string{"fifteen-chars-x", "alice", "bob@example.com"} {
		ids := decoyCredentialIDs(name)
		if len(ids) < 1 || len(ids) > 3 {
			t.Fatalf("%q: %d decoy IDs", name, len(ids))
		}
		for _, id := range ids {
			if validSignedToken(id+"."+id) || validSignedToken(id) {
				t.Fatalf("%q: decoy %q verifies as a token", name, id)
			}
		}
		again := decoyCredentialIDs(strings.ToUpper(name))
		if strings.Join(again, ",") != strings.Join(ids, ",") {
			t.Fatalf("%q: decoys are not stable", name)
		}
	}
	// the 32-byte case: the MAC of exactly 32 bytes under the old unlabelled scheme
	random := make([]byte, 32)
	if csrfMAC(random) == "" {
		t.Fatal("no MAC")
	}
}
