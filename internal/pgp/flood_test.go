package pgp

import (
	"bytes"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
)

// CR-9: third-party certifications are dropped on import, so a flooded copy cannot look "richer".
func TestParseStripsThirdPartyCertifications(t *testing.T) {
	g, err := Generate(GenerateParams{Algorithm: Algorithms()[0].ID, Name: "Victim", Emails: []string{"v@example.org"}, ValidDays: 30, Passphrase: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	ring, err := openpgp.ReadArmoredKeyRing(strings.NewReader(g.Public))
	if err != nil {
		t.Fatal(err)
	}
	victim := ring[0]
	certifier, err := openpgp.NewEntity("Mallory", "", "m@example.net", nil)
	if err != nil {
		t.Fatal(err)
	}
	for name := range victim.Identities {
		for i := 0; i < 40; i++ {
			if err = victim.SignIdentity(name, certifier, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	var buf bytes.Buffer
	w, _ := armor.Encode(&buf, openpgp.PublicKeyType, nil)
	if err = victim.Serialize(w); err != nil {
		t.Fatal(err)
	}
	w.Close()
	flooded, err := Parse(buf.String())
	if err != nil {
		t.Fatal(err)
	}
	if flooded[0].Signatures > g.Info.Signatures {
		t.Errorf("third-party certifications kept: %d > %d", flooded[0].Signatures, g.Info.Signatures)
	}
}
