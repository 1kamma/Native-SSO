package pgp

import (
	"strings"
	"testing"
)

func TestGenerateEveryAlgorithmAndParseBack(t *testing.T) {
	for _, a := range Algorithms() {
		a := a
		t.Run(a.ID, func(t *testing.T) {
			if testing.Short() && strings.HasPrefix(a.ID, "rsa4096") {
				t.Skip("slow")
			}
			g, err := Generate(GenerateParams{Algorithm: a.ID, Name: "Ada Lovelace", Comment: "test", Emails: []string{"ada@example.org", "a@example.net"}, ValidDays: 30, Passphrase: "pw"})
			if err != nil {
				t.Fatal(err)
			}
			if len(g.Info.UIDs) != 2 || g.Info.Expires == nil || g.Info.Revoked || g.Info.Subkeys != 1 {
				t.Errorf("info: %+v", g.Info)
			}
			if !strings.Contains(g.Private, "PRIVATE KEY BLOCK") || strings.Contains(g.Public, "PRIVATE") {
				t.Error("armor kinds")
			}
			parsed, err := Parse(g.Public)
			if err != nil || len(parsed) != 1 || parsed[0].Fingerprint != g.Info.Fingerprint {
				t.Fatalf("parse: %v %v", parsed, err)
			}
			rev, err := Parse(g.RevocationCert)
			if err != nil || !rev[0].Revoked || rev[0].Fingerprint != g.Info.Fingerprint {
				t.Errorf("revocation certificate: %v %+v", err, rev)
			}
			if _, err = Parse(g.Private); err == nil {
				t.Error("a private key was accepted for upload")
			}
			t.Logf("%s: %s %d bits %s", a.ID, parsed[0].Algo, parsed[0].Bits, parsed[0].Fingerprint)
		})
	}
}

func TestGenerateValidation(t *testing.T) {
	for name, p := range map[string]GenerateParams{
		"unknown algo": {Algorithm: "dsa", Name: "x"}, "no identity": {Algorithm: "ed25519"},
		"injection": {Algorithm: "ed25519", Name: "a<b>"}, "validity": {Algorithm: "ed25519", Name: "x", ValidDays: -1},
	} {
		if _, err := Generate(p); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := Parse("garbage"); err == nil {
		t.Error("garbage parsed")
	}
}
