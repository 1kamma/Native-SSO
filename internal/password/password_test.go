package password

import "testing"

func TestHashAndVerify(t *testing.T) {
	hash, err := Hash("correct horse battery staple")
	if err != nil { t.Fatal(err) }
	if !Verify(hash, "correct horse battery staple") { t.Fatal("valid password rejected") }
	if Verify(hash, "wrong password") { t.Fatal("invalid password accepted") }
}
