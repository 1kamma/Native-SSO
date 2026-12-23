package password

import "testing"

func TestHashAndVerify(t *testing.T) {
	hash, err := Hash("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(hash, "correct horse battery staple") {
		t.Fatal("valid password rejected")
	}
	if Verify(hash, "wrong password") {
		t.Fatal("invalid password accepted")
	}
}

func TestPasswordCodepoints(t *testing.T) {
	for _, v := range []string{"12345678901", "סיסמהארוכה", "😀😀😀😀", string([]byte{255}) + "123456789012"} {
		if _, err := Hash(v); err == nil {
			t.Fatal("accepted invalid or short password")
		}
	}
	if _, err := Hash("אבגדהוזחטיכל"); err != nil {
		t.Fatal(err)
	}
}
