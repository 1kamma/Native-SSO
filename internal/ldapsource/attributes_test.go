package ldapsource

import (
	"encoding/binary"
	"strings"
	"testing"
)

func TestParseAttributeList(t *testing.T) {
	got, err := ParseAttributeList("givenName, sn\ntitle department GIVENNAME 2.5.4.20")
	if err != nil || strings.Join(got, " ") != "givenName sn title department 2.5.4.20" {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"dn", "given name;x=1", "a=b", "-x", "mail)(uid=*"} {
		if _, err := ParseAttributeList(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if got, err := ParseAttributeList(strings.Repeat("x X ", MaxImportAttributes)); err != nil || len(got) != 1 {
		t.Errorf("duplicates counted: %v %v", got, err)
	}
	many := make([]string, MaxImportAttributes+1)
	for i := range many {
		many[i] = "attr" + strings.Repeat("x", i+1)
	}
	if _, err := ParseAttributeList(strings.Join(many, " ")); err == nil {
		t.Error("too many attributes accepted")
	}
}

func TestActiveDirectoryBinaryValues(t *testing.T) {
	guid := []byte{0x6e, 0x1b, 0x9b, 0x4f, 0x2a, 0x1c, 0x3d, 0x4e, 0x8f, 0x9a, 1, 2, 3, 4, 5, 6}
	if got := formatGUID(guid); got != "4f9b1b6e-1c2a-4e3d-8f9a-010203040506" {
		t.Errorf("GUID %s", got)
	}
	sid := []byte{1, 5, 0, 0, 0, 0, 0, 5}
	for _, sub := range []uint32{21, 1004336348, 1177238915, 682003330, 512} {
		sid = binary.LittleEndian.AppendUint32(sid, sub)
	}
	if got := formatSID(sid); got != "S-1-5-21-1004336348-1177238915-682003330-512" {
		t.Errorf("SID %s", got)
	}
}

// Fetch copies the configured attributes, all values, as text.
func TestFetchImportsAttributes(t *testing.T) {
	server, source := directory(t, nil)
	guid := string([]byte{0x6e, 0x1b, 0x9b, 0x4f, 0x2a, 0x1c, 0x3d, 0x4e, 0x8f, 0x9a, 1, 2, 3, 4, 5, 6})
	server.Add("uid=bob,ou=users,dc=example,dc=com", map[string][]string{
		"objectClass": {"inetOrgPerson"}, "uid": {"bob"}, "cn": {"Bob Builder"}, "mail": {"bob@example.com"},
		"givenName": {"Bob"}, "telephoneNumber": {"+972-2-1111111", "+972-2-2222222"}, "objectGUID": {guid},
		"jpegPhoto": {strings.Repeat("\xff", 9000)}, "carLicense": {"\xff\xfe"},
	}, false)
	source.ImportAttributes = []string{"givenName", "telephoneNumber", "objectGUID", "jpegPhoto", "carLicense", "department"}
	snapshot, err := Fetch(source)
	if err != nil {
		t.Fatal(err)
	}
	var bob map[string][]string
	for _, u := range snapshot.Users {
		if u.Username == "bob" {
			bob = u.Attributes
		}
	}
	if bob == nil {
		t.Fatal("bob not fetched")
	}
	want := map[string]string{"givenName": "Bob", "telephoneNumber": "+972-2-1111111|+972-2-2222222", "objectGUID": "4f9b1b6e-1c2a-4e3d-8f9a-010203040506", "carLicense": "//4="}
	for name, value := range want {
		if got := strings.Join(bob[name], "|"); got != value {
			t.Errorf("%s = %q, want %q", name, got, value)
		}
	}
	if _, ok := bob["jpegPhoto"]; ok {
		t.Error("an oversized value was imported")
	}
	if _, ok := bob["department"]; ok {
		t.Error("an absent attribute was recorded")
	}
}
