package ldapsource

import (
	"testing"

	"nativesso/internal/domain"
	"nativesso/internal/testldap"
)

func TestIdentityAttributeDefaultsByDirectoryKind(t *testing.T) {
	for name, tc := range map[string]struct {
		source domain.LDAPSource
		want   string
	}{
		"Active Directory":      {domain.LDAPSource{UsernameAttr: "sAMAccountName"}, "objectGUID"},
		"AD, case of the name":  {domain.LDAPSource{UsernameAttr: "samaccountname"}, "objectGUID"},
		"OpenLDAP":              {domain.LDAPSource{UsernameAttr: "uid"}, "entryUUID"},
		"chosen explicitly":     {domain.LDAPSource{UsernameAttr: "sAMAccountName", IdentityAttr: "nsUniqueId"}, "nsUniqueId"},
		"explicit, with spaces": {domain.LDAPSource{UsernameAttr: "uid", IdentityAttr: " ipaUniqueID "}, "ipaUniqueID"},
	} {
		if got := IdentityAttribute(tc.source); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

func TestValidateIdentity(t *testing.T) {
	ok := []domain.LDAPSource{{}, {IdentityMode: "dn"}, {IdentityMode: "login"}, {IdentityMode: "uuid"}, {IdentityMode: "uuid", IdentityAttr: "objectGUID"}}
	for _, source := range ok {
		if err := ValidateIdentity(source); err != nil {
			t.Errorf("%+v: %v", source, err)
		}
	}
	bad := []domain.LDAPSource{{IdentityMode: "uuid", IdentityAttr: "userPassword"}, {IdentityMode: "uuid", IdentityAttr: "unicodePwd"}, {IdentityMode: "uuid", IdentityAttr: "dn"}, {IdentityMode: "uuid", IdentityAttr: "has space"}, {IdentityMode: "sideways"}}
	for _, source := range bad {
		if err := ValidateIdentity(source); err == nil {
			t.Errorf("%+v was accepted", source)
		}
	}
}

// A source that identifies users by a unique ID reads it from the directory, and one that does not does not ask.
func TestFetchReadsTheUniqueID(t *testing.T) {
	server := testldap.Start(t, nil)
	server.Add("uid=ann,ou=users,dc=example,dc=com", map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {"ann"}, "mail": {"ann@example.com"}, "cn": {"Ann"}, "entryUUID": {"6b1e2f3a-0000-4000-8000-000000000001"}, "employeeNumber": {"42"}}, false)
	source := validSource()
	source.URL = server.URL
	source.EmailAttr, source.DisplayNameAttr = "mail", "cn"
	source.IdentityMode = domain.LDAPIdentityUUID
	snapshot, err := Fetch(source)
	if err != nil || len(snapshot.Users) != 1 || snapshot.Users[0].UniqueID != "6b1e2f3a-0000-4000-8000-000000000001" {
		t.Fatalf("by the default attribute: %v %+v", err, snapshot.Users)
	}
	source.IdentityAttr = "employeeNumber"
	if snapshot, err = Fetch(source); err != nil || snapshot.Users[0].UniqueID != "42" {
		t.Fatalf("by a chosen attribute: %v %+v", err, snapshot.Users)
	}
	source.IdentityMode = domain.LDAPIdentityDN
	if snapshot, err = Fetch(source); err != nil || snapshot.Users[0].UniqueID != "" {
		t.Fatalf("matching by DN still asked for an ID: %v %+v", err, snapshot.Users)
	}
}

// An Active Directory objectGUID is 16 bytes in a mixed-endian layout, and is written as the GUID people see.
func TestObjectGUIDIsWrittenAsAGUID(t *testing.T) {
	raw := []byte{0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	if got := formatGUID(raw); got != "00112233-4455-6677-8899-aabbccddeeff" {
		t.Errorf("GUID: %s", got)
	}
}
