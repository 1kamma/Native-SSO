package scim

import (
	"testing"
)

func TestParseFilter(t *testing.T) {
	good := map[string][2]string{
		`userName eq "alice"`:           {"userName", "alice"},
		`  USERNAME EQ "Al\"ice" `:     {"userName", `Al"ice`},
		`externalId eq "x-1"`:           {"externalId", "x-1"},
		`emails.value eq "a@b.c"`:       {"emails.value", "a@b.c"},
		``:                              {"", ""},
	}
	for in, want := range good {
		field, value, err := ParseFilter(in)
		if err != nil || field != want[0] || value != want[1] { t.Errorf("%q: %q %q %v", in, field, value, err) }
	}
	for _, bad := range []string{`userName co "a"`, `userName eq alice`, `userName eq "a" and active eq "true"`, `password eq "x"`, `nonsense`} {
		if _, _, err := ParseFilter(bad); err == nil { t.Errorf("accepted %q", bad) }
	}
}

func ptr[T any](v T) *T { return &v }

func TestUserPatchAcceptsIdPDialects(t *testing.T) {
	// Azure AD style: capitalized ops, string booleans, path-less object value
	ch, err := UserPatch([]byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"Replace","path":"active","value":"False"}]}`))
	if err != nil || ch.Active == nil || *ch.Active { t.Fatalf("azure active: %#v %v", ch, err) }
	// Okta style: path-less object
	ch, err = UserPatch([]byte(`{"Operations":[{"op":"replace","value":{"active":false,"displayName":"Al"}}]}`))
	if err != nil || ch.Active == nil || *ch.Active || ch.DisplayName == nil || *ch.DisplayName != "Al" { t.Fatalf("okta: %#v %v", ch, err) }
	// email by filter path and by sub-attribute
	ch, err = UserPatch([]byte(`{"Operations":[{"op":"replace","path":"emails[type eq \"work\"].value","value":"a@example.com"}]}`))
	if err != nil || ch.Email == nil || *ch.Email != "a@example.com" { t.Fatalf("email path: %#v %v", ch, err) }
	ch, err = UserPatch([]byte(`{"Operations":[{"op":"remove","path":"emails"}]}`))
	if err != nil || ch.Email == nil || *ch.Email != "" { t.Fatalf("remove email: %#v %v", ch, err) }
	for _, bad := range []string{`{"Operations":[]}`, `{"Operations":[{"op":"move","path":"active","value":true}]}`, `{"Operations":[{"op":"replace","path":"password","value":"x"}]}`, `{"Operations":[{"op":"remove","path":"userName"}]}`, `{"Operations":[{"op":"replace","path":"active","value":"maybe"}]}`, `not json`} {
		if _, err := UserPatch([]byte(bad)); err == nil { t.Errorf("accepted %s", bad) }
	}
}

func TestUserFromJSON(t *testing.T) {
	ch, err := UserFromJSON([]byte(`{"userName":"alice","externalId":"e1","name":{"formatted":"Alice A"},"emails":[{"value":"w@x.y"},{"value":"p@x.y","primary":true}],"active":true,"password":"ignored"}`), true)
	if err != nil || *ch.UserName != "alice" || *ch.DisplayName != "Alice A" || *ch.Email != "p@x.y" || !*ch.Active || *ch.ExternalID != "e1" { t.Fatalf("%#v %v", ch, err) }
	ch, _ = UserFromJSON([]byte(`{"userName":"bob"}`), true)
	if ch.Email == nil || *ch.Email != "" { t.Error("PUT without emails must clear the email") }
	ch, _ = UserFromJSON([]byte(`{"userName":"bob"}`), false)
	if ch.Email != nil { t.Error("a partial body must leave the email alone") }
	if _, err = UserFromJSON([]byte(`{"userName":"x","active":"perhaps"}`), true); err == nil { t.Error("bad active accepted") }
}

func TestGroupPatch(t *testing.T) {
	ch, err := GroupPatch([]byte(`{"Operations":[{"op":"add","path":"members","value":[{"value":"u1"},{"value":"u2"}]},{"op":"remove","path":"members[value eq \"u3\"]"},{"op":"replace","path":"displayName","value":"Staff"}]}`))
	if err != nil || len(ch.Add) != 2 || len(ch.Remove) != 1 || ch.Remove[0] != "u3" || *ch.DisplayName != "Staff" { t.Fatalf("%#v %v", ch, err) }
	ch, err = GroupPatch([]byte(`{"Operations":[{"op":"remove","path":"members"}]}`))
	if err != nil || ch.Members == nil || len(*ch.Members) != 0 { t.Fatalf("remove all: %#v %v", ch, err) }
	ch, err = GroupPatch([]byte(`{"Operations":[{"op":"replace","path":"members","value":[{"value":"u9"}]}]}`))
	if err != nil || ch.Members == nil || (*ch.Members)[0] != "u9" { t.Fatalf("replace: %#v %v", ch, err) }
	if _, err = GroupPatch([]byte(`{"Operations":[{"op":"add","path":"members[value eq \"u1\"]","value":[]}]}`)); err == nil { t.Error("filter path with add accepted") }
	_ = ptr[int]
}
