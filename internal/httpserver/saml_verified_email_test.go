package httpserver

import (
	"testing"

	"nativesso/internal/domain"
)

// FE-5: the unverified address is withheld wherever it would be released, and the preview and the assertion use the
// same function.
func TestSAMLReleasedAttributesWithholdAnUnverifiedAddress(t *testing.T) {
	user := domain.User{ID: "u1", Username: "Ann@Example.com", Email: "ann@example.com", DisplayName: "Ann"}
	directory := []domain.DirectoryAttribute{{Name: "mail", Values: []string{"ANN@example.com"}}, {Name: "title", Values: []string{"Engineer"}}}
	sp := domain.SAMLServiceProvider{VerifiedEmailOnly: true, Attributes: []domain.SAMLAttributeMapping{
		{Attribute: "email", Source: "email"}, {Attribute: "mail", Source: "ldap_attribute", Value: "mail"},
		{Attribute: "login", Source: "username"}, {Attribute: "title", Source: "ldap_attribute", Value: "title"},
		{Attribute: "name", Source: "display_name"},
	}}
	attrs, order, withheld := samlReleasedAttributes(sp, user, nil, directory)
	if !withheld {
		t.Fatal("the address was not reported as withheld")
	}
	for _, name := range []string{"email", "mail", "login"} {
		if _, ok := attrs[name]; ok {
			t.Errorf("%s still carries the unverified address", name)
		}
	}
	if len(attrs["title"]) != 1 || len(attrs["name"]) != 1 {
		t.Errorf("other attributes were dropped: %v", attrs)
	}
	for _, name := range order {
		if _, ok := attrs[name]; !ok {
			t.Errorf("%s is listed but has no value", name)
		}
	}
	// verified, or the option off: nothing is withheld
	user.EmailVerified = true
	if attrs, _, w := samlReleasedAttributes(sp, user, nil, directory); w || len(attrs["email"]) != 1 || len(attrs["mail"]) != 1 {
		t.Errorf("a verified address was withheld: %v", attrs)
	}
	user.EmailVerified, sp.VerifiedEmailOnly = false, false
	if attrs, _, w := samlReleasedAttributes(sp, user, nil, directory); w || len(attrs["email"]) != 1 {
		t.Errorf("the option off still withheld: %v", attrs)
	}
}
