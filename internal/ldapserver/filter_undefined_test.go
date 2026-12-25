package ldapserver

import "testing"

// LD-21: an unsupported filter item is Undefined, so (!unsupported) must not match everything.
func TestUnsupportedFilterItemsNeverMatch(t *testing.T) {
	values := attributes{"uid": {"alice"}}
	unsupported := element{tag: 0xa5, value: append(encodeElement(0x04, []byte("uid")), encodeElement(0x04, []byte("a"))...)} // greaterOrEqual
	not := element{tag: 0xa2, value: encodeElement(unsupported.tag, unsupported.value)}
	if matchFilter(unsupported, values) {
		t.Error("an unsupported item matched")
	}
	if matchFilter(not, values) {
		t.Error("(!unsupported) matched everything")
	}
	present := encodeElement(0x87, []byte("uid"))
	and := element{tag: 0xa0, value: append(append([]byte{}, present...), encodeElement(0xa2, encodeElement(unsupported.tag, unsupported.value))...)}
	if matchFilter(and, values) {
		t.Error("(&(uid=*)(!unsupported)) matched")
	}
	or := element{tag: 0xa1, value: append(append([]byte{}, present...), encodeElement(0xa2, encodeElement(unsupported.tag, unsupported.value))...)}
	if !matchFilter(or, values) {
		t.Error("(|(uid=*)(!unsupported)) should match through the true branch")
	}
}
