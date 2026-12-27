package passkey

import (
	"bytes"
	"testing"
)

// AU-13: deeply nested CBOR is rejected instead of recursing without limit.
func TestCBORNestingIsLimited(t *testing.T) {
	deep := append(bytes.Repeat([]byte{0x81}, 100000), 0x00) // [[[[...0...]]]]
	if _, _, err := decodeCBOR(deep); err == nil {
		t.Fatal("100000 levels of nesting were decoded")
	}
	tags := append(bytes.Repeat([]byte{0xc1}, 100000), 0x00)
	if _, _, err := decodeCBOR(tags); err == nil {
		t.Fatal("100000 nested tags were decoded")
	}
	ok := append(bytes.Repeat([]byte{0x81}, 10), 0x00)
	if _, _, err := decodeCBOR(ok); err != nil {
		t.Fatalf("10 levels rejected: %v", err)
	}
}
