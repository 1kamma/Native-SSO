package store

import (
	"os"
	"testing"
)

// These tests talk to servers on 127.0.0.1 through the guarded HTTP clients, which refuse loopback unless private
// egress is allowed (NATIVESSO_ALLOW_PRIVATE_EGRESS), as a deployment with internal identity providers would set it.
func TestMain(m *testing.M) {
	os.Setenv("NATIVESSO_ALLOW_PRIVATE_EGRESS", "true")
	os.Setenv("NATIVESSO_PKI_KEY_DIR", os.TempDir())
	os.Exit(m.Run())
}
