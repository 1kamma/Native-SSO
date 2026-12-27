package setupwizard

import (
	"os"
	"os/user"
	"path/filepath"
	"testing"
)

func TestShareWithServiceGroupMakesTheEnvFileGroupReadable(t *testing.T) {
	current, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	path := filepath.Join(t.TempDir(), "nativesso.env")
	if err = os.WriteFile(path, []byte("X=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err = shareWithServiceGroup(path, current.Username); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v %v", info.Mode().Perm(), err)
	}
}
