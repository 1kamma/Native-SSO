package store

import (
	"os"
	"path/filepath"
	"testing"
)

// CR-17: an escaped path in the DSN is unescaped before the file is protected.
func TestRestrictSQLiteFilesUnescapesPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "my db.sqlite")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	escaped := filepath.Join(filepath.Dir(path), "my%20db.sqlite")
	restrictSQLiteFiles("file:" + escaped + "?_pragma=busy_timeout(5000)")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode().Perm())
	}
}
