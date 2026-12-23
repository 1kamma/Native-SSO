package main

import (
	"context"
	"nativesso/internal/store"
	"os"
	"strings"
	"testing"
)

func TestPostgresCommandPrivacy(t *testing.T) {
	t.Setenv("NATIVESSO_ENCRYPTION_KEY", "test-secret")
	for _, dsn := range []string{"postgres://alice:fixture@localhost/db", "postgres:///db?password=fixture&sslmode=require"} {
		cmd, err := postgresTool(context.Background(), "pg_dump", dsn)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.Join(cmd.Args, " "), "fixture") || strings.Contains(strings.Join(cmd.Env, " "), "test-secret") {
			t.Fatal("child process exposed credentials")
		}
	}
}
func TestSQLiteRestoreWithRollback(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	target := dir + "/test.db"
	backup := dir + "/copy.db"
	t.Setenv("NATIVESSO_DATABASE_DRIVER", "sqlite")
	t.Setenv("NATIVESSO_DATABASE_URL", "file:"+target)
	s, err := store.Open(ctx, "sqlite", "file:"+target)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err = runBackup([]string{"--to", backup}); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(backup); err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("file mode", err)
	}
	if err = s.CreateAdminUser(ctx, "sample", "", "", "this is a fixture"); err != nil {
		t.Fatal(err)
	}
	if err = s.LockMaintenance(ctx, target, false); err != nil {
		t.Fatal(err)
	}
	args := []string{"--from", backup, "--force"}
	if runRestore(args) == nil {
		t.Fatal("live restore allowed")
	}
	s.Close()
	if err = runRestore(args); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]int{target: 0, target + ".before-restore": 1} {
		info, err := store.VerifyBackup(ctx, path)
		if err != nil || info.Users != want {
			t.Fatal(path, info, err)
		}
	}
	if runRestore(args) == nil {
		t.Fatal("overwrote rollback file")
	}
}
