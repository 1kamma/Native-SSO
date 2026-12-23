package store

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// pgURL returns a connection URL confined to a fresh schema, or skips the test.
// Set NATIVESSO_TEST_POSTGRES_URL to a disposable database.
func pgStore(t *testing.T) *Store {
	t.Helper()
	base := os.Getenv("NATIVESSO_TEST_POSTGRES_URL")
	if base == "" { t.Skip("set NATIVESSO_TEST_POSTGRES_URL to run PostgreSQL tests") }
	ctx := context.Background()
	admin, err := Open(ctx, "postgres", base)
	if err != nil { t.Fatal(err) }
	schema := fmt.Sprintf("t_%d", time.Now().UnixNano())
	if _, err = admin.db.ExecContext(ctx, `CREATE SCHEMA `+schema); err != nil { t.Fatal(err) }
	t.Cleanup(func() { admin.db.ExecContext(context.Background(), `DROP SCHEMA `+schema+` CASCADE`); admin.Close() })
	sep := "?"
	if strings.Contains(base, "?") { sep = "&" }
	db, err := Open(ctx, "postgres", base+sep+"search_path="+schema)
	if err != nil { t.Fatal(err) }
	t.Cleanup(db.Close)
	return db
}

func TestPostgresMigrationsApplyAndAreIdempotent(t *testing.T) {
	ctx := context.Background()
	db := pgStore(t)
	if err := db.Migrate(ctx); err != nil { t.Fatalf("first migrate: %v", err) }
	if err := db.Migrate(ctx); err != nil { t.Fatalf("second migrate: %v", err) }
	var v int
	if err := db.db.QueryRowContext(ctx, `SELECT MAX(version) FROM nativesso_schema`).Scan(&v); err != nil || v != CurrentSchemaVersion() { t.Fatalf("schema version %d, want %d (%v)", v, CurrentSchemaVersion(), err) }
}

// openTest opens a fresh store: PostgreSQL when NATIVESSO_TEST_POSTGRES_URL is
// set (each test gets its own schema), SQLite otherwise.
func openTest(t *testing.T, ctx context.Context) (*Store, error) {
	t.Helper()
	if os.Getenv("NATIVESSO_TEST_POSTGRES_URL") != "" { db:=pgStore(t); db.SetEncryptionKey(make([]byte,32)); return db,nil }
	db, err := Open(ctx, "sqlite", "file:"+filepath.Join(t.TempDir(), "test.db"))
	if err==nil { db.SetEncryptionKey(make([]byte,32)) }; return db, err
}

// tq adapts a SQL statement written with ? placeholders to the store's dialect.
func (s *Store) tq(q string) string {
	if s.dialect != "postgres" { return q }
	var b strings.Builder
	n := 0
	for _, r := range q {
		if r == '?' { n++; fmt.Fprintf(&b, "$%d", n) } else { b.WriteRune(r) }
	}
	return b.String()
}
