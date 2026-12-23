// Package testdb opens throwaway databases for tests: SQLite by default, or an
// isolated schema in PostgreSQL when NATIVESSO_TEST_POSTGRES_URL is set.
package testdb

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"nativesso/internal/store"
)

// Open returns an unmigrated store that is closed (and, for PostgreSQL, whose schema is dropped) when the test ends.
func Open(t *testing.T) *store.Store {
	t.Helper()
	ctx := context.Background()
	base := os.Getenv("NATIVESSO_TEST_POSTGRES_URL")
	if base == "" {
		db, err := store.Open(ctx, "sqlite", "file:"+filepath.Join(t.TempDir(), "test.db"))
		if err != nil { t.Fatal(err) }
		db.SetEncryptionKey(make([]byte,32)); t.Cleanup(db.Close)
		return db
	}
	admin, err := sql.Open("pgx", base)
	if err != nil { t.Fatal(err) }
	schema := fmt.Sprintf("t_%d", time.Now().UnixNano())
	if _, err = admin.ExecContext(ctx, `CREATE SCHEMA `+schema); err != nil { t.Fatal(err) }
	t.Cleanup(func() { admin.ExecContext(context.Background(), `DROP SCHEMA `+schema+` CASCADE`); admin.Close() })
	sep := "?"
	if strings.Contains(base, "?") { sep = "&" }
	db, err := store.Open(ctx, "postgres", base+sep+"search_path="+schema)
	if err != nil { t.Fatal(err) }
	db.SetEncryptionKey(make([]byte,32)); t.Cleanup(db.Close)
	return db
}
