package store

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// schemaSteps splits the embedded SQLite schema into per-version chunks. Each
// chunk ends with the statement that records its version.
func schemaSteps(t *testing.T) [][]string { return dialectSteps(t, "sqlite") }

func dialectSteps(t *testing.T, dialect string) [][]string {
	t.Helper()
	data, err := migrations.ReadFile("migrations/" + dialect + ".sql")
	if err != nil {
		t.Fatal(err)
	}
	var steps [][]string
	var current []string
	for _, statement := range strings.Split(string(data), ";") {
		statement = strings.TrimSpace(statement)
		if statement == "" {
			continue
		}
		current = append(current, statement)
		if strings.HasPrefix(statement, "INSERT INTO nativesso_schema") {
			steps = append(steps, current)
			current = nil
		}
	}
	if len(current) > 0 {
		t.Fatalf("trailing statements without a schema version: %q", current)
	}
	return steps
}

func openRaw(t *testing.T, path string) *Store {
	t.Helper()
	database, err := Open(context.Background(), "sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(database.Close)
	return database
}

// TestMigrationsUpgradeFromEveryVersion builds a database at each historical
// schema version, stores a user and a group, then runs the current Migrate and
// checks the data survived and the schema reached the latest version.
func TestMigrationsUpgradeFromEveryVersion(t *testing.T) {
	ctx := context.Background()
	steps := schemaSteps(t)
	if len(steps) < 2 {
		t.Fatalf("expected several schema versions, got %d", len(steps))
	}
	for version := 1; version <= len(steps); version++ {
		t.Run(fmt.Sprintf("from_v%02d", version), func(t *testing.T) {
			database := openRaw(t, filepath.Join(t.TempDir(), "upgrade.db"))
			for _, step := range steps[:version] {
				for _, statement := range step {
					if _, err := database.db.ExecContext(ctx, statement); err != nil {
						t.Fatalf("seed schema v%d: %v", version, err)
					}
				}
			}
			if _, err := database.db.ExecContext(ctx, `INSERT INTO users(id,username,email,display_name,password_hash,is_admin) VALUES('u1','legacy','l@example.com','Legacy','hash',1)`); err != nil {
				t.Fatal(err)
			}
			if _, err := database.db.ExecContext(ctx, `INSERT INTO groups(id,name) VALUES('g1','legacy-group')`); err != nil {
				t.Fatal(err)
			}
			if err := database.Migrate(ctx); err != nil {
				t.Fatalf("upgrade from v%d: %v", version, err)
			}
			if err := database.Migrate(ctx); err != nil {
				t.Fatalf("second Migrate is not idempotent: %v", err)
			}
			var latest, username, group string
			if err := database.db.QueryRowContext(ctx, `SELECT MAX(version) FROM nativesso_schema`).Scan(&latest); err != nil {
				t.Fatal(err)
			}
			if latest != strconv.Itoa(len(steps)) {
				t.Fatalf("schema version %s, want %d", latest, len(steps))
			}
			if err := database.db.QueryRowContext(ctx, `SELECT username FROM users WHERE id='u1'`).Scan(&username); err != nil || username != "legacy" {
				t.Fatalf("user lost: %q %v", username, err)
			}
			if err := database.db.QueryRowContext(ctx, `SELECT name FROM groups WHERE id='g1'`).Scan(&group); err != nil || group != "legacy-group" {
				t.Fatalf("group lost: %q %v", group, err)
			}
		})
	}
}

// TestMigrationsAreRollbackSafe enforces the additive-only rule that lets an
// older binary keep running against a newer schema: no drops, renames, column
// removals or data deletion in either dialect.
func TestMigrationsAreRollbackSafe(t *testing.T) {
	forbidden := regexp.MustCompile(`(?i)\b(DROP\s+(TABLE|COLUMN|INDEX)|RENAME\s+(TO|COLUMN)|DELETE\s+FROM|TRUNCATE|ALTER\s+COLUMN)\b`)
	for _, dialect := range []string{"sqlite", "postgres"} {
		data, err := migrations.ReadFile("migrations/" + dialect + ".sql")
		if err != nil {
			t.Fatal(err)
		}
		if match := forbidden.FindString(string(data)); match != "" {
			t.Errorf("%s migrations contain non-additive statement %q", dialect, match)
		}
	}
}

// TestSchemaVersionsMatchAcrossDialects keeps both dialect files in step.
func TestSchemaVersionsMatchAcrossDialects(t *testing.T) {
	pattern := regexp.MustCompile(`INSERT INTO nativesso_schema\(version\) VALUES \((\d+)\)`)
	versions := map[string][]string{}
	for _, dialect := range []string{"sqlite", "postgres"} {
		data, err := migrations.ReadFile("migrations/" + dialect + ".sql")
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range pattern.FindAllStringSubmatch(string(data), -1) {
			versions[dialect] = append(versions[dialect], m[1])
		}
	}
	if strings.Join(versions["sqlite"], ",") != strings.Join(versions["postgres"], ",") {
		t.Fatalf("schema versions differ: sqlite=%v postgres=%v", versions["sqlite"], versions["postgres"])
	}
}

// TestOldBinaryWorksOnNewSchema simulates a rollback: the oldest schema's
// core queries must still succeed against the fully migrated database.
func TestOldBinaryWorksOnNewSchema(t *testing.T) {
	ctx := context.Background()
	database := openRaw(t, filepath.Join(t.TempDir(), "rollback.db"))
	if err := database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	steps := schemaSteps(t)
	for _, statement := range steps[0] {
		if !strings.HasPrefix(strings.ToUpper(statement), "CREATE TABLE") {
			continue
		}
		name := regexp.MustCompile(`(?i)CREATE TABLE IF NOT EXISTS (\w+)`).FindStringSubmatch(statement)
		if name == nil {
			continue
		}
		if _, err := database.db.ExecContext(ctx, `SELECT * FROM `+name[1]+` LIMIT 1`); err != nil {
			t.Fatalf("v1 table %s unreadable after upgrade: %v", name[1], err)
		}
	}
}

// TestPostgresUpgradeFromEveryVersion is the PostgreSQL twin of the SQLite upgrade test.
func TestPostgresUpgradeFromEveryVersion(t *testing.T) {
	if os.Getenv("NATIVESSO_TEST_POSTGRES_URL") == "" {
		t.Skip("set NATIVESSO_TEST_POSTGRES_URL to run PostgreSQL tests")
	}
	ctx := context.Background()
	steps := dialectSteps(t, "postgres")
	for version := 1; version <= len(steps); version++ {
		t.Run(fmt.Sprintf("from_v%02d", version), func(t *testing.T) {
			database := pgStore(t)
			for _, step := range steps[:version] {
				for _, statement := range step {
					if _, err := database.db.ExecContext(ctx, statement); err != nil {
						t.Fatalf("seed schema v%d: %v", version, err)
					}
				}
			}
			if _, err := database.db.ExecContext(ctx, `INSERT INTO users(id,username,email,display_name,password_hash,is_admin) VALUES('u1','legacy','l@example.com','Legacy','hash',true)`); err != nil {
				t.Fatal(err)
			}
			if _, err := database.db.ExecContext(ctx, `INSERT INTO groups(id,name) VALUES('g1','legacy-group')`); err != nil {
				t.Fatal(err)
			}
			if err := database.Migrate(ctx); err != nil {
				t.Fatalf("upgrade from v%d: %v", version, err)
			}
			if err := database.Migrate(ctx); err != nil {
				t.Fatalf("second Migrate is not idempotent: %v", err)
			}
			var latest int
			if err := database.db.QueryRowContext(ctx, `SELECT MAX(version) FROM nativesso_schema`).Scan(&latest); err != nil || latest != len(steps) {
				t.Fatalf("schema version %d, want %d (%v)", latest, len(steps), err)
			}
			var username string
			if err := database.db.QueryRowContext(ctx, `SELECT username FROM users WHERE id='u1'`).Scan(&username); err != nil || username != "legacy" {
				t.Fatalf("user lost: %q %v", username, err)
			}
		})
	}
}
