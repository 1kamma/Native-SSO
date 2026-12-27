package store

import (
	"context"
	"testing"
)

// RG-17: on PostgreSQL two names that differ only in case cannot both exist, whatever the application checked.
func TestCaseInsensitiveNamesAreUniqueInTheDatabase(t *testing.T) {
	ctx := context.Background()
	database, err := openTest(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err = database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if database.dialect != "postgres" {
		t.Skip("SQLite already compares names case-insensitively")
	}
	insert := func(id, name string) error {
		_, err := database.db.ExecContext(ctx, `INSERT INTO groups(id,name) VALUES($1,$2)`, id, name)
		return err
	}
	if err = insert("g1", "Ops"); err != nil {
		t.Fatal(err)
	}
	if err = insert("g2", "ops"); err == nil {
		t.Error("two group names differing only in case were accepted")
	}
	if err = database.Migrate(ctx); err != nil {
		t.Errorf("migrating twice failed: %v", err)
	}
}
