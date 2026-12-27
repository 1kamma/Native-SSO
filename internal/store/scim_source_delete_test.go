package store

import (
	"context"
	"testing"
)

// LD-11: deleting a SCIM source unlinks administrators without disabling them.
func TestDeletingSCIMSourceDoesNotDisableAdministrators(t *testing.T) {
	database, source, admin := scimFixture(t)
	ctx := context.Background()
	if _, err := database.SyncSCIMSource(ctx, source, scimUsers("kim", "lee")); err != nil {
		t.Fatal(err)
	}
	kim, _ := database.UserByUsername(ctx, "kim")
	lee, _ := database.UserByUsername(ctx, "lee")
	if err := database.SetUserAdmin(ctx, admin.ID, kim.ID, true, ""); err != nil {
		t.Fatal(err)
	}
	if err := database.DeleteSCIMSource(ctx, admin.ID, source, ""); err != nil {
		t.Fatal(err)
	}
	if kim, _ = database.UserByUsername(ctx, "kim"); !kim.Active {
		t.Error("an administrator was disabled by deleting the source")
	}
	if lee, _ = database.UserByUsername(ctx, "lee"); lee.Active {
		t.Error("an ordinary imported user should be disabled")
	}
}
