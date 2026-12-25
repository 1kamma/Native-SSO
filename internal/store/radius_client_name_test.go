package store

import (
	"context"
	"testing"
)

func TestRADIUSClientNamesAreUniqueIgnoringCase(t *testing.T) {
	database := openTestStore(t, "radius-name-case.db")
	ctx := context.Background()
	admin, _ := database.UserByUsername(ctx, "admin")
	if _, _, err := database.CreateRADIUSClient(ctx, admin.ID, "VPN", "192.0.2.0/24", true, true, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.CreateRADIUSClient(ctx, admin.ID, "vpn", "198.51.100.0/24", true, true, ""); err == nil {
		t.Fatal("a client whose name differs only in case was accepted")
	}
}
