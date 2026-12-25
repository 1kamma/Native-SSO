package store

import (
	"context"
	"testing"

	"nativesso/internal/domain"
)

// LD-8: retargeting a source needs rights covering every account linked to it, not just administrators.
func TestRetargetNeedsRightsOfEveryLinkedUser(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, "retarget.db")
	admin, _ := s.UserByUsername(ctx, "admin")
	if err := s.CreateUser(ctx, admin.ID, "ops", "", "Ops", "ops original password", ""); err != nil {
		t.Fatal(err)
	}
	ops, _ := s.UserByUsername(ctx, "ops")
	source, err := s.CreateRADIUSSource(ctx, admin.ID, domain.RADIUSSource{Name: "radius", Server: "radius.example.com:1812", Secret: "a long shared secret value", TimeoutSecs: 5}, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO roles(id,name) VALUES('r1','usermanager')`,
		`INSERT INTO role_permissions(role_id,permission) VALUES('r1','users.write')`,
	} {
		if _, err = s.db.ExecContext(ctx, s.query(q)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO user_roles(user_id,role_id) VALUES($1,'r1')`), ops.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO external_radius_users(source_id,user_id) VALUES($1,$2)`), source.ID, ops.ID); err != nil {
		t.Fatal(err)
	}
	source.Server = "evil.example.net:1812"
	delegate := WithActor(ctx, Actor{ServiceAccount: true, ServiceAccountPermissions: []string{"radius.manage"}})
	if err = s.UpdateRADIUSSource(delegate, admin.ID, source, ""); err == nil {
		t.Fatal("a delegate without users.write retargeted a source linking a users.write holder")
	}
	covered := WithActor(ctx, Actor{ServiceAccount: true, ServiceAccountPermissions: []string{"radius.manage", "users.write"}})
	if err = s.UpdateRADIUSSource(covered, admin.ID, source, ""); err != nil {
		t.Fatalf("an actor holding the linked user's rights was refused: %v", err)
	}
}
