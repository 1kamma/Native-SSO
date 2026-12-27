package store

import (
	"context"
	"testing"
)

// AZ-6: a sync run for a service account keeps its audit rows (the account is named in the request details, not
// as a users(id) actor).
func TestSyncByServiceAccountIsAudited(t *testing.T) {
	database, source, _ := newMissingFixture(t)
	ctx := WithRequestMeta(context.Background(), map[string]string{"service_account": "svc-1"})
	ctx = WithActor(ctx, Actor{ServiceAccount: true, ServiceAccountPermissions: []string{"ldap.manage"}})
	if err := database.SyncLDAPSource(ctx, "", source.ID, ldapSnap("carol"), ""); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE CAST(payload AS TEXT) LIKE '%svc-1%'`).Scan(&n); err != nil || n == 0 {
		t.Errorf("no audit rows name the service account: %d %v", n, err)
	}
}
