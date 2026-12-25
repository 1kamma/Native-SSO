package store

import (
	"context"
	"testing"
)

// AZ-13: a wildcard notification rule streams audit events, so it needs audit.read.
func TestWildcardNotificationNeedsAuditRead(t *testing.T) {
	database, _, _ := newMissingFixture(t)
	base := context.Background()
	notifier := WithActor(base, Actor{ServiceAccount: true, ServiceAccountPermissions: []string{"notifications.manage"}})
	if err := database.CreateNotificationRule(notifier, "", "all", "*", "email", "ops@example.com", "", ""); err == nil {
		t.Error("wildcard rule accepted without audit.read")
	}
	if err := database.CreateNotificationRule(notifier, "", "user", "user.*", "email", "ops@example.com", "", ""); err == nil {
		t.Error("prefix rule accepted without audit.read")
	}
	if err := database.CreateNotificationRule(notifier, "", "one", "user.created", "email", "ops@example.com", "", ""); err != nil {
		t.Errorf("an exact event should be allowed: %v", err)
	}
	reader := WithActor(base, Actor{ServiceAccount: true, ServiceAccountPermissions: []string{"notifications.manage", "audit.read"}})
	if err := database.CreateNotificationRule(reader, "", "all", "*", "email", "ops@example.com", "", ""); err != nil {
		t.Errorf("wildcard with audit.read: %v", err)
	}
}
