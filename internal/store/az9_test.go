package store

import (
	"context"
	"testing"

	"nativesso/internal/domain"
)

// AZ-9: a policies.manage delegate cannot create or switch off a policy about administrators.
func TestPolicyAboutAdministratorsNeedsAdministrator(t *testing.T) {
	database, _, admin := newMissingFixture(t)
	ctx := context.Background()
	p, err := database.CreateAuthenticationPolicy(ctx, admin.ID, domain.AuthenticationPolicy{Name: "admins", Priority: 1, Context: "admin", SubjectKind: "administrator", MaxAgeMinutes: 30}, "")
	if err != nil {
		t.Fatal(err)
	}
	delegate := WithActor(ctx, Actor{ServiceAccount: true, ServiceAccountPermissions: []string{"policies.manage"}})
	if err := database.SetAuthenticationPolicyActive(delegate, "", p.ID, false, ""); err == nil {
		t.Error("a delegate switched off the administrator policy")
	}
	if _, err := database.CreateAuthenticationPolicy(delegate, "", domain.AuthenticationPolicy{Name: "x", Priority: 2, Context: "admin", SubjectKind: "permission", SubjectValue: "roles.manage", MaxAgeMinutes: 30}, ""); err == nil {
		t.Error("a delegate created a policy about a permission they lack")
	}
	adminCtx := WithActor(ctx, Actor{UserID: admin.ID})
	if err := database.SetAuthenticationPolicyActive(adminCtx, admin.ID, p.ID, false, ""); err != nil {
		t.Errorf("an administrator can: %v", err)
	}
}
