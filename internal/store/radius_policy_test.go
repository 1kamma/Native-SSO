package store

import (
	"context"
	"testing"
	"time"

	"nativesso/internal/domain"
)

func TestRADIUSPolicyAttributesChallengesAndSessions(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "radius.db")
	admin, _ := database.UserByUsername(ctx, "admin")
	client, _, err := database.CreateRADIUSClient(ctx, admin.ID, "vpn", "192.0.2.0/24", true, true, "")
	if err != nil { t.Fatal(err) }
	other, _, _ := database.CreateRADIUSClient(ctx, admin.ID, "wifi", "198.51.100.0/24", true, true, "")
	database.CreateGroup(ctx, admin.ID, "Staff", "", "")
	database.CreateGroup(ctx, admin.ID, "Admins", "", "")
	groups, _ := database.ListGroups(ctx)
	ids := map[string]string{}
	for _, g := range groups { ids[g.Name] = g.ID }
	database.CreateUser(ctx, admin.ID, "erin", "e@example.com", "Erin", "erin original password", "")
	erin, _ := database.UserByUsername(ctx, "erin")
	database.AddGroupMember(ctx, admin.ID, ids["Staff"], erin.ID, "")
	database.AddGroupChild(ctx, admin.ID, ids["Admins"], ids["Staff"], "") // Staff is nested in Admins

	// client policy: nested membership counts, a missing group denies everyone
	if ok, _ := database.RADIUSUserAllowed(ctx, "vpn", erin.ID); !ok { t.Fatal("unrestricted client refused a user") }
	if err = database.SetRADIUSClientRequiredGroup(ctx, admin.ID, client.ID, ids["Admins"], ""); err != nil { t.Fatal(err) }
	if ok, _ := database.RADIUSUserAllowed(ctx, "vpn", erin.ID); !ok { t.Error("nested group membership not honoured") }
	if ok, _ := database.RADIUSUserAllowed(ctx, "vpn", admin.ID); ok { t.Error("a non-member was allowed") }
	if ok, _ := database.RADIUSUserAllowed(ctx, "wifi", admin.ID); !ok { t.Error("the policy leaked to another client") }
	if ok, _ := database.RADIUSUserAllowed(ctx, "environment fallback", admin.ID); !ok { t.Error("a client without a stored record must not be restricted") }
	if err = database.SetRADIUSClientRequiredGroup(ctx, admin.ID, client.ID, "nope", ""); err == nil { t.Error("accepted an unknown group") }
	if err = database.SetUserActive(ctx, admin.ID, erin.ID, false, ""); err != nil { t.Fatal(err) }
	if ok, _ := database.RADIUSUserAllowed(ctx, "vpn", erin.ID); ok { t.Error("a disabled user was allowed") }
	database.SetUserActive(ctx, admin.ID, erin.ID, true, "")
	_ = other

	// reply attributes: global, per client, per group
	for _, a := range []struct{ client, group, name, value string }{{"", "", "Reply-Message", "welcome"}, {client.ID, "", "Session-Timeout", "600"}, {"", ids["Admins"], "Filter-Id", "admins"}, {other.ID, "", "Filter-Id", "wifi-only"}} {
		if err = database.CreateRADIUSReplyAttribute(ctx, admin.ID, a.client, a.group, a.name, a.value, ""); err != nil { t.Fatal(err) }
	}
	if err = database.CreateRADIUSReplyAttribute(ctx, admin.ID, "", "", "Session-Timeout", "forever", ""); err == nil { t.Error("accepted an invalid value") }
	if err = database.CreateRADIUSReplyAttribute(ctx, admin.ID, "ghost", "", "Filter-Id", "x", ""); err == nil { t.Error("accepted an unknown client") }
	got, err := database.RADIUSReplyAttributes(ctx, "vpn", erin.ID)
	names := map[string]string{}
	for _, a := range got { names[a.Name] = a.Value }
	if err != nil || names["Reply-Message"] != "welcome" || names["Session-Timeout"] != "600" || names["Filter-Id"] != "admins" || len(got) != 3 { t.Errorf("attributes for erin on vpn: %v", got) }
	if got, _ = database.RADIUSReplyAttributes(ctx, "vpn", admin.ID); len(got) != 2 { t.Errorf("attributes for a non-member: %v", got) }
	all, _ := database.ListRADIUSReplyAttributes(ctx)
	if len(all) != 4 { t.Fatalf("list: %v", all) }
	if err = database.DeleteRADIUSReplyAttribute(ctx, admin.ID, all[0].ID, ""); err != nil { t.Fatal(err) }

	// challenges are single use, bound to a client, and expire
	state, err := database.CreateRADIUSChallenge(ctx, erin.ID, "vpn")
	if err != nil { t.Fatal(err) }
	if _, err = database.ConsumeRADIUSChallenge(ctx, state, "wifi"); err == nil { t.Error("a challenge was accepted on a different client") }
	// a mistaken client cannot burn someone else's challenge...
	if uid, err := database.ConsumeRADIUSChallenge(ctx, state, "vpn"); err != nil || uid != erin.ID { t.Fatalf("consume: %q %v", uid, err) }
	// ...but once consumed it never works again
	if _, err = database.ConsumeRADIUSChallenge(ctx, state, "vpn"); err == nil { t.Error("a challenge was usable twice") }
	state, _ = database.CreateRADIUSChallenge(ctx, erin.ID, "vpn")
	database.db.ExecContext(ctx, database.tq(`UPDATE radius_challenges SET expires_at=?`), time.Now().Add(-time.Minute).UTC())
	if _, err = database.ConsumeRADIUSChallenge(ctx, state, "vpn"); err == nil { t.Error("an expired challenge was accepted") }

	// accounting lifecycle
	rec := domain.RADIUSAccounting{SessionID: "s1", Username: "erin", Status: "start", NASIP: "192.0.2.1"}
	database.RecordRADIUSAccounting(ctx, "vpn", rec)
	rec.Status, rec.InputOctets, rec.OutputOctets, rec.FramedIP = "interim", 10, 20, "10.0.0.5"
	database.RecordRADIUSAccounting(ctx, "vpn", rec)
	active, _ := database.ListRADIUSSessions(ctx, true, 10)
	if len(active) != 1 || active[0].InputOctets != 10 || active[0].FramedIP != "10.0.0.5" { t.Fatalf("active: %#v", active) }
	rec.Status, rec.TerminateCause, rec.FramedIP = "stop", "user-request", ""
	database.RecordRADIUSAccounting(ctx, "vpn", rec)
	if active, _ = database.ListRADIUSSessions(ctx, true, 10); len(active) != 0 { t.Error("a stopped session is still active") }
	all2, _ := database.ListRADIUSSessions(ctx, false, 10)
	if len(all2) != 1 || all2[0].Status != "stopped" || all2[0].StoppedAt == nil || all2[0].FramedIP != "10.0.0.5" || all2[0].TerminateCause != "user-request" { t.Errorf("history: %#v", all2) }
}

func TestLDAPAccessPolicyStorageAndBindGroup(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "ldappolicy.db")
	admin, _ := database.UserByUsername(ctx, "admin")
	database.CreateGroup(ctx, admin.ID, "LDAP users", "", "")
	groups, _ := database.ListGroups(ctx)
	gid := groups[0].ID
	database.CreateUser(ctx, admin.ID, "gus", "g@example.com", "Gus", "gus original password", "")
	gus, _ := database.UserByUsername(ctx, "gus")

	defaults := domain.LDAPSettings{ListenAddress: "127.0.0.1:1389", BaseDN: "dc=x,dc=y", SearchLimit: 100}
	saved := defaults
	saved.BindGroupID, saved.AnonAttributes = "missing", "UID, cn"
	if err := database.UpdateLDAPSettings(ctx, admin.ID, saved, ""); err == nil { t.Fatal("accepted a bind group that does not exist") }
	saved.BindGroupID = gid
	if err := database.UpdateLDAPSettings(ctx, admin.ID, saved, ""); err != nil { t.Fatal(err) }
	loaded, err := database.LDAPSettings(ctx, defaults)
	if err != nil || loaded.BindGroupID != gid || loaded.AnonAttributes != "uid,cn" { t.Fatalf("policy round trip: %#v %v", loaded, err) }

	if ok, _ := database.LDAPBindAllowed(ctx, gus.ID, ""); !ok { t.Error("no group set must allow everyone") }
	if ok, _ := database.LDAPBindAllowed(ctx, gus.ID, gid); ok { t.Error("a non-member was allowed") }
	database.AddGroupMember(ctx, admin.ID, gid, gus.ID, "")
	if ok, _ := database.LDAPBindAllowed(ctx, gus.ID, gid); !ok { t.Error("a member was refused") }
	if ok, _ := database.LDAPBindAllowed(ctx, gus.ID, "deleted-group"); ok { t.Error("a missing group must deny everyone") }
}
