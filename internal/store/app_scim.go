package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/scimclient"
)

// Provisioning to applications through SCIM. NativeSSO acts as the SCIM client of an application: the users who may use it
// (its existing access model) and the groups that contain them are kept in step with the application's own user list.
//
// A synchronization is a reconciliation, not an event stream: it works out what the application should hold now, compares
// that with what NativeSSO remembers having provisioned (app_scim_links), and does the difference. It runs on a schedule
// (every five minutes) and on demand, so a change made in any of the many places that affect access is picked up without
// each of them having to notify anything, and a failure is simply retried by the next run. Accounts are deactivated, not
// deleted, when access is removed (unless the application is set to delete), no password is ever sent, and a run that would
// remove most of the accounts at once is held back.

const (
	scimMaxOperations = 500             // per run; the rest waits for the next one
	scimRunTimeout    = 4 * time.Minute // per application
	scimMaxTransport  = 3               // consecutive unreachable/5xx failures before a run gives up
)

func scimBackoff(attempts int) time.Duration {
	d := time.Minute << min(attempts, 9)
	if d > 6*time.Hour {
		d = 6 * time.Hour
	}
	return d
}

// ---- configuration ----

func (s *Store) appSCIMCounts(ctx context.Context, kind, id string) (users, groups, deactivated, failing int) {
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT resource,state,COUNT(*),SUM(CASE WHEN last_error<>'' THEN 1 ELSE 0 END) FROM app_scim_links WHERE app_kind=$1 AND app_id=$2 GROUP BY resource,state`), kind, id)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var resource, state string
		var n int
		var bad sql.NullInt64
		if rows.Scan(&resource, &state, &n, &bad) != nil {
			continue
		}
		failing += int(bad.Int64)
		switch {
		case resource == "group":
			groups += n
		case state == "deactivated":
			deactivated += n
		default:
			users += n
		}
	}
	return
}

// AppSCIMTarget returns an application's provisioning configuration; an application with none returns an empty one.
func (s *Store) AppSCIMTarget(ctx context.Context, kind, id string) (domain.AppSCIMTarget, error) {
	t := domain.AppSCIMTarget{AppKind: kind, AppID: id, RemoveAction: "deactivate"}
	var token string
	var last sql.NullTime
	err := s.db.QueryRowContext(ctx, s.query(`SELECT base_url,token,enabled,remove_action,last_sync_at,last_status FROM app_scim_targets WHERE app_kind=$1 AND app_id=$2`), kind, id).
		Scan(&t.BaseURL, &token, &t.Enabled, &t.RemoveAction, &last, &t.LastStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return t, nil
	}
	if err != nil {
		return t, err
	}
	t.HasToken = token != ""
	if last.Valid {
		v := last.Time
		t.LastSyncAt = &v
	}
	t.Users, t.Groups, t.Deactivated, t.Failing = s.appSCIMCounts(ctx, kind, id)
	return t, nil
}

// ListAppSCIMTargets returns every configured target, keyed by kind and id.
func (s *Store) ListAppSCIMTargets(ctx context.Context) (map[string]domain.AppSCIMTarget, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT app_kind,app_id FROM app_scim_targets`)
	if err != nil {
		return nil, err
	}
	var keys [][2]string
	for rows.Next() {
		var k [2]string
		if err = rows.Scan(&k[0], &k[1]); err != nil {
			rows.Close()
			return nil, err
		}
		keys = append(keys, k)
	}
	rows.Close()
	out := map[string]domain.AppSCIMTarget{}
	for _, k := range keys {
		t, terr := s.AppSCIMTarget(ctx, k[0], k[1])
		if terr != nil {
			return nil, terr
		}
		out[k[0]+":"+k[1]] = t
	}
	return out, nil
}

// SaveAppSCIMTarget stores an application's provisioning settings. Provisioning sends the application the name, username
// and email of every user who may use it, to an address the administrator of that one application chooses, so it also
// needs users.read (like a claim mapping that releases directory data). The saved token is kept only while the address is
// unchanged: otherwise whoever edits the address could point it at a server of their own and receive the token.
func (s *Store) SaveAppSCIMTarget(ctx context.Context, actorID, kind, id, baseURL, token string, enabled bool, removeAction, remote string) error {
	if _, err := s.App(ctx, kind, id); err != nil {
		return err
	}
	if err := s.requireCoversPermissions(ctx, []string{"users.read"}); err != nil {
		return fmt.Errorf("provisioning sends user data to another system: it needs the users.read permission as well")
	}
	baseURL, token = strings.TrimSpace(baseURL), strings.TrimSpace(token)
	if removeAction != "deactivate" && removeAction != "delete" {
		return fmt.Errorf("choose what happens when a user loses access: deactivate or delete")
	}
	existing, err := s.AppSCIMTarget(ctx, kind, id)
	if err != nil {
		return err
	}
	keepToken := false
	if token == "" {
		if existing.HasToken && strings.EqualFold(strings.TrimRight(existing.BaseURL, "/"), strings.TrimRight(baseURL, "/")) {
			keepToken = true
		} else if existing.HasToken {
			return fmt.Errorf("the address changed: enter the bearer token again")
		}
	}
	if !keepToken && token == "" && enabled {
		return fmt.Errorf("a bearer token is required")
	}
	probe := token
	if keepToken {
		probe = "kept"
	}
	if probe == "" {
		probe = "pending" // saved disabled and not yet usable: only the address is checked
	}
	if err = scimclient.Validate(scimclient.Target{BaseURL: baseURL, Token: probe}); err != nil {
		return err
	}
	if keepToken {
		_, err = s.db.ExecContext(ctx, s.query(`UPDATE app_scim_targets SET base_url=$3,enabled=$4,remove_action=$5,updated_at=CURRENT_TIMESTAMP WHERE app_kind=$1 AND app_id=$2`), kind, id, baseURL, enabled, removeAction)
	} else {
		sealed := ""
		if token != "" {
			if sealed, err = s.sealSecret("App SCIM token:"+kind+":"+id, token); err != nil {
				return err
			}
		}
		_, err = s.db.ExecContext(ctx, s.query(`INSERT INTO app_scim_targets(app_kind,app_id,base_url,token,enabled,remove_action) VALUES($1,$2,$3,$4,$5,$6)
			ON CONFLICT(app_kind,app_id) DO UPDATE SET base_url=$3,token=$4,enabled=$5,remove_action=$6,updated_at=CURRENT_TIMESTAMP`), kind, id, baseURL, sealed, enabled, removeAction)
	}
	if err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "app_scim.configured", remote, map[string]any{"app_kind": kind, "app_id": id, "enabled": enabled, "remove_action": removeAction})
}

// ClearAppSCIMTarget removes the provisioning configuration and what NativeSSO remembers having provisioned. Nothing is
// changed in the application.
func (s *Store) ClearAppSCIMTarget(ctx context.Context, actorID, kind, id, remote string) error {
	if err := s.requireCoversPermissions(ctx, []string{"users.read"}); err != nil {
		return err
	}
	for _, table := range []string{"app_scim_targets", "app_scim_links"} {
		if _, err := s.db.ExecContext(ctx, s.query(`DELETE FROM `+table+` WHERE app_kind=$1 AND app_id=$2`), kind, id); err != nil {
			return err
		}
	}
	return s.Audit(ctx, actorID, "app_scim.cleared", remote, map[string]any{"app_kind": kind, "app_id": id})
}

func (s *Store) loadSCIMTarget(ctx context.Context, kind, id string) (scimclient.Target, domain.AppSCIMTarget, error) {
	meta, err := s.AppSCIMTarget(ctx, kind, id)
	if err != nil {
		return scimclient.Target{}, meta, err
	}
	if meta.BaseURL == "" {
		return scimclient.Target{}, meta, fmt.Errorf("provisioning is not set up for this application")
	}
	var sealed string
	if err = s.db.QueryRowContext(ctx, s.query(`SELECT token FROM app_scim_targets WHERE app_kind=$1 AND app_id=$2`), kind, id).Scan(&sealed); err != nil {
		return scimclient.Target{}, meta, err
	}
	token, err := s.openSecret("App SCIM token:"+kind+":"+id, sealed)
	if err != nil {
		return scimclient.Target{}, meta, err
	}
	return scimclient.Target{BaseURL: meta.BaseURL, Token: token}, meta, nil
}

// TestAppSCIMTarget checks the saved address and token against the application.
func (s *Store) TestAppSCIMTarget(ctx context.Context, kind, id string) (string, error) {
	target, _, err := s.loadSCIMTarget(ctx, kind, id)
	if err != nil {
		return "", err
	}
	if target.Token == "" {
		return "", fmt.Errorf("a bearer token is required")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	return scimclient.Test(ctx, target)
}

// ---- desired state ----

type scimUser struct {
	scimclient.User
	local string
}

type scimGroup struct {
	local, name string
	members     []string // local user ids
}

type scimLink struct {
	remoteID, name, fingerprint, state, lastError string
	attempts                                      int
	nextAttempt                                   sql.NullTime
}

type scimState struct {
	appActive bool
	users     map[string]scimUser
	groups    map[string]scimGroup
	links     map[string]scimLink // "user|id" or "group|id"
}

func fingerprintOf(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

func (u scimUser) fingerprint() string {
	return fingerprintOf(u.UserName, u.DisplayName, u.Email, fmt.Sprint(u.Active))
}

// scimStateFor works out what the application should hold now and what NativeSSO believes it holds.
func (s *Store) scimStateFor(ctx context.Context, kind, id string) (scimState, error) {
	st := scimState{users: map[string]scimUser{}, groups: map[string]scimGroup{}, links: map[string]scimLink{}}
	access, err := s.AppAccess(ctx, kind, id)
	if err != nil {
		return st, err
	}
	st.appActive = access.Active
	if access.Active {
		users, err := s.ListUsers(ctx)
		if err != nil {
			return st, err
		}
		for _, u := range users {
			if !u.Active {
				continue
			}
			decision, derr := s.decide(ctx, u.ID, access)
			if derr != nil {
				return st, derr
			}
			if decision.Allowed {
				name := u.DisplayName
				if name == "" {
					name = u.Username
				}
				st.users[u.ID] = scimUser{User: scimclient.User{ExternalID: u.ID, UserName: u.Username, DisplayName: name, Email: u.Email, Active: true}, local: u.ID}
			}
		}
		rows, err := s.db.QueryContext(ctx, `SELECT g.id,g.name,m.user_id FROM group_memberships m JOIN groups g ON g.id=m.group_id ORDER BY lower(g.name),m.user_id`)
		if err != nil {
			return st, err
		}
		for rows.Next() {
			var gid, name, uid string
			if err = rows.Scan(&gid, &name, &uid); err != nil {
				rows.Close()
				return st, err
			}
			if _, ok := st.users[uid]; !ok {
				continue
			}
			g := st.groups[gid]
			g.local, g.name = gid, name
			g.members = append(g.members, uid)
			st.groups[gid] = g
		}
		rows.Close()
	}
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT resource,local_id,remote_id,name,fingerprint,state,attempts,last_error,next_attempt_at FROM app_scim_links WHERE app_kind=$1 AND app_id=$2`), kind, id)
	if err != nil {
		return st, err
	}
	defer rows.Close()
	for rows.Next() {
		var resource, local string
		var l scimLink
		if err = rows.Scan(&resource, &local, &l.remoteID, &l.name, &l.fingerprint, &l.state, &l.attempts, &l.lastError, &l.nextAttempt); err != nil {
			return st, err
		}
		st.links[resource+"|"+local] = l
	}
	return st, rows.Err()
}

type scimPlan struct {
	create, update, reactivate, remove []scimUser // remove: local id and last known name only
	groupsCreate, groupsUpdate         []scimGroup
	groupsDelete                       []string
	held                               bool
}

func sortedUsers(m map[string]scimUser) []scimUser {
	out := make([]scimUser, 0, len(m))
	for _, u := range m {
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].UserName) < strings.ToLower(out[j].UserName) })
	return out
}

// planFor compares the desired state with the links. now decides which failing items are due for another try; force
// ignores that.
func planFor(st scimState, removeIsGuarded bool, now time.Time, force bool) scimPlan {
	var p scimPlan
	due := func(l scimLink) bool { return force || !l.nextAttempt.Valid || !l.nextAttempt.Time.After(now) }
	for _, u := range sortedUsers(st.users) {
		l, ok := st.links["user|"+u.local]
		switch {
		case !ok || l.remoteID == "": // never provisioned, or the first attempt failed and is waiting to be retried
			if !ok || due(l) {
				p.create = append(p.create, u)
			}
		case l.state == "deactivated":
			if due(l) {
				p.reactivate = append(p.reactivate, u)
			}
		case l.fingerprint != u.fingerprint() || l.lastError != "":
			if due(l) {
				p.update = append(p.update, u)
			}
		}
	}
	active := 0
	var gone []scimUser
	for key, l := range st.links {
		resource, local, _ := strings.Cut(key, "|")
		if resource != "user" || l.state != "active" {
			continue
		}
		active++
		if _, wanted := st.users[local]; !wanted {
			gone = append(gone, scimUser{User: scimclient.User{UserName: l.name, DisplayName: l.name}, local: local})
		}
	}
	sort.Slice(gone, func(i, j int) bool { return gone[i].local < gone[j].local })
	// Most of the accounts disappearing at once almost always means a wrong access setting or a paused source, not a real
	// departure of most of the organisation: hold the removals back and say so.
	if removeIsGuarded && len(gone) > 2 && len(gone)*2 > active {
		p.held = true
	} else {
		p.remove = gone
	}
	gids := make([]string, 0, len(st.groups))
	for gid := range st.groups {
		gids = append(gids, gid)
	}
	sort.Strings(gids)
	for _, gid := range gids {
		g := st.groups[gid]
		if l, ok := st.links["group|"+gid]; !ok || l.remoteID == "" {
			if !ok || due(l) {
				p.groupsCreate = append(p.groupsCreate, g)
			}
		} else {
			p.groupsUpdate = append(p.groupsUpdate, g) // membership is compared against remote ids when applied
		}
	}
	for key := range st.links {
		resource, local, _ := strings.Cut(key, "|")
		if resource == "group" {
			if _, wanted := st.groups[local]; !wanted {
				p.groupsDelete = append(p.groupsDelete, local)
			}
		}
	}
	sort.Strings(p.groupsDelete)
	return p
}

func planSummary(p scimPlan) domain.AppSCIMPlan {
	out := domain.AppSCIMPlan{UsersCreate: len(p.create), UsersUpdate: len(p.update), UsersReactivate: len(p.reactivate), UsersRemove: len(p.remove),
		GroupsCreate: len(p.groupsCreate), GroupsUpdate: len(p.groupsUpdate), GroupsDelete: len(p.groupsDelete), Held: p.held}
	for i, u := range p.create {
		if i < 10 {
			out.SampleCreate = append(out.SampleCreate, u.UserName)
		}
	}
	for i, u := range p.remove {
		if i < 10 {
			out.SampleRemove = append(out.SampleRemove, u.UserName)
		}
	}
	return out
}

// PreviewAppSCIM says what a synchronization would do now, without contacting the application.
func (s *Store) PreviewAppSCIM(ctx context.Context, kind, id string) (domain.AppSCIMPlan, error) {
	st, err := s.scimStateFor(ctx, kind, id)
	if err != nil {
		return domain.AppSCIMPlan{}, err
	}
	if !st.appActive {
		return domain.AppSCIMPlan{}, nil
	}
	return planSummary(planFor(st, true, time.Now(), true)), nil
}

// AppSCIMFailures lists what the last synchronization could not do.
func (s *Store) AppSCIMFailures(ctx context.Context, kind, id string) ([]domain.AppSCIMFailure, error) {
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT resource,local_id,name,last_error,attempts,next_attempt_at FROM app_scim_links WHERE app_kind=$1 AND app_id=$2 AND last_error<>'' ORDER BY name`), kind, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.AppSCIMFailure
	for rows.Next() {
		var f domain.AppSCIMFailure
		var next sql.NullTime
		if err = rows.Scan(&f.Resource, &f.LocalID, &f.Name, &f.Error, &f.Attempts, &next); err != nil {
			return nil, err
		}
		if next.Valid {
			v := next.Time
			f.NextAttempt = &v
		}
		out = append(out, f)
	}
	return out, rows.Err()
}
