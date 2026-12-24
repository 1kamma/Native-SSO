package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/scimclient"
)

var appSCIMLocks sync.Map // "kind:id" -> *sync.Mutex: one synchronization of an application at a time in this process

func lockAppSCIM(kind, id string) func() {
	m, _ := appSCIMLocks.LoadOrStore(kind+":"+id, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

func (s *Store) saveSCIMLink(ctx context.Context, kind, id, resource, local, remoteID, name, fingerprint, state string) {
	_, _ = s.db.ExecContext(ctx, s.query(`INSERT INTO app_scim_links(app_kind,app_id,resource,local_id,remote_id,name,fingerprint,state,attempts,last_error,next_attempt_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,0,'',NULL)
		ON CONFLICT(app_kind,app_id,resource,local_id) DO UPDATE SET remote_id=$5,name=$6,fingerprint=$7,state=$8,attempts=0,last_error='',next_attempt_at=NULL`), kind, id, resource, local, remoteID, name, fingerprint, state)
}

// failSCIMLink records a failure and when the next attempt is due, keeping what is already known about the resource.
func (s *Store) failSCIMLink(ctx context.Context, kind, id, resource, local, name string, prev scimLink, message string) {
	if len(message) > 500 {
		message = message[:500]
	}
	attempts := prev.attempts + 1
	next := time.Now().UTC().Add(scimBackoff(attempts))
	state := prev.state
	if state == "" {
		state = "active"
	}
	_, _ = s.db.ExecContext(ctx, s.query(`INSERT INTO app_scim_links(app_kind,app_id,resource,local_id,remote_id,name,fingerprint,state,attempts,last_error,next_attempt_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		ON CONFLICT(app_kind,app_id,resource,local_id) DO UPDATE SET name=$6,attempts=$9,last_error=$10,next_attempt_at=$11`), kind, id, resource, local, prev.remoteID, name, prev.fingerprint, state, attempts, message, next)
}

func (s *Store) deleteSCIMLink(ctx context.Context, kind, id, resource, local string) {
	_, _ = s.db.ExecContext(ctx, s.query(`DELETE FROM app_scim_links WHERE app_kind=$1 AND app_id=$2 AND resource=$3 AND local_id=$4`), kind, id, resource, local)
}

// SyncAppSCIM brings the application's accounts in line with who may use it. force retries items that are waiting out a
// back-off. It returns what was planned and how many items failed; an error means the run could not happen at all (not
// set up, switched off, token unreadable) or gave up because the application was unreachable.
func (s *Store) SyncAppSCIM(ctx context.Context, kind, id string, force bool) (domain.AppSCIMPlan, error) {
	unlock := lockAppSCIM(kind, id)
	defer unlock()
	target, meta, err := s.loadSCIMTarget(ctx, kind, id)
	if err != nil {
		return domain.AppSCIMPlan{}, err
	}
	if !meta.Enabled {
		return domain.AppSCIMPlan{}, fmt.Errorf("provisioning is switched off for this application")
	}
	if target.Token == "" {
		return domain.AppSCIMPlan{}, fmt.Errorf("a bearer token is required")
	}
	ctx, cancel := context.WithTimeout(ctx, scimRunTimeout)
	defer cancel()
	st, err := s.scimStateFor(ctx, kind, id)
	if err != nil {
		return domain.AppSCIMPlan{}, err
	}
	finish := func(status string, plan domain.AppSCIMPlan) {
		_, _ = s.db.ExecContext(context.WithoutCancel(ctx), s.query(`UPDATE app_scim_targets SET last_sync_at=$3,last_status=$4 WHERE app_kind=$1 AND app_id=$2`), kind, id, time.Now().UTC(), status)
		_ = s.Audit(context.WithoutCancel(ctx), actorUserID(ctx), "app_scim.synchronized", "", map[string]any{"app_kind": kind, "app_id": id, "status": status,
			"users_created": plan.UsersCreate, "users_updated": plan.UsersUpdate, "users_reactivated": plan.UsersReactivate, "users_removed": plan.UsersRemove,
			"groups_created": plan.GroupsCreate, "groups_updated": plan.GroupsUpdate, "groups_deleted": plan.GroupsDelete, "failed": plan.Failed, "held": plan.Held})
	}
	if !st.appActive {
		// A paused application has nobody with access, which must not be read as "remove everyone".
		finish("the application is disabled: nothing was changed", domain.AppSCIMPlan{})
		return domain.AppSCIMPlan{}, nil
	}
	plan := planFor(st, true, time.Now(), force)
	result := domain.AppSCIMPlan{Held: plan.held}
	addError := func(format string, args ...any) {
		result.Failed++
		if len(result.Errors) < 10 {
			result.Errors = append(result.Errors, fmt.Sprintf(format, args...))
		}
	}
	remoteOf := map[string]string{}
	for key, l := range st.links {
		if resource, local, _ := strings.Cut(key, "|"); resource == "user" && l.remoteID != "" && l.state == "active" {
			remoteOf[local] = l.remoteID
		}
	}
	operations, transport, gaveUp := 0, 0, false
	// attempt runs one operation under the run's limits and reports whether it succeeded.
	attempt := func(resource, local, name string, prev scimLink, op func() error) bool {
		if gaveUp || operations >= scimMaxOperations {
			return false
		}
		operations++
		err := op()
		if err == nil {
			transport = 0
			return true
		}
		var e *scimclient.Error
		if errors.As(err, &e) && e.Transport {
			if transport++; transport >= scimMaxTransport {
				gaveUp = true
			}
		} else {
			transport = 0
		}
		s.failSCIMLink(ctx, kind, id, resource, local, name, prev, err.Error())
		addError("%s: %v", name, err)
		return false
	}

	for _, u := range plan.create {
		var remote string
		prev := st.links["user|"+u.local]
		if attempt("user", u.local, u.UserName, prev, func() (e error) { remote, e = scimclient.CreateUser(ctx, target, u.User); return }) {
			s.saveSCIMLink(ctx, kind, id, "user", u.local, remote, u.UserName, u.fingerprint(), "active")
			remoteOf[u.local] = remote
			result.UsersCreate++
		}
	}
	for _, u := range append(append([]scimUser{}, plan.update...), plan.reactivate...) {
		prev := st.links["user|"+u.local]
		if attempt("user", u.local, u.UserName, prev, func() error { return scimclient.UpdateUser(ctx, target, prev.remoteID, u.User) }) {
			s.saveSCIMLink(ctx, kind, id, "user", u.local, prev.remoteID, u.UserName, u.fingerprint(), "active")
			remoteOf[u.local] = prev.remoteID
			if prev.state == "deactivated" {
				result.UsersReactivate++
			} else {
				result.UsersUpdate++
			}
		}
	}
	// groups: members are the remote ids of the provisioned users
	for _, g := range append(append([]scimGroup{}, plan.groupsCreate...), plan.groupsUpdate...) {
		var ids []string
		for _, m := range g.members {
			if r, ok := remoteOf[m]; ok {
				ids = append(ids, r)
			}
		}
		sort.Strings(ids)
		fp := fingerprintOf(append([]string{g.name}, ids...)...)
		prev, linked := st.links["group|"+g.local]
		grp := scimclient.Group{ExternalID: g.local, DisplayName: g.name, MemberRemoteIDs: ids}
		if linked && prev.remoteID != "" {
			if prev.fingerprint == fp && prev.lastError == "" {
				continue
			}
			if attempt("group", g.local, g.name, prev, func() error { return scimclient.UpdateGroup(ctx, target, prev.remoteID, grp) }) {
				s.saveSCIMLink(ctx, kind, id, "group", g.local, prev.remoteID, g.name, fp, "active")
				result.GroupsUpdate++
			}
			continue
		}
		var remote string
		if attempt("group", g.local, g.name, prev, func() (e error) { remote, e = scimclient.CreateGroup(ctx, target, grp); return }) {
			s.saveSCIMLink(ctx, kind, id, "group", g.local, remote, g.name, fp, "active")
			result.GroupsCreate++
		}
	}
	// removals last, so nobody is cut off by a failure earlier in the run
	for _, u := range plan.remove {
		prev := st.links["user|"+u.local]
		name := prev.name
		if st.links["user|"+u.local].remoteID == "" {
			s.deleteSCIMLink(ctx, kind, id, "user", u.local)
			continue
		}
		if meta.RemoveAction == "delete" {
			if attempt("user", u.local, name, prev, func() error { return scimclient.DeleteUser(ctx, target, prev.remoteID) }) {
				s.deleteSCIMLink(ctx, kind, id, "user", u.local)
				result.UsersRemove++
			}
		} else if attempt("user", u.local, name, prev, func() error {
			return scimclient.DeactivateUser(ctx, target, scimclient.User{ExternalID: u.local, UserName: name, DisplayName: name}, prev.remoteID)
		}) {
			s.saveSCIMLink(ctx, kind, id, "user", u.local, prev.remoteID, name, "", "deactivated")
			result.UsersRemove++
		}
	}
	for _, gid := range plan.groupsDelete {
		prev := st.links["group|"+gid]
		if prev.remoteID == "" {
			s.deleteSCIMLink(ctx, kind, id, "group", gid)
			continue
		}
		if attempt("group", gid, prev.name, prev, func() error { return scimclient.DeleteGroup(ctx, target, prev.remoteID) }) {
			s.deleteSCIMLink(ctx, kind, id, "group", gid)
			result.GroupsDelete++
		}
	}
	result.SampleCreate, result.SampleRemove = planSummary(plan).SampleCreate, planSummary(plan).SampleRemove
	status := fmt.Sprintf("%d created, %d updated, %d reactivated, %d removed; groups %d created, %d updated, %d deleted", result.UsersCreate, result.UsersUpdate, result.UsersReactivate, result.UsersRemove, result.GroupsCreate, result.GroupsUpdate, result.GroupsDelete)
	if result.Failed > 0 {
		status += fmt.Sprintf("; %d failed", result.Failed)
	}
	if plan.held {
		status += fmt.Sprintf("; removing %d accounts was held back because it is most of them (check the access settings, then sync again)", len(planFor(st, false, time.Now(), force).remove))
	}
	if gaveUp {
		status = "the application could not be reached; gave up after repeated failures. " + status
	}
	if operations >= scimMaxOperations {
		status += "; stopped at the per-run limit, the rest follows on the next run"
	}
	finish(status, result)
	if gaveUp {
		return result, fmt.Errorf("the application could not be reached")
	}
	return result, nil
}

// SyncAppSCIMNow is "sync now" from the administration page: items waiting out a back-off are tried again too.
func (s *Store) SyncAppSCIMNow(ctx context.Context, kind, id string) (domain.AppSCIMPlan, error) {
	return s.SyncAppSCIM(ctx, kind, id, true)
}

// runAppProvisioning is the scheduled task: every enabled application is synchronized.
func (s *Store) runAppProvisioning(ctx context.Context, _ int) (string, error) {
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT app_kind,app_id FROM app_scim_targets WHERE enabled=$1`), true)
	if err != nil {
		return "", err
	}
	var targets [][2]string
	for rows.Next() {
		var k [2]string
		if err = rows.Scan(&k[0], &k[1]); err != nil {
			rows.Close()
			return "", err
		}
		targets = append(targets, k)
	}
	rows.Close()
	failed, items := 0, 0
	for _, k := range targets {
		plan, syncErr := s.SyncAppSCIM(ctx, k[0], k[1], false)
		items += plan.Failed
		if syncErr != nil && !errors.Is(syncErr, sql.ErrNoRows) {
			failed++
		}
	}
	if failed > 0 {
		return "", fmt.Errorf("%d of %d applications could not be synchronized; see Provisioning", failed, len(targets))
	}
	return fmt.Sprintf("synchronized %d applications (%d items failed and will be retried)", len(targets), items), nil
}
