package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"

	"nativesso/internal/domain"
)

// Protection of the endpoints an application's tokens and assertions are sent to (FE-13). Whoever can change an ACS
// URL, a redirect URI or a request-signing certificate can have an administrator's browser deliver the
// administrator's assertion or code to a server they control. How hard that is made is a per-application level:
//
//	audit   the change is allowed and recorded.
//	stepup  the change needs a fresh sign-in (default).
//	rights  as stepup, and if any administrator can use the application only an administrator may change it.
const (
	ProtectionAudit  = "audit"
	ProtectionStepUp = "stepup"
	ProtectionRights = "rights"
)

// ErrFreshAuthRequired means the change needs a recent sign-in or step-up.
var ErrFreshAuthRequired = errors.New("this change needs a fresh sign-in: complete step-up authentication (or sign in again), then repeat it")

type freshAuthKey struct{}

// WithFreshAuth records whether the request's session signed in or stepped up recently. Only the web layer knows.
func WithFreshAuth(ctx context.Context, fresh bool) context.Context {
	return context.WithValue(ctx, freshAuthKey{}, fresh)
}

func freshAuthFrom(ctx context.Context) bool {
	fresh, _ := ctx.Value(freshAuthKey{}).(bool)
	return fresh
}

// EndpointProtection returns the level of an application, "stepup" when none was set.
func (s *Store) EndpointProtection(ctx context.Context, kind, appID string) (string, error) {
	var level string
	err := s.db.QueryRowContext(ctx, s.query(`SELECT level FROM app_endpoint_protection WHERE kind=$1 AND app_id=$2`), kind, appID).Scan(&level)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ProtectionStepUp, nil
		}
		return "", err
	}
	return level, nil
}

// EndpointProtections returns every explicitly set level, keyed "kind:id".
func (s *Store) EndpointProtections(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT kind,app_id,level FROM app_endpoint_protection`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var kind, id, level string
		if err = rows.Scan(&kind, &id, &level); err != nil {
			return nil, err
		}
		out[kind+":"+id] = level
	}
	return out, rows.Err()
}

// requireEndpointChange applies the application's protection level to a change of where it sends tokens. what names
// the change for the audit record. A change made with no actor (command line, startup) is trusted. It returns the
// function that records the change: the caller runs it once the change has been written, so the audit trail never
// names a change that was refused later.
func (s *Store) requireEndpointChange(ctx context.Context, actorID, kind, appID, what, remote string) (func(), error) {
	if _, _, trusted, err := s.actorRights(ctx); err != nil {
		return nil, err
	} else if trusted {
		return func() {}, nil
	}
	level, err := s.EndpointProtection(ctx, kind, appID)
	if err != nil {
		return nil, err
	}
	switch level {
	case ProtectionStepUp, ProtectionRights:
		if !freshAuthFrom(ctx) {
			return nil, ErrFreshAuthRequired
		}
	}
	if level == ProtectionRights {
		if exposed, err := s.administratorCanUse(ctx, kind, appID); err != nil {
			return nil, err
		} else if exposed {
			if err = s.requireAdminActor(ctx); err != nil {
				return nil, fmt.Errorf("an administrator can sign in to this application, so only an administrator may change where it sends tokens: %w", err)
			}
		}
	}
	return func() {
		_ = s.Audit(ctx, actorID, "app.endpoint_changed", remote, map[string]any{"kind": kind, "app_id": appID, "change": what, "protection": level})
	}, nil
}

// administratorCanUse reports whether any active administrator (flagged, or through an administrator group,
// nested groups included) is allowed to use the application.
func (s *Store) administratorCanUse(ctx context.Context, kind, appID string) (bool, error) {
	rows, err := s.db.QueryContext(ctx, `WITH RECURSIVE down(id) AS (SELECT group_id FROM admin_groups UNION SELECT c.child_group_id FROM group_parents c JOIN down ON c.parent_group_id=down.id)
		SELECT u.id FROM users u WHERE u.active=true AND (u.is_admin=true OR u.id IN (SELECT gm.user_id FROM group_memberships gm JOIN down ON down.id=gm.group_id))`)
	if err != nil {
		return false, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return false, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return false, err
	}
	for _, id := range ids {
		if decision, derr := s.CheckAppAccess(ctx, id, kind, appID); derr != nil {
			return false, derr
		} else if decision.Allowed {
			return true, nil
		}
	}
	return false, nil
}

// SetEndpointProtection sets an application's level. Lowering or raising it is itself a change of the protection, so
// it must pass the level the application has now.
func (s *Store) SetEndpointProtection(ctx context.Context, actorID, kind, appID, level, remote string) error {
	if level != ProtectionAudit && level != ProtectionStepUp && level != ProtectionRights {
		return fmt.Errorf("unknown protection level")
	}
	if kind != domain.AppOIDC && kind != domain.AppSAML {
		return fmt.Errorf("unknown application kind")
	}
	if _, err := s.App(ctx, kind, appID); err != nil {
		return err
	}
	audit, err := s.requireEndpointChange(ctx, actorID, kind, appID, "protection level to "+level, remote)
	if err != nil {
		return err
	}
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO app_endpoint_protection(kind,app_id,level) VALUES($1,$2,$3) ON CONFLICT(kind,app_id) DO UPDATE SET level=excluded.level`), kind, appID, level); err != nil {
		return err
	}
	audit()
	return nil
}

func sameStrings(a, b []string) bool {
	a, b = append([]string(nil), a...), append([]string(nil), b...)
	sort.Strings(a)
	sort.Strings(b)
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
