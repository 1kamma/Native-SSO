package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"net/url"
	"strings"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/safehttp"
)

const proxyLoginLifetime = 10 * time.Minute

// ProxyHost extracts the lower-case host[:port] an external URL is served on.
func ProxyHost(external string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(external))
	if err != nil || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("external URL must be a bare origin such as https://app.example.com")
	}
	if err = safehttp.CheckURL(external); err != nil {
		return "", err
	}
	return strings.ToLower(u.Host), nil
}

// sameProxyHost compares two host[:port] values ignoring case, a trailing dot and a default port (80 or 443).
func sameProxyHost(a, b string) bool {
	norm := func(v string) string {
		v = strings.ToLower(strings.TrimSpace(v))
		for _, port := range []string{":443", ":80"} {
			v = strings.TrimSuffix(v, port)
		}
		return strings.TrimSuffix(v, ".")
	}
	return norm(a) == norm(b)
}

func (s *Store) CreateProxyApp(ctx context.Context, actorID string, app domain.ProxyApp, issuer, remote string) error {
	app.Name = strings.TrimSpace(app.Name)
	if app.Name == "" || len(app.Name) > 100 {
		return fmt.Errorf("name must contain 1 to 100 characters")
	}
	host, err := ProxyHost(app.ExternalURL)
	if err != nil {
		return err
	}
	// The proxy forwards every request for its host before the IdP's own routes, so a host the IdP answers on
	// (its issuer or a brand hostname) would hand logins to the upstream.
	own := func(v string) bool { return sameProxyHost(v, host) }
	if iu, perr := url.Parse(issuer); perr == nil && issuer != "" && own(iu.Host) {
		return fmt.Errorf("the application cannot be served on the NativeSSO host itself")
	}
	if rows, qerr := s.db.QueryContext(ctx, `SELECT host FROM brand_profiles WHERE host<>''`); qerr == nil {
		clash := false
		for rows.Next() {
			var brandHost string
			if rows.Scan(&brandHost) == nil && own(brandHost) {
				clash = true
			}
		}
		rows.Close()
		if clash {
			return fmt.Errorf("the application cannot be served on a NativeSSO brand hostname")
		}
	}
	if app.Mode != "forward" && app.Mode != "proxy" {
		return fmt.Errorf("mode must be forward or proxy")
	}
	app.UpstreamURL = strings.TrimSpace(app.UpstreamURL)
	if app.Mode == "proxy" {
		u, perr := url.Parse(app.UpstreamURL)
		if perr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
			return fmt.Errorf("proxy mode needs an upstream http(s) URL without credentials")
		}
	} else {
		app.UpstreamURL = ""
	}
	if app.SessionHours == 0 {
		app.SessionHours = 8
	}
	if app.SessionHours < 1 || app.SessionHours > 720 {
		return fmt.Errorf("session length must be between 1 and 720 hours")
	}
	if app.RequiredGroupID != "" {
		var n int
		if err = s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM groups WHERE id=$1`), app.RequiredGroupID).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("the required group does not exist")
		}
	}
	id, err := randomUUID()
	if err != nil {
		return err
	}
	external := strings.TrimRight(strings.TrimSpace(app.ExternalURL), "/")
	// A required group becomes a group assignment in the shared application access model.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO proxy_apps(id,name,external_url,host,mode,upstream_url,required_group_id,session_hours) VALUES($1,$2,$3,$4,$5,$6,'',$7)`), id, app.Name, external, host, app.Mode, app.UpstreamURL, app.SessionHours); err != nil {
		return err
	}
	if err = s.restrictNewApp(ctx, tx, domain.AppProxy, id); err != nil {
		return err
	}
	if app.RequiredGroupID != "" {
		if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO app_access_assignments(app_kind,app_id,group_id) VALUES('proxy',$1,$2)`), id, app.RequiredGroupID); err != nil {
			return err
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "proxy_app.created", remote, map[string]any{"app_id": id, "host": host, "mode": app.Mode})
}

const proxyColumns = `a.id,a.name,a.external_url,a.host,a.mode,a.upstream_url,a.required_group_id,COALESCE(g.name,''),a.session_hours,a.active`

func scanProxyApp(row interface{ Scan(...any) error }) (domain.ProxyApp, error) {
	var a domain.ProxyApp
	err := row.Scan(&a.ID, &a.Name, &a.ExternalURL, &a.Host, &a.Mode, &a.UpstreamURL, &a.RequiredGroupID, &a.RequiredGroupName, &a.SessionHours, &a.Active)
	return a, err
}

func (s *Store) ListProxyApps(ctx context.Context) ([]domain.ProxyApp, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+proxyColumns+` FROM proxy_apps a LEFT JOIN groups g ON g.id=a.required_group_id ORDER BY lower(a.name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ProxyApp
	for rows.Next() {
		a, err := scanProxyApp(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ProxyAppByHost finds an active application by the host a request arrived on.
func (s *Store) ProxyAppByHost(ctx context.Context, host string) (domain.ProxyApp, error) {
	return scanProxyApp(s.db.QueryRowContext(ctx, s.query(`SELECT `+proxyColumns+` FROM proxy_apps a LEFT JOIN groups g ON g.id=a.required_group_id WHERE lower(a.host)=lower($1) AND a.active=true`), host))
}

func (s *Store) ProxyAppByID(ctx context.Context, id string) (domain.ProxyApp, error) {
	return scanProxyApp(s.db.QueryRowContext(ctx, s.query(`SELECT `+proxyColumns+` FROM proxy_apps a LEFT JOIN groups g ON g.id=a.required_group_id WHERE a.id=$1 AND a.active=true`), id))
}

func (s *Store) SetProxyAppActive(ctx context.Context, actorID, id string, active bool, remote string) error {
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE proxy_apps SET active=$1 WHERE id=$2`), active, id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("application not found")
	}
	if !active {
		_, _ = s.db.ExecContext(ctx, s.query(`DELETE FROM proxy_sessions WHERE app_id=$1`), id)
	}
	return s.Audit(ctx, actorID, "proxy_app.status_changed", remote, map[string]any{"app_id": id, "active": active})
}

func (s *Store) DeleteProxyApp(ctx context.Context, actorID, id, remote string) error {
	result, err := s.db.ExecContext(ctx, s.query(`DELETE FROM proxy_apps WHERE id=$1`), id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("application not found")
	}
	if err = s.deleteAppAccess(ctx, s.db, domain.AppProxy, id); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "proxy_app.deleted", remote, map[string]any{"app_id": id})
}

// ProxyUserAllowed reports whether a user may use a proxy application under
// the shared application access model.
func (s *Store) ProxyUserAllowed(ctx context.Context, app domain.ProxyApp, userID string) (bool, error) {
	decision, err := s.CheckAppAccess(ctx, userID, domain.AppProxy, app.ID)
	if err != nil {
		return false, nil
	}
	return decision.Allowed, nil
}

func hash(value string) []byte { d := sha256.Sum256([]byte(value)); return d[:] }

// CreateProxyLogin starts a sign-in for an application and returns its state.
func (s *Store) CreateProxyLogin(ctx context.Context, appID, returnPath string) (string, error) {
	state, err := randomToken(32)
	if err != nil {
		return "", err
	}
	_, err = s.db.ExecContext(ctx, s.query(`INSERT INTO proxy_logins(state_hash,app_id,return_path,expires_at) VALUES($1,$2,$3,$4)`), hash(state), appID, returnPath, time.Now().UTC().Add(proxyLoginLifetime))
	return state, err
}

// AuthorizeProxyLogin records that userID may complete the flow and returns the
// one-time code to hand back to the application's host.
//
// idpSessionToken is the user's NativeSSO session that approved the sign-in. The application session is bound to it
// (see ProxySessionUser): signing out, revoking or losing that session, or its idle or absolute expiry, ends the
// application session too, so a stolen application cookie or a shared kiosk does not outlive the sign-in it came from.
func (s *Store) AuthorizeProxyLogin(ctx context.Context, state, appID, userID, idpSessionToken string) (string, error) {
	code, err := randomToken(32)
	if err != nil {
		return "", err
	}
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE proxy_logins SET code_hash=$1,user_id=$2 WHERE state_hash=$3 AND app_id=$4 AND code_hash IS NULL AND expires_at>$5`), hash(code), userID, hash(state), appID, time.Now().UTC())
	if err != nil {
		return "", err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return "", fmt.Errorf("unknown or expired sign-in")
	}
	if idpSessionToken != "" {
		if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO proxy_login_origin(state_hash,idp_session_hash) VALUES($1,$2) ON CONFLICT(state_hash) DO UPDATE SET idp_session_hash=excluded.idp_session_hash`), hash(state), hash(idpSessionToken)); err != nil {
			return "", err
		}
	}
	return code, nil
}

// ConsumeProxyLogin exchanges state and code (once) for a session on the application.
func (s *Store) ConsumeProxyLogin(ctx context.Context, state, code, appID string, lifetime time.Duration) (token, returnPath string, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", "", err
	}
	defer tx.Rollback()
	var userID string
	var expires time.Time
	if err = tx.QueryRowContext(ctx, s.query(`SELECT user_id,return_path,expires_at FROM proxy_logins WHERE state_hash=$1 AND code_hash=$2 AND app_id=$3`), hash(state), hash(code), appID).Scan(&userID, &returnPath, &expires); err != nil {
		return "", "", fmt.Errorf("unknown or used sign-in")
	}
	result, err := tx.ExecContext(ctx, s.query(`DELETE FROM proxy_logins WHERE state_hash=$1`), hash(state))
	if err != nil {
		return "", "", err
	}
	if n, _ := result.RowsAffected(); n != 1 || !expires.After(time.Now().UTC()) {
		return "", "", fmt.Errorf("unknown or used sign-in")
	}
	if token, err = randomToken(32); err != nil {
		return "", "", err
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO proxy_sessions(token_hash,app_id,user_id,expires_at) VALUES($1,$2,$3,$4)`), hash(token), appID, userID, time.Now().UTC().Add(lifetime)); err != nil {
		return "", "", err
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO proxy_session_origin(token_hash,idp_session_hash) SELECT $1,idp_session_hash FROM proxy_login_origin WHERE state_hash=$2`), hash(token), hash(state)); err != nil {
		return "", "", err
	}
	if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM proxy_login_origin WHERE state_hash=$1`), hash(state)); err != nil {
		return "", "", err
	}
	if err = tx.Commit(); err != nil {
		return "", "", err
	}
	_ = s.Audit(ctx, userID, "outpost.session_created", "", map[string]any{"app_id": appID})
	return token, returnPath, nil
}

// ProxySessionUser resolves an application session token to its user. The
// session must belong to appID, be unexpired, and the user must still be active.
func (s *Store) ProxySessionUser(ctx context.Context, token, appID string) (domain.User, error) {
	var u domain.User
	// The IdP session's idle timeout applies too: an idle session is only deleted when its cookie is next presented,
	// so an application session must not outlive it just because nobody came back. Sessions without an origin
	// (created before the origin was recorded) are no longer accepted.
	now := time.Now().UTC()
	idleCutoff := time.Unix(0, 0).UTC() // no idle limit
	if ss, err := s.SessionSettings(ctx); err == nil && ss.IdleTimeoutMinutes > 0 {
		idleCutoff = now.Add(-time.Duration(ss.IdleTimeoutMinutes) * time.Minute)
	}
	err := s.db.QueryRowContext(ctx, s.query(`SELECT u.id,u.username,u.email,u.display_name,u.is_admin,u.active,u.created_at FROM proxy_sessions p JOIN users u ON u.id=p.user_id WHERE p.token_hash=$1 AND p.app_id=$2 AND p.expires_at>$3 AND u.active=true
		AND EXISTS (SELECT 1 FROM proxy_session_origin o JOIN sessions s ON s.token_hash=o.idp_session_hash WHERE o.token_hash=p.token_hash AND s.expires_at>$3
		     AND NOT EXISTS (SELECT 1 FROM session_idle i WHERE i.session_hash=s.token_hash AND i.idle_reset_at IS NOT NULL AND i.idle_reset_at<$4))`), hash(token), appID, now, idleCutoff).
		Scan(&u.ID, &u.Username, &u.Email, &u.DisplayName, &u.IsAdmin, &u.Active, &u.CreatedAt)
	if err == sql.ErrNoRows {
		return u, fmt.Errorf("no session")
	}
	return u, err
}

func (s *Store) DeleteProxySession(ctx context.Context, token string) error {
	_, err := s.db.ExecContext(ctx, s.query(`DELETE FROM proxy_sessions WHERE token_hash=$1`), hash(token))
	return err
}

// ProxySessionMeetsAccess re-checks, on every use of an application session, the sign-in method and assurance
// (MFA, passkey) the application currently requires against the NativeSSO session the application session came
// from. Raising an application's requirement therefore takes effect for sessions already open (FE-11). A session
// without a recorded origin cannot be evaluated and is left to ProxyUserAllowed.
func (s *Store) ProxySessionMeetsAccess(ctx context.Context, token string, app domain.ProxyApp, userID string) (bool, error) {
	decision, err := s.CheckAppAccess(ctx, userID, domain.AppProxy, app.ID)
	if err != nil || !decision.Allowed {
		return false, nil
	}
	if decision.Requirement == domain.AuthAny && len(decision.Methods) == 0 {
		return true, nil
	}
	var authMethod, source string
	var mfaAt sql.NullTime
	err = s.db.QueryRowContext(ctx, s.query(`SELECT COALESCE(a.auth_method,'unknown'),a.mfa_at,COALESCE(src.source,'') FROM proxy_session_origin o LEFT JOIN session_assurance a ON a.session_hash=o.idp_session_hash LEFT JOIN session_sources src ON src.session_hash=o.idp_session_hash WHERE o.token_hash=$1`), hash(token)).Scan(&authMethod, &mfaAt, &source)
	if err == sql.ErrNoRows {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if len(decision.Methods) > 0 {
		ok := false
		for _, m := range decision.Methods {
			if m == source || (m == "passkey" && authMethod == "passkey" && mfaAt.Valid) {
				ok = true
			}
		}
		if !ok {
			return false, nil
		}
	}
	switch decision.Requirement {
	case domain.AuthMFA:
		return mfaAt.Valid, nil
	case domain.AuthPasskey:
		return mfaAt.Valid && authMethod == "passkey", nil
	}
	return true, nil
}
