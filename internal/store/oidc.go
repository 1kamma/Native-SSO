package store

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/keys"
)

func (s *Store) CreateOIDCClient(ctx context.Context, actorID, name string, redirectURIs []string, confidential bool, remote string) (domain.OIDCClient, string, error) {
	name = strings.TrimSpace(name)
	redirectURIs = cleanRedirectURIs(redirectURIs)
	if name == "" || len(redirectURIs) == 0 {
		return domain.OIDCClient{}, "", fmt.Errorf("name and at least one redirect URI are required")
	}
	for _, raw := range redirectURIs {
		if !validRedirectURI(raw) {
			return domain.OIDCClient{}, "", fmt.Errorf("invalid redirect URI %q", raw)
		}
	}
	id, err := randomToken(24)
	if err != nil {
		return domain.OIDCClient{}, "", err
	}
	var secret string
	var secretHash any
	if confidential {
		secret, err = randomToken(32)
		if err != nil {
			return domain.OIDCClient{}, "", err
		}
		digest := sha256.Sum256([]byte(secret))
		secretHash = digest[:]
	}
	encoded, err := json.Marshal(redirectURIs)
	if err != nil {
		return domain.OIDCClient{}, "", err
	}
	statement := `INSERT INTO oidc_clients(id,name,secret_hash,redirect_uris) VALUES($1,$2,$3,$4)`
	if s.dialect == "postgres" {
		statement = `INSERT INTO oidc_clients(id,name,secret_hash,redirect_uris) VALUES($1,$2,$3,CAST($4 AS jsonb))`
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.OIDCClient{}, "", err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, s.query(statement), id, name, secretHash, string(encoded))
	if err == nil {
		// A new client may ask only for the basic scopes; groups and offline_access (a 30-day refresh token) are granted
		// explicitly on the application page.
		_, err = tx.ExecContext(ctx, s.query(`INSERT INTO oidc_client_scopes(client_id,scopes) VALUES($1,$2)`), id, domain.DefaultClientScopes)
	}
	if err == nil {
		err = s.restrictNewApp(ctx, tx, domain.AppOIDC, id)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		return domain.OIDCClient{}, "", err
	}
	client := domain.OIDCClient{ID: id, Name: name, RedirectURIs: redirectURIs, Confidential: confidential, CreatedAt: time.Now().UTC(), ScopesRestricted: true, AllowedScopes: domain.DefaultClientScopes}
	_ = s.Audit(ctx, actorID, "oidc.client_created", remote, map[string]any{"client_id": id, "name": name})
	return client, secret, nil
}

func (s *Store) ListOIDCClients(ctx context.Context) ([]domain.OIDCClient, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT c.id,c.name,c.redirect_uris,c.secret_hash IS NOT NULL,c.created_at,COALESCE(o.pkce_optional,false),COALESCE(cc.skip_consent,false),sc.scopes,COALESCE(pp.allow_popup,false) FROM oidc_clients c LEFT JOIN oidc_client_options o ON o.client_id=c.id LEFT JOIN oidc_client_consent cc ON cc.client_id=c.id LEFT JOIN oidc_client_scopes sc ON sc.client_id=c.id LEFT JOIN oidc_client_popup pp ON pp.client_id=c.id ORDER BY lower(c.name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var clients []domain.OIDCClient
	for rows.Next() {
		var client domain.OIDCClient
		var redirects []byte
		var scopes sql.NullString
		if err = rows.Scan(&client.ID, &client.Name, &redirects, &client.Confidential, &client.CreatedAt, &client.PKCEOptional, &client.SkipConsent, &scopes, &client.AllowPopupSignIn); err != nil {
			return nil, err
		}
		client.ScopesRestricted, client.AllowedScopes = scopes.Valid, scopes.String
		client.PKCEOptional = client.PKCEOptional && client.Confidential
		if err = json.Unmarshal(redirects, &client.RedirectURIs); err != nil {
			return nil, err
		}
		clients = append(clients, client)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	mappings, err := s.listClaimMappings(ctx)
	if err != nil {
		return nil, err
	}
	for i := range clients {
		clients[i].ClaimMappings = mappings[clients[i].ID]
	}
	return clients, nil
}

func (s *Store) OIDCClient(ctx context.Context, id string) (domain.OIDCClient, error) {
	var client domain.OIDCClient
	var redirects []byte
	var scopes sql.NullString
	err := s.db.QueryRowContext(ctx, s.query(`SELECT c.id,c.name,c.redirect_uris,c.secret_hash IS NOT NULL,c.created_at,COALESCE(o.pkce_optional,false),COALESCE(cc.skip_consent,false),sc.scopes,COALESCE(pp.allow_popup,false) FROM oidc_clients c LEFT JOIN oidc_client_options o ON o.client_id=c.id LEFT JOIN oidc_client_consent cc ON cc.client_id=c.id LEFT JOIN oidc_client_scopes sc ON sc.client_id=c.id LEFT JOIN oidc_client_popup pp ON pp.client_id=c.id WHERE c.id=$1`), id).
		Scan(&client.ID, &client.Name, &redirects, &client.Confidential, &client.CreatedAt, &client.PKCEOptional, &client.SkipConsent, &scopes, &client.AllowPopupSignIn)
	if err != nil {
		return domain.OIDCClient{}, err
	}
	client.ScopesRestricted, client.AllowedScopes = scopes.Valid, scopes.String
	client.PKCEOptional = client.PKCEOptional && client.Confidential
	if err = json.Unmarshal(redirects, &client.RedirectURIs); err != nil {
		return domain.OIDCClient{}, err
	}
	return client, nil
}

// supportedScopes are the scopes the server can grant.
var supportedScopes = map[string]bool{"openid": true, "profile": true, "email": true, "groups": true, "offline_access": true}

// SetOIDCClientScopes sets which scopes a client may be granted. openid is always included. Giving a client a list is
// also how a client that predates the allow-list (which may ask for everything) is brought under it.
func (s *Store) SetOIDCClientScopes(ctx context.Context, actorID, id string, scopes []string, remote string) error {
	if _, err := s.OIDCClient(ctx, id); err != nil {
		return fmt.Errorf("application not found")
	}
	want := map[string]bool{"openid": true}
	for _, scope := range scopes {
		scope = strings.TrimSpace(scope)
		if scope == "" {
			continue
		}
		if !supportedScopes[scope] {
			return fmt.Errorf("unsupported scope %q", scope)
		}
		want[scope] = true
	}
	var list []string
	for _, scope := range []string{"openid", "profile", "email", "groups", "offline_access"} {
		if want[scope] {
			list = append(list, scope)
		}
	}
	joined := strings.Join(list, " ")
	// Releasing group names is directory data: newly granting the groups scope needs users.read (FE-8).
	if want["groups"] {
		var current string
		_ = s.db.QueryRowContext(ctx, s.query(`SELECT scopes FROM oidc_client_scopes WHERE client_id=$1`), id).Scan(&current)
		if !hasScope(current, "groups") {
			if err := s.requireDirectoryDataRight(ctx, "groups"); err != nil {
				return fmt.Errorf("the groups scope releases directory data: it needs the users.read permission")
			}
		}
	}
	if _, err := s.db.ExecContext(ctx, s.query(`INSERT INTO oidc_client_scopes(client_id,scopes) VALUES($1,$2) ON CONFLICT(client_id) DO UPDATE SET scopes=excluded.scopes`), id, joined); err != nil {
		return err
	}
	_ = s.Audit(ctx, actorID, "oidc.client_scopes_changed", remote, map[string]any{"client_id": id, "scopes": joined})
	return nil
}

// SetOIDCClientSkipConsent enables or disables the consent screen bypass for a client.
func (s *Store) SetOIDCClientSkipConsent(ctx context.Context, actorID, id string, skip bool, remote string) error {
	if c, err := s.OIDCClient(ctx, id); err != nil {
		return fmt.Errorf("application not found")
	} else if skip && (!c.Confidential || c.PKCEOptional) {
		return fmt.Errorf("skipping consent requires a confidential client with mandatory PKCE")
	}
	if _, err := s.db.ExecContext(ctx, s.query(`INSERT INTO oidc_client_consent(client_id,skip_consent) VALUES($1,$2) ON CONFLICT(client_id) DO UPDATE SET skip_consent=excluded.skip_consent`), id, skip); err != nil {
		return err
	}
	_ = s.Audit(ctx, actorID, "oidc.client_consent_changed", remote, map[string]any{"client_id": id, "skip_consent": skip})
	return nil
}

// SetOIDCClientPopupSignIn lets the sign-in pages of one application be opened in a popup window that keeps its link to the opener
// (Cross-Origin-Opener-Policy: unsafe-none on those pages only).
func (s *Store) SetOIDCClientPopupSignIn(ctx context.Context, actorID, id string, allow bool, remote string) error {
	if _, err := s.OIDCClient(ctx, id); err != nil {
		return fmt.Errorf("application not found")
	}
	if _, err := s.db.ExecContext(ctx, s.query(`INSERT INTO oidc_client_popup(client_id,allow_popup) VALUES($1,$2) ON CONFLICT(client_id) DO UPDATE SET allow_popup=excluded.allow_popup`), id, allow); err != nil {
		return err
	}
	_ = s.Audit(ctx, actorID, "oidc.client_popup_signin_changed", remote, map[string]any{"client_id": id, "allow_popup_signin": allow})
	return nil
}

// OIDCClientAllowsPopup reports whether the application exists and allows its sign-in pages in a popup. Any error means false.
func (s *Store) OIDCClientAllowsPopup(ctx context.Context, id string) bool {
	var allow bool
	err := s.db.QueryRowContext(ctx, s.query(`SELECT p.allow_popup FROM oidc_client_popup p JOIN oidc_clients c ON c.id=p.client_id WHERE p.client_id=$1`), id).Scan(&allow)
	return err == nil && allow
}

func (s *Store) AuthenticateOIDCClient(ctx context.Context, id, secret string) (domain.OIDCClient, error) {
	var client domain.OIDCClient
	var redirects []byte
	var expected []byte
	err := s.db.QueryRowContext(ctx, s.query(`SELECT id,name,redirect_uris,secret_hash,created_at FROM oidc_clients WHERE id=$1`), id).
		Scan(&client.ID, &client.Name, &redirects, &expected, &client.CreatedAt)
	if err != nil {
		return domain.OIDCClient{}, fmt.Errorf("invalid client")
	}
	client.Confidential = len(expected) > 0
	if client.Confidential {
		digest := sha256.Sum256([]byte(secret))
		if subtle.ConstantTimeCompare(digest[:], expected) != 1 {
			return domain.OIDCClient{}, fmt.Errorf("invalid client")
		}
	} else if secret != "" {
		return domain.OIDCClient{}, fmt.Errorf("invalid client")
	}
	if err = json.Unmarshal(redirects, &client.RedirectURIs); err != nil {
		return domain.OIDCClient{}, err
	}
	var scopes sql.NullString
	if err = s.db.QueryRowContext(ctx, s.query(`SELECT scopes FROM oidc_client_scopes WHERE client_id=$1`), id).Scan(&scopes); err != nil && err != sql.ErrNoRows {
		return domain.OIDCClient{}, err
	}
	client.ScopesRestricted, client.AllowedScopes = scopes.Valid, scopes.String
	return client, nil
}

// CreateAuthorizationCode stores a single-use code. authTime is when the user
// authenticated and is returned as the auth_time claim.
func (s *Store) CreateAuthorizationCode(ctx context.Context, userID, clientID, redirectURI, scope, nonce, challenge string, authTime time.Time, assurance domain.Assurance) (string, error) {
	code, err := randomToken(32)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(code))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO oidc_authorization_codes(code_hash,user_id,client_id,redirect_uri,scope,nonce,code_challenge,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`), digest[:], userID, clientID, redirectURI, scope, nonce, challenge, time.Now().UTC().Add(5*time.Minute)); err != nil {
		return "", err
	}
	if !authTime.IsZero() {
		if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO oidc_code_auth_time(code_hash,auth_time) VALUES($1,$2)`), digest[:], authTime.UTC()); err != nil {
			return "", err
		}
	}
	if assurance.Known {
		if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO oidc_code_assurance(code_hash,auth_method,source,mfa_at) VALUES($1,$2,$3,$4)`), digest[:], assurance.AuthMethod, assurance.Source, utcOrNil(assurance.MFAAt)); err != nil {
			return "", err
		}
	}
	if err = tx.Commit(); err != nil {
		return "", err
	}
	return code, nil
}

func (s *Store) ConsumeAuthorizationCode(ctx context.Context, code, clientID, redirectURI, verifier string) (domain.AuthorizationGrant, error) {
	digest := sha256.Sum256([]byte(code))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.AuthorizationGrant{}, err
	}
	defer tx.Rollback()
	var grant domain.AuthorizationGrant
	err = tx.QueryRowContext(ctx, s.query(`SELECT u.id,u.username,u.email,u.display_name,u.is_admin,u.active,u.created_at,`+emailVerifiedSQL("u")+`,c.client_id,c.redirect_uri,c.scope,c.nonce,c.code_challenge,c.expires_at FROM oidc_authorization_codes c JOIN users u ON u.id=c.user_id WHERE c.code_hash=$1`), digest[:]).
		Scan(&grant.User.ID, &grant.User.Username, &grant.User.Email, &grant.User.DisplayName, &grant.User.IsAdmin, &grant.User.Active, &grant.User.CreatedAt, &grant.User.EmailVerified, &grant.ClientID, &grant.RedirectURI, &grant.Scope, &grant.Nonce, &grant.CodeChallenge, &grant.ExpiresAt)
	if err == sql.ErrNoRows {
		// RFC 6749 4.1.2: a code presented twice means someone else may hold what the first redemption issued, so
		// the tokens that came from it are revoked. (The transaction is closed first: it holds the only connection
		// of a SQLite database.)
		_ = tx.Rollback()
		s.revokeTokensOfReusedCode(ctx, digest[:], clientID)
		return domain.AuthorizationGrant{}, fmt.Errorf("invalid authorization code")
	}
	if err != nil || grant.ClientID != clientID || grant.RedirectURI != redirectURI || !grant.ExpiresAt.After(time.Now().UTC()) || !grant.User.Active || !verifyPKCE(verifier, grant.CodeChallenge) {
		return domain.AuthorizationGrant{}, fmt.Errorf("invalid authorization code")
	}
	var authTime time.Time
	if err = tx.QueryRowContext(ctx, s.query(`SELECT auth_time FROM oidc_code_auth_time WHERE code_hash=$1`), digest[:]).Scan(&authTime); err == nil {
		grant.AuthTime = authTime
	} else if err != sql.ErrNoRows {
		return domain.AuthorizationGrant{}, err
	}
	if grant.Assurance, err = loadAssurance(ctx, tx, s, `SELECT auth_method,source,mfa_at FROM oidc_code_assurance WHERE code_hash=$1`, digest[:]); err != nil {
		return domain.AuthorizationGrant{}, err
	}
	result, err := tx.ExecContext(ctx, s.query(`DELETE FROM oidc_authorization_codes WHERE code_hash=$1`), digest[:])
	if err != nil {
		return domain.AuthorizationGrant{}, err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return domain.AuthorizationGrant{}, fmt.Errorf("authorization code was already consumed")
	}
	// Remember the code (as a hash) until it would have expired anyway, to recognise a second use.
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO oidc_used_codes(code_hash,user_id,client_id,expires_at) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`), digest[:], grant.User.ID, grant.ClientID, grant.ExpiresAt.Add(10*time.Minute)); err != nil {
		return domain.AuthorizationGrant{}, err
	}
	_, _ = tx.ExecContext(ctx, s.query(`DELETE FROM oidc_used_codes WHERE expires_at<$1`), time.Now().UTC())
	if err = tx.Commit(); err != nil {
		return domain.AuthorizationGrant{}, err
	}
	return grant, nil
}

// revokeTokensOfReusedCode ends the access and refresh tokens the user holds for the client when a code that was
// already redeemed is presented again.
func (s *Store) revokeTokensOfReusedCode(ctx context.Context, codeHash []byte, clientID string) {
	var userID, usedFor string
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT user_id,client_id FROM oidc_used_codes WHERE code_hash=$1 AND expires_at>$2`), codeHash, time.Now().UTC()).Scan(&userID, &usedFor); err != nil || usedFor != clientID {
		return
	}
	for _, table := range []string{"oidc_access_tokens", "oidc_refresh_tokens"} {
		_, _ = s.db.ExecContext(ctx, s.query(`DELETE FROM `+table+` WHERE user_id=$1 AND client_id=$2`), userID, clientID)
	}
	_ = s.Audit(ctx, userID, "oidc.code_reuse_detected", "", map[string]any{"client_id": clientID})
}

func (s *Store) IssueOIDCTokens(ctx context.Context, userID, clientID, scope string, authTime time.Time, assurance domain.Assurance) (string, string, error) {
	access, err := randomToken(32)
	if err != nil {
		return "", "", err
	}
	refresh := ""
	if hasScope(scope, "offline_access") {
		refresh, err = randomToken(48)
		if err != nil {
			return "", "", err
		}
	}
	a := sha256.Sum256([]byte(access))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", "", err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO oidc_access_tokens(token_hash,user_id,client_id,scope,expires_at) VALUES($1,$2,$3,$4,$5)`), a[:], userID, clientID, scope, time.Now().UTC().Add(time.Hour)); err != nil {
		return "", "", err
	}
	if refresh != "" {
		r := sha256.Sum256([]byte(refresh))
		if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO oidc_refresh_tokens(token_hash,user_id,client_id,scope,expires_at) VALUES($1,$2,$3,$4,$5)`), r[:], userID, clientID, scope, time.Now().UTC().Add(30*24*time.Hour)); err != nil {
			return "", "", err
		}
		if !authTime.IsZero() {
			if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO oidc_refresh_auth_time(token_hash,auth_time) VALUES($1,$2)`), r[:], authTime.UTC()); err != nil {
				return "", "", err
			}
		}
		if err = s.saveRefreshAssurance(ctx, tx, r[:], assurance); err != nil {
			return "", "", err
		}
	}
	if err = tx.Commit(); err != nil {
		return "", "", err
	}
	return access, refresh, nil
}

func (s *Store) RotateRefreshToken(ctx context.Context, token, clientID string) (domain.RefreshGrant, string, string, error) {
	digest := sha256.Sum256([]byte(token))
	newAccess, err := randomToken(32)
	if err != nil {
		return domain.RefreshGrant{}, "", "", err
	}
	newRefresh, err := randomToken(48)
	if err != nil {
		return domain.RefreshGrant{}, "", "", err
	}
	a, r := sha256.Sum256([]byte(newAccess)), sha256.Sum256([]byte(newRefresh))
	// The application's sign-in requirement may have been raised since the token was issued (FE-11). This reads
	// before the transaction opens: it holds the only connection of a SQLite database.
	if err = s.checkRefreshAssurance(ctx, digest[:], clientID); err != nil {
		return domain.RefreshGrant{}, "", "", err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.RefreshGrant{}, "", "", err
	}
	defer tx.Rollback()
	var grant domain.RefreshGrant
	err = tx.QueryRowContext(ctx, s.query(`SELECT u.id,u.username,u.email,u.display_name,u.is_admin,u.active,u.created_at,`+emailVerifiedSQL("u")+`,t.client_id,t.scope,t.expires_at FROM oidc_refresh_tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=$1`), digest[:]).
		Scan(&grant.User.ID, &grant.User.Username, &grant.User.Email, &grant.User.DisplayName, &grant.User.IsAdmin, &grant.User.Active, &grant.User.CreatedAt, &grant.User.EmailVerified, &grant.ClientID, &grant.Scope, &grant.ExpiresAt)
	if err != nil || grant.ClientID != clientID || !grant.ExpiresAt.After(time.Now().UTC()) || !grant.User.Active {
		return domain.RefreshGrant{}, "", "", fmt.Errorf("invalid refresh token")
	}
	var at time.Time
	if qerr := tx.QueryRowContext(ctx, s.query(`SELECT auth_time FROM oidc_refresh_auth_time WHERE token_hash=$1`), digest[:]).Scan(&at); qerr == nil {
		grant.AuthTime = at
	} else if qerr != sql.ErrNoRows {
		return domain.RefreshGrant{}, "", "", qerr
	}
	if grant.Assurance, err = loadAssurance(ctx, tx, s, `SELECT auth_method,source,mfa_at FROM oidc_refresh_assurance WHERE token_hash=$1`, digest[:]); err != nil {
		return domain.RefreshGrant{}, "", "", err
	}
	result, err := tx.ExecContext(ctx, s.query(`DELETE FROM oidc_refresh_tokens WHERE token_hash=$1`), digest[:])
	if err != nil {
		return domain.RefreshGrant{}, "", "", err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return domain.RefreshGrant{}, "", "", fmt.Errorf("refresh token was already consumed")
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO oidc_access_tokens(token_hash,user_id,client_id,scope,expires_at) VALUES($1,$2,$3,$4,$5)`), a[:], grant.User.ID, clientID, grant.Scope, time.Now().UTC().Add(time.Hour)); err != nil {
		return domain.RefreshGrant{}, "", "", err
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO oidc_refresh_tokens(token_hash,user_id,client_id,scope,expires_at) VALUES($1,$2,$3,$4,$5)`), r[:], grant.User.ID, clientID, grant.Scope, time.Now().UTC().Add(30*24*time.Hour)); err != nil {
		return domain.RefreshGrant{}, "", "", err
	}
	if !grant.AuthTime.IsZero() {
		if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO oidc_refresh_auth_time(token_hash,auth_time) VALUES($1,$2)`), r[:], grant.AuthTime.UTC()); err != nil {
			return domain.RefreshGrant{}, "", "", err
		}
	}
	if err = s.saveRefreshAssurance(ctx, tx, r[:], grant.Assurance); err != nil {
		return domain.RefreshGrant{}, "", "", err
	}
	if err = tx.Commit(); err != nil {
		return domain.RefreshGrant{}, "", "", err
	}
	return grant, newAccess, newRefresh, nil
}

// RevokeOIDCToken implements RFC 7009. It removes an access or refresh token
// owned by clientID. Revoking a refresh token also removes the client's access
// tokens for that user. Unknown tokens are not an error, per the RFC.
func (s *Store) RevokeOIDCToken(ctx context.Context, token, clientID, hint string) error {
	digest := sha256.Sum256([]byte(token))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	revokeRefresh := func() (bool, error) {
		var userID string
		err := tx.QueryRowContext(ctx, s.query(`SELECT user_id FROM oidc_refresh_tokens WHERE token_hash=$1 AND client_id=$2`), digest[:], clientID).Scan(&userID)
		if err == sql.ErrNoRows {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM oidc_refresh_tokens WHERE token_hash=$1`), digest[:]); err != nil {
			return false, err
		}
		if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM oidc_access_tokens WHERE user_id=$1 AND client_id=$2`), userID, clientID); err != nil {
			return false, err
		}
		return true, nil
	}
	revokeAccess := func() (bool, error) {
		result, err := tx.ExecContext(ctx, s.query(`DELETE FROM oidc_access_tokens WHERE token_hash=$1 AND client_id=$2`), digest[:], clientID)
		if err != nil {
			return false, err
		}
		n, err := result.RowsAffected()
		return n > 0, err
	}
	order := []func() (bool, error){revokeAccess, revokeRefresh}
	if hint == "refresh_token" {
		order = []func() (bool, error){revokeRefresh, revokeAccess}
	}
	for _, step := range order {
		done, err := step()
		if err != nil {
			return err
		}
		if done {
			break
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	_ = s.Audit(ctx, "", "oidc.token_revoked", "", map[string]any{"client_id": clientID})
	return nil
}

func (s *Store) UserByAccessToken(ctx context.Context, token string) (domain.User, string, error) {
	digest := sha256.Sum256([]byte(token))
	var user domain.User
	var scope string
	err := s.db.QueryRowContext(ctx, s.query(`SELECT u.id,u.username,u.email,u.display_name,u.is_admin,u.active,u.created_at,`+emailVerifiedSQL("u")+`,t.scope FROM oidc_access_tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=$1 AND t.expires_at>CURRENT_TIMESTAMP AND u.active=true`), digest[:]).
		Scan(&user.ID, &user.Username, &user.Email, &user.DisplayName, &user.IsAdmin, &user.Active, &user.CreatedAt, &user.EmailVerified, &scope)
	return user, scope, err
}

func (s *Store) SigningKey(ctx context.Context) (crypto.Signer, string, error) {
	key, kid, err := s.readSigningKey(ctx)
	if err == nil {
		return key, kid, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, "", err
	}
	key, err = keys.Generate("rsa")
	if err != nil {
		return nil, "", err
	}
	kid, err = randomToken(12)
	if err != nil {
		return nil, "", err
	}
	encoded, err := keys.MarshalPrivate(key)
	if err == nil {
		encoded, err = s.sealSecret("OIDC key:"+kid, encoded)
	}
	if err != nil {
		return nil, "", err
	}
	_, err = s.db.ExecContext(ctx, s.query(`INSERT INTO oidc_signing_keys(kid,private_key_pem) VALUES($1,$2)`), kid, encoded)
	if err != nil {
		if existing, existingID, readErr := s.readSigningKey(ctx); readErr == nil {
			return existing, existingID, nil
		}
		return nil, "", err
	}
	return key, kid, nil
}

func (s *Store) readSigningKey(ctx context.Context) (crypto.Signer, string, error) {
	var kid, encoded string
	err := s.db.QueryRowContext(ctx, `SELECT kid,private_key_pem FROM oidc_signing_keys WHERE active=true ORDER BY created_at DESC,kid LIMIT 1`).Scan(&kid, &encoded)
	if err != nil {
		return nil, "", err
	}
	encoded, err = s.openSecret("OIDC key:"+kid, encoded)
	if err != nil {
		return nil, "", err
	}
	key, err := keys.ParsePrivate(encoded)
	if err != nil {
		return nil, "", fmt.Errorf("stored signing key %s: %w", kid, err)
	}
	return key, kid, nil
}

func cleanRedirectURIs(values []string) []string {
	seen := map[string]bool{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" && !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	return result
}

func validRedirectURI(value string) bool {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" || parsed.Fragment != "" || parsed.User != nil {
		return false
	}
	if parsed.Scheme == "https" {
		return true
	}
	return parsed.Scheme == "http" && (parsed.Hostname() == "127.0.0.1" || parsed.Hostname() == "localhost" || parsed.Hostname() == "::1")
}

func verifyPKCE(verifier, challenge string) bool {
	// No challenge: only a confidential client with PKCE turned off can get such
	// a code. A verifier sent anyway means something tried to downgrade PKCE.
	if challenge == "" {
		return verifier == ""
	}
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	digest := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(digest[:]) == challenge
}

func hasScope(scopes, wanted string) bool {
	for _, scope := range strings.Fields(scopes) {
		if scope == wanted {
			return true
		}
	}
	return false
}

var claimSources = map[string]bool{"user_id": true, "username": true, "email": true, "display_name": true, "is_admin": true, "groups": true, "static": true, sourceDirectoryFirst: true, sourceDirectoryAll: true, sourceDirectoryDN: true}

// reservedClaims cannot be overridden because relying parties validate them.
var reservedClaims = map[string]bool{"iss": true, "sub": true, "aud": true, "exp": true, "iat": true, "nbf": true, "nonce": true, "auth_time": true, "azp": true, "at_hash": true, "c_hash": true, "jti": true}

// identityClaims describe who the user is. A relying party often keys its account on them, so they may be mapped
// from the user's own data but never set to a constant: a static value would let whoever edits one application
// sign in as anybody at it.
var identityClaims = map[string]bool{"email": true, "email_verified": true, "preferred_username": true, "name": true, "given_name": true, "family_name": true, "phone_number": true, "phone_number_verified": true, "groups": true}

func (s *Store) listClaimMappings(ctx context.Context) (map[string][]domain.ClaimMapping, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT client_id,claim,source,value FROM oidc_claim_mappings ORDER BY client_id,claim`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[string][]domain.ClaimMapping{}
	for rows.Next() {
		var m domain.ClaimMapping
		if err = rows.Scan(&m.ClientID, &m.Claim, &m.Source, &m.Value); err != nil {
			return nil, err
		}
		result[m.ClientID] = append(result[m.ClientID], m)
	}
	return result, rows.Err()
}

// SetClaimMapping creates or replaces the mapping for claim on a client.
func (s *Store) SetClaimMapping(ctx context.Context, actorID, clientID, claim, source, value, remote string) error {
	if err := s.requireDirectoryDataRight(ctx, source); err != nil {
		return err
	}
	claim, source = strings.TrimSpace(claim), strings.TrimSpace(source)
	if claim == "" || len(claim) > 128 || strings.ContainsAny(claim, " \t\r\n") {
		return fmt.Errorf("claim name must be 1-128 characters without whitespace")
	}
	if reservedClaims[claim] {
		return fmt.Errorf("claim %q is reserved", claim)
	}
	if !claimSources[source] {
		return fmt.Errorf("unknown claim source %q", source)
	}
	if source == "static" && identityClaims[strings.ToLower(claim)] {
		return fmt.Errorf("claim %q describes the user and cannot be set to a fixed value", claim)
	}
	value, err := mappingValue(source, value)
	if err != nil {
		return err
	}
	if _, err := s.OIDCClient(ctx, clientID); err != nil {
		return fmt.Errorf("application not found")
	}
	_, err = s.db.ExecContext(ctx, s.query(`INSERT INTO oidc_claim_mappings(client_id,claim,source,value) VALUES($1,$2,$3,$4)
		ON CONFLICT (client_id,claim) DO UPDATE SET source=excluded.source, value=excluded.value`), clientID, claim, source, value)
	if err == nil {
		_ = s.Audit(ctx, actorID, "oidc.claim_mapping_set", remote, map[string]any{"client_id": clientID, "claim": claim, "source": source})
	}
	return err
}

func (s *Store) DeleteClaimMapping(ctx context.Context, actorID, clientID, claim, remote string) error {
	_, err := s.db.ExecContext(ctx, s.query(`DELETE FROM oidc_claim_mappings WHERE client_id=$1 AND claim=$2`), clientID, claim)
	if err == nil {
		_ = s.Audit(ctx, actorID, "oidc.claim_mapping_deleted", remote, map[string]any{"client_id": clientID, "claim": claim})
	}
	return err
}

// ResolveClaims returns the extra claims configured for a client and user.
// The groups claim and any mapping with the groups source list the names of
// every direct and inherited group.
func (s *Store) ResolveClaims(ctx context.Context, user domain.User, clientID, scope string) (map[string]any, error) {
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT claim,source,value FROM oidc_claim_mappings WHERE client_id=$1`), clientID)
	if err != nil {
		return nil, err
	}
	var mappings []domain.ClaimMapping
	for rows.Next() {
		var m domain.ClaimMapping
		if err = rows.Scan(&m.Claim, &m.Source, &m.Value); err != nil {
			rows.Close()
			return nil, err
		}
		mappings = append(mappings, m)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	claims := map[string]any{}
	var groups []string
	needGroups, needDirectory := hasScope(scope, "groups"), false
	for _, m := range mappings {
		needGroups, needDirectory = needGroups || m.Source == "groups", needDirectory || usesDirectory(m.Source)
	}
	if needGroups {
		if groups, err = s.userGroupNames(ctx, user.ID); err != nil {
			return nil, err
		}
	}
	var directory []domain.DirectoryAttribute
	if needDirectory {
		if directory, err = s.UserDirectoryAttributes(ctx, user.ID); err != nil {
			return nil, err
		}
	}
	if hasScope(scope, "groups") {
		claims["groups"] = groups
	}
	for _, m := range mappings {
		switch m.Source {
		case "user_id":
			claims[m.Claim] = user.ID
		case "username":
			claims[m.Claim] = user.Username
		case "email":
			claims[m.Claim] = user.Email
		case "display_name":
			claims[m.Claim] = user.DisplayName
		case "is_admin":
			claims[m.Claim] = user.IsAdmin
		case "groups":
			claims[m.Claim] = groups
		case "static":
			claims[m.Claim] = m.Value
		// A directory value the user does not have leaves the claim out.
		case sourceDirectoryFirst:
			if v := domain.DirectoryValues(directory, m.Value); len(v) > 0 {
				claims[m.Claim] = v[0]
			}
		case sourceDirectoryAll:
			if v := domain.DirectoryValues(directory, m.Value); len(v) > 0 {
				claims[m.Claim] = v
			}
		case sourceDirectoryDN:
			if v := domain.DirectoryValues(directory, "dn"); len(v) > 0 {
				claims[m.Claim] = v[0]
			}
		}
	}
	return claims, nil
}

func (s *Store) userGroupNames(ctx context.Context, userID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, s.query(`WITH RECURSIVE effective_groups(id) AS (
        SELECT group_id FROM group_memberships WHERE user_id=$1
        UNION SELECT p.parent_group_id FROM group_parents p JOIN effective_groups g ON p.child_group_id=g.id
    ) SELECT name FROM groups WHERE id IN (SELECT id FROM effective_groups) ORDER BY name`), userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	names := []string{}
	for rows.Next() {
		var n string
		if err = rows.Scan(&n); err != nil {
			return nil, err
		}
		names = append(names, n)
	}
	return names, rows.Err()
}

// AccessTokenClient returns the client an unexpired access token was issued to.
func (s *Store) AccessTokenClient(ctx context.Context, token string) (string, error) {
	digest := sha256.Sum256([]byte(token))
	var clientID string
	err := s.db.QueryRowContext(ctx, s.query(`SELECT client_id FROM oidc_access_tokens WHERE token_hash=$1 AND expires_at>CURRENT_TIMESTAMP`), digest[:]).Scan(&clientID)
	return clientID, err
}

// UpdateOIDCClient changes an application's name and redirect URIs. Existing
// tokens stay valid; only future authorization requests use the new URIs.
func (s *Store) UpdateOIDCClient(ctx context.Context, actorID, id, name string, redirectURIs []string, remote string) error {
	name = strings.TrimSpace(name)
	redirectURIs = cleanRedirectURIs(redirectURIs)
	if name == "" || len(redirectURIs) == 0 {
		return fmt.Errorf("name and at least one redirect URI are required")
	}
	for _, raw := range redirectURIs {
		if !validRedirectURI(raw) {
			return fmt.Errorf("invalid redirect URI %q", raw)
		}
	}
	// A failed lookup must not let the change through unchecked. A missing application is reported by the UPDATE below.
	existing, gerr := s.OIDCClient(ctx, id)
	if gerr != nil && !errors.Is(gerr, sql.ErrNoRows) {
		return gerr
	}
	var auditEndpoint func()
	if gerr == nil && !sameStrings(existing.RedirectURIs, redirectURIs) {
		var err error
		if auditEndpoint, err = s.requireEndpointChange(ctx, actorID, domain.AppOIDC, id, "redirect URIs", remote); err != nil {
			return err
		}
	}
	encoded, err := json.Marshal(redirectURIs)
	if err != nil {
		return err
	}
	statement := `UPDATE oidc_clients SET name=$1, redirect_uris=$2 WHERE id=$3`
	if s.dialect == "postgres" {
		statement = `UPDATE oidc_clients SET name=$1, redirect_uris=CAST($2 AS jsonb) WHERE id=$3`
	}
	result, err := s.db.ExecContext(ctx, s.query(statement), name, string(encoded), id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("application not found")
	}
	if auditEndpoint != nil {
		auditEndpoint()
	}
	_ = s.Audit(ctx, actorID, "oidc.client_updated", remote, map[string]any{"client_id": id, "name": name})
	return nil
}

// RotateOIDCClientSecret issues a new secret for a confidential client; the old
// secret stops working immediately. The new secret is returned once.
func (s *Store) RotateOIDCClientSecret(ctx context.Context, actorID, id, remote string) (string, error) {
	secret, err := randomToken(32)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(secret))
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE oidc_clients SET secret_hash=$1 WHERE id=$2 AND secret_hash IS NOT NULL`), digest[:], id)
	if err != nil {
		return "", err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return "", fmt.Errorf("application not found or is a public client")
	}
	_ = s.Audit(ctx, actorID, "oidc.client_secret_rotated", remote, map[string]any{"client_id": id})
	return secret, nil
}

// DeleteOIDCClient removes an application together with its codes, tokens and
// claim mappings (by cascade) and any scoped role grants that point at it.
func (s *Store) DeleteOIDCClient(ctx context.Context, actorID, id, remote string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM role_permission_scopes WHERE resource_kind='application' AND resource_id=$1`), id); err != nil {
		return err
	}
	if err = s.deleteAppAccess(ctx, tx, domain.AppOIDC, id); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, s.query(`DELETE FROM oidc_clients WHERE id=$1`), id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("application not found")
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	_ = s.Audit(ctx, actorID, "oidc.client_deleted", remote, map[string]any{"client_id": id})
	return nil
}

// SetOIDCClientPKCEOptional turns the PKCE requirement off (or back on) for a
// confidential client. Public clients cannot opt out.
func (s *Store) SetOIDCClientPKCEOptional(ctx context.Context, actorID, id string, optional bool, remote string) error {
	client, err := s.OIDCClient(ctx, id)
	if err != nil {
		return fmt.Errorf("application not found")
	}
	if optional && client.SkipConsent {
		return fmt.Errorf("cannot disable PKCE when consent is skipped")
	}
	if optional && !client.Confidential {
		return fmt.Errorf("public applications must use PKCE")
	}
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO oidc_client_options(client_id,pkce_optional) VALUES($1,$2) ON CONFLICT (client_id) DO UPDATE SET pkce_optional=excluded.pkce_optional`), id, optional); err != nil {
		return err
	}
	_ = s.Audit(ctx, actorID, "oidc.client_pkce_changed", remote, map[string]any{"client_id": id, "pkce_required": !optional})
	return nil
}

func utcOrNil(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC()
}

func loadAssurance(ctx context.Context, tx *sql.Tx, s *Store, query string, key []byte) (domain.Assurance, error) {
	a := domain.Assurance{Known: true}
	var mfa sql.NullTime
	err := tx.QueryRowContext(ctx, s.query(query), key).Scan(&a.AuthMethod, &a.Source, &mfa)
	if err == sql.ErrNoRows {
		return domain.Assurance{}, nil
	}
	if err != nil {
		return domain.Assurance{}, err
	}
	if mfa.Valid {
		t := mfa.Time
		a.MFAAt = &t
	}
	return a, nil
}

func (s *Store) saveRefreshAssurance(ctx context.Context, tx *sql.Tx, tokenHash []byte, a domain.Assurance) error {
	if !a.Known {
		return nil
	}
	_, err := tx.ExecContext(ctx, s.query(`INSERT INTO oidc_refresh_assurance(token_hash,auth_method,source,mfa_at) VALUES($1,$2,$3,$4)`), tokenHash, a.AuthMethod, a.Source, utcOrNil(a.MFAAt))
	return err
}

// assuranceMeetsApp compares how a token's session was opened with the sign-in method and assurance the OIDC client
// requires now. A token with no recorded assurance (issued before it was kept) cannot be evaluated and is allowed.
func (s *Store) assuranceMeetsApp(ctx context.Context, userID, clientID string, a domain.Assurance) (bool, error) {
	decision, err := s.CheckAppAccess(ctx, userID, domain.AppOIDC, clientID)
	if err != nil {
		return false, err
	}
	// Whether the user may still use the client at all is checked by the caller (tokenAccessAllowed).
	if !a.Known {
		return true, nil
	}
	if len(decision.Methods) > 0 {
		ok := false
		for _, m := range decision.Methods {
			if m == a.Source || (m == "passkey" && a.AuthMethod == "passkey" && a.MFAAt != nil) {
				ok = true
			}
		}
		if !ok {
			return false, nil
		}
	}
	switch decision.Requirement {
	case domain.AuthMFA:
		return a.MFAAt != nil, nil
	case domain.AuthPasskey:
		return a.MFAAt != nil && a.AuthMethod == "passkey", nil
	}
	return true, nil
}

// checkRefreshAssurance refuses a refresh token whose session no longer satisfies the application. Unknown tokens
// are left to the lookup that follows.
func (s *Store) checkRefreshAssurance(ctx context.Context, tokenHash []byte, clientID string) error {
	var userID, method, source string
	var mfa sql.NullTime
	err := s.db.QueryRowContext(ctx, s.query(`SELECT t.user_id,COALESCE(a.auth_method,''),COALESCE(a.source,''),a.mfa_at FROM oidc_refresh_tokens t LEFT JOIN oidc_refresh_assurance a ON a.token_hash=t.token_hash WHERE t.token_hash=$1 AND t.client_id=$2`), tokenHash, clientID).Scan(&userID, &method, &source, &mfa)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	a := domain.Assurance{}
	var known int
	if qerr := s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM oidc_refresh_assurance WHERE token_hash=$1`), tokenHash).Scan(&known); qerr != nil {
		return qerr
	}
	if known > 0 {
		a = domain.Assurance{Known: true, AuthMethod: method, Source: source}
		if mfa.Valid {
			t := mfa.Time
			a.MFAAt = &t
		}
	}
	if ok, cerr := s.assuranceMeetsApp(ctx, userID, clientID, a); cerr != nil || !ok {
		return fmt.Errorf("invalid refresh token")
	}
	return nil
}
