package store

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"nativesso/internal/domain"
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
	if err != nil { return domain.OIDCClient{}, "", err }
	var secret string
	var secretHash any
	if confidential {
		secret, err = randomToken(32)
		if err != nil { return domain.OIDCClient{}, "", err }
		digest := sha256.Sum256([]byte(secret))
		secretHash = digest[:]
	}
	encoded, err := json.Marshal(redirectURIs)
	if err != nil { return domain.OIDCClient{}, "", err }
	statement := `INSERT INTO oidc_clients(id,name,secret_hash,redirect_uris) VALUES($1,$2,$3,$4)`
	if s.dialect == "postgres" { statement = `INSERT INTO oidc_clients(id,name,secret_hash,redirect_uris) VALUES($1,$2,$3,CAST($4 AS jsonb))` }
	_, err = s.db.ExecContext(ctx, s.query(statement), id, name, secretHash, string(encoded))
	if err != nil { return domain.OIDCClient{}, "", err }
	client := domain.OIDCClient{ID: id, Name: name, RedirectURIs: redirectURIs, Confidential: confidential, CreatedAt: time.Now().UTC()}
	_ = s.Audit(ctx, actorID, "oidc.client_created", remote, map[string]any{"client_id": id, "name": name})
	return client, secret, nil
}

func (s *Store) ListOIDCClients(ctx context.Context) ([]domain.OIDCClient, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,name,redirect_uris,secret_hash IS NOT NULL,created_at FROM oidc_clients ORDER BY lower(name)`)
	if err != nil { return nil, err }
	defer rows.Close()
	var clients []domain.OIDCClient
	for rows.Next() {
		var client domain.OIDCClient
		var redirects []byte
		if err = rows.Scan(&client.ID, &client.Name, &redirects, &client.Confidential, &client.CreatedAt); err != nil { return nil, err }
		if err = json.Unmarshal(redirects, &client.RedirectURIs); err != nil { return nil, err }
		clients = append(clients, client)
	}
	return clients, rows.Err()
}

func (s *Store) OIDCClient(ctx context.Context, id string) (domain.OIDCClient, error) {
	var client domain.OIDCClient
	var redirects []byte
	err := s.db.QueryRowContext(ctx, s.query(`SELECT id,name,redirect_uris,secret_hash IS NOT NULL,created_at FROM oidc_clients WHERE id=$1`), id).
		Scan(&client.ID, &client.Name, &redirects, &client.Confidential, &client.CreatedAt)
	if err != nil { return domain.OIDCClient{}, err }
	if err = json.Unmarshal(redirects, &client.RedirectURIs); err != nil { return domain.OIDCClient{}, err }
	return client, nil
}

func (s *Store) AuthenticateOIDCClient(ctx context.Context, id, secret string) (domain.OIDCClient, error) {
	var client domain.OIDCClient
	var redirects []byte
	var expected []byte
	err := s.db.QueryRowContext(ctx, s.query(`SELECT id,name,redirect_uris,secret_hash,created_at FROM oidc_clients WHERE id=$1`), id).
		Scan(&client.ID, &client.Name, &redirects, &expected, &client.CreatedAt)
	if err != nil { return domain.OIDCClient{}, fmt.Errorf("invalid client") }
	client.Confidential = len(expected) > 0
	if client.Confidential {
		digest := sha256.Sum256([]byte(secret))
		if subtle.ConstantTimeCompare(digest[:], expected) != 1 { return domain.OIDCClient{}, fmt.Errorf("invalid client") }
	} else if secret != "" {
		return domain.OIDCClient{}, fmt.Errorf("invalid client")
	}
	if err = json.Unmarshal(redirects, &client.RedirectURIs); err != nil { return domain.OIDCClient{}, err }
	return client, nil
}

func (s *Store) CreateAuthorizationCode(ctx context.Context, userID, clientID, redirectURI, scope, nonce, challenge string) (string, error) {
	code, err := randomToken(32)
	if err != nil { return "", err }
	digest := sha256.Sum256([]byte(code))
	_, err = s.db.ExecContext(ctx, s.query(`INSERT INTO oidc_authorization_codes(code_hash,user_id,client_id,redirect_uri,scope,nonce,code_challenge,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`), digest[:], userID, clientID, redirectURI, scope, nonce, challenge, time.Now().UTC().Add(5*time.Minute))
	return code, err
}

func (s *Store) ConsumeAuthorizationCode(ctx context.Context, code, clientID, redirectURI, verifier string) (domain.AuthorizationGrant, error) {
	digest := sha256.Sum256([]byte(code))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil { return domain.AuthorizationGrant{}, err }
	defer tx.Rollback()
	var grant domain.AuthorizationGrant
	err = tx.QueryRowContext(ctx, s.query(`SELECT u.id,u.username,u.email,u.display_name,u.is_admin,u.active,u.created_at,c.client_id,c.redirect_uri,c.scope,c.nonce,c.code_challenge,c.expires_at FROM oidc_authorization_codes c JOIN users u ON u.id=c.user_id WHERE c.code_hash=$1`), digest[:]).
		Scan(&grant.User.ID, &grant.User.Username, &grant.User.Email, &grant.User.DisplayName, &grant.User.IsAdmin, &grant.User.Active, &grant.User.CreatedAt, &grant.ClientID, &grant.RedirectURI, &grant.Scope, &grant.Nonce, &grant.CodeChallenge, &grant.ExpiresAt)
	if err != nil || grant.ClientID != clientID || grant.RedirectURI != redirectURI || !grant.ExpiresAt.After(time.Now().UTC()) || !grant.User.Active || !verifyPKCE(verifier, grant.CodeChallenge) {
		return domain.AuthorizationGrant{}, fmt.Errorf("invalid authorization code")
	}
	result, err := tx.ExecContext(ctx, s.query(`DELETE FROM oidc_authorization_codes WHERE code_hash=$1`), digest[:])
	if err != nil { return domain.AuthorizationGrant{}, err }
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 { return domain.AuthorizationGrant{}, fmt.Errorf("authorization code was already consumed") }
	if err = tx.Commit(); err != nil { return domain.AuthorizationGrant{}, err }
	return grant, nil
}

func (s *Store) IssueOIDCTokens(ctx context.Context, userID, clientID, scope string) (string, string, error) {
	access, err := randomToken(32)
	if err != nil { return "", "", err }
	refresh := ""
	if hasScope(scope, "offline_access") {
		refresh, err = randomToken(48)
		if err != nil { return "", "", err }
	}
	a := sha256.Sum256([]byte(access))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil { return "", "", err }
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO oidc_access_tokens(token_hash,user_id,client_id,scope,expires_at) VALUES($1,$2,$3,$4,$5)`), a[:], userID, clientID, scope, time.Now().UTC().Add(time.Hour)); err != nil { return "", "", err }
	if refresh != "" {
		r := sha256.Sum256([]byte(refresh))
		if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO oidc_refresh_tokens(token_hash,user_id,client_id,scope,expires_at) VALUES($1,$2,$3,$4,$5)`), r[:], userID, clientID, scope, time.Now().UTC().Add(30*24*time.Hour)); err != nil { return "", "", err }
	}
	if err = tx.Commit(); err != nil { return "", "", err }
	return access, refresh, nil
}

func (s *Store) RotateRefreshToken(ctx context.Context, token, clientID string) (domain.RefreshGrant, string, string, error) {
	digest := sha256.Sum256([]byte(token))
	newAccess, err := randomToken(32)
	if err != nil { return domain.RefreshGrant{}, "", "", err }
	newRefresh, err := randomToken(48)
	if err != nil { return domain.RefreshGrant{}, "", "", err }
	a, r := sha256.Sum256([]byte(newAccess)), sha256.Sum256([]byte(newRefresh))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil { return domain.RefreshGrant{}, "", "", err }
	defer tx.Rollback()
	var grant domain.RefreshGrant
	err = tx.QueryRowContext(ctx, s.query(`SELECT u.id,u.username,u.email,u.display_name,u.is_admin,u.active,u.created_at,t.client_id,t.scope,t.expires_at FROM oidc_refresh_tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=$1`), digest[:]).
		Scan(&grant.User.ID, &grant.User.Username, &grant.User.Email, &grant.User.DisplayName, &grant.User.IsAdmin, &grant.User.Active, &grant.User.CreatedAt, &grant.ClientID, &grant.Scope, &grant.ExpiresAt)
	if err != nil || grant.ClientID != clientID || !grant.ExpiresAt.After(time.Now().UTC()) || !grant.User.Active { return domain.RefreshGrant{}, "", "", fmt.Errorf("invalid refresh token") }
	result, err := tx.ExecContext(ctx, s.query(`DELETE FROM oidc_refresh_tokens WHERE token_hash=$1`), digest[:])
	if err != nil { return domain.RefreshGrant{}, "", "", err }
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 { return domain.RefreshGrant{}, "", "", fmt.Errorf("refresh token was already consumed") }
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO oidc_access_tokens(token_hash,user_id,client_id,scope,expires_at) VALUES($1,$2,$3,$4,$5)`), a[:], grant.User.ID, clientID, grant.Scope, time.Now().UTC().Add(time.Hour)); err != nil { return domain.RefreshGrant{}, "", "", err }
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO oidc_refresh_tokens(token_hash,user_id,client_id,scope,expires_at) VALUES($1,$2,$3,$4,$5)`), r[:], grant.User.ID, clientID, grant.Scope, time.Now().UTC().Add(30*24*time.Hour)); err != nil { return domain.RefreshGrant{}, "", "", err }
	if err = tx.Commit(); err != nil { return domain.RefreshGrant{}, "", "", err }
	return grant, newAccess, newRefresh, nil
}

// RevokeOIDCToken implements RFC 7009. It removes an access or refresh token
// owned by clientID. Revoking a refresh token also removes the client's access
// tokens for that user. Unknown tokens are not an error, per the RFC.
func (s *Store) RevokeOIDCToken(ctx context.Context, token, clientID, hint string) error {
	digest := sha256.Sum256([]byte(token))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil { return err }
	defer tx.Rollback()
	revokeRefresh := func() (bool, error) {
		var userID string
		err := tx.QueryRowContext(ctx, s.query(`SELECT user_id FROM oidc_refresh_tokens WHERE token_hash=$1 AND client_id=$2`), digest[:], clientID).Scan(&userID)
		if err == sql.ErrNoRows { return false, nil }
		if err != nil { return false, err }
		if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM oidc_refresh_tokens WHERE token_hash=$1`), digest[:]); err != nil { return false, err }
		if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM oidc_access_tokens WHERE user_id=$1 AND client_id=$2`), userID, clientID); err != nil { return false, err }
		return true, nil
	}
	revokeAccess := func() (bool, error) {
		result, err := tx.ExecContext(ctx, s.query(`DELETE FROM oidc_access_tokens WHERE token_hash=$1 AND client_id=$2`), digest[:], clientID)
		if err != nil { return false, err }
		n, err := result.RowsAffected()
		return n > 0, err
	}
	order := []func() (bool, error){revokeAccess, revokeRefresh}
	if hint == "refresh_token" { order = []func() (bool, error){revokeRefresh, revokeAccess} }
	for _, step := range order {
		done, err := step()
		if err != nil { return err }
		if done { break }
	}
	if err = tx.Commit(); err != nil { return err }
	_ = s.Audit(ctx, "", "oidc.token_revoked", "", map[string]any{"client_id": clientID})
	return nil
}

func (s *Store) UserByAccessToken(ctx context.Context, token string) (domain.User, string, error) {
	digest := sha256.Sum256([]byte(token))
	var user domain.User
	var scope string
	err := s.db.QueryRowContext(ctx, s.query(`SELECT u.id,u.username,u.email,u.display_name,u.is_admin,u.active,u.created_at,t.scope FROM oidc_access_tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=$1 AND t.expires_at>CURRENT_TIMESTAMP AND u.active=true`), digest[:]).
		Scan(&user.ID, &user.Username, &user.Email, &user.DisplayName, &user.IsAdmin, &user.Active, &user.CreatedAt, &scope)
	return user, scope, err
}

func (s *Store) SigningKey(ctx context.Context) (*rsa.PrivateKey, string, error) {
	key, kid, err := s.readSigningKey(ctx)
	if err == nil { return key, kid, nil }
	if !errors.Is(err, sql.ErrNoRows) { return nil, "", err }
	key, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil { return nil, "", err }
	kid, err = randomToken(12)
	if err != nil { return nil, "", err }
	encoded := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	_, err = s.db.ExecContext(ctx, s.query(`INSERT INTO oidc_signing_keys(kid,private_key_pem) VALUES($1,$2)`), kid, string(encoded))
	if err != nil {
		if existing, existingID, readErr := s.readSigningKey(ctx); readErr == nil { return existing, existingID, nil }
		return nil, "", err
	}
	return key, kid, nil
}

func (s *Store) readSigningKey(ctx context.Context) (*rsa.PrivateKey, string, error) {
	var kid, encoded string
	err := s.db.QueryRowContext(ctx, `SELECT kid,private_key_pem FROM oidc_signing_keys WHERE active=true ORDER BY created_at DESC LIMIT 1`).Scan(&kid, &encoded)
	if err != nil { return nil, "", err }
	block, _ := pem.Decode([]byte(encoded))
	if block == nil { return nil, "", fmt.Errorf("invalid signing key") }
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	return key, kid, err
}

func cleanRedirectURIs(values []string) []string {
	seen := map[string]bool{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" && !seen[value] { seen[value] = true; result = append(result, value) }
	}
	return result
}

func validRedirectURI(value string) bool {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" || parsed.Fragment != "" || parsed.User != nil { return false }
	if parsed.Scheme == "https" { return true }
	return parsed.Scheme == "http" && (parsed.Hostname() == "127.0.0.1" || parsed.Hostname() == "localhost" || parsed.Hostname() == "::1")
}

func verifyPKCE(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 { return false }
	digest := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(digest[:]) == challenge
}

func hasScope(scopes, wanted string) bool {
	for _, scope := range strings.Fields(scopes) { if scope == wanted { return true } }
	return false
}
