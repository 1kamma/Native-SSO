package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/safehttp"
	"nativesso/internal/saml"
	"nativesso/internal/socialoidc"
)

func (s *Store) CreateSAMLSource(ctx context.Context, actorID string, src domain.SAMLSource, remote string) error {
	src.Name, src.IdPEntityID, src.SSOURL = strings.TrimSpace(src.Name), strings.TrimSpace(src.IdPEntityID), strings.TrimSpace(src.SSOURL)
	if src.Name == "" || len(src.Name) > 60 || src.IdPEntityID == "" {
		return fmt.Errorf("name and the identity provider's entity ID are required")
	}
	if err := safehttp.CheckURL(src.SSOURL); err != nil {
		return fmt.Errorf("sign-on URL: %w", err)
	}
	cert, err := saml.ParseCertificate(strings.TrimSpace(src.IdPCertPEM))
	if err != nil {
		return fmt.Errorf("the identity provider's signing certificate must be PEM encoded: %w", err)
	}
	if time.Now().After(cert.NotAfter) {
		return fmt.Errorf("the identity provider's certificate has expired")
	}
	domains, err := normalizeDomains(src.AllowedDomains)
	if src.AllowCreate && domains == "" {
		return fmt.Errorf("automatic provisioning requires an allowed email domain")
	}
	if src.AllowCreate && !src.EmailTrusted {
		return fmt.Errorf("automatic provisioning checks the email domain, so it needs the provider's email to be trusted")
	}
	if err != nil {
		return err
	}
	if src.EmailVerifiedTrusted && !src.EmailTrusted {
		return fmt.Errorf("recording addresses as verified needs the provider's email to be trusted first")
	}
	for _, p := range []*string{&src.UsernameAttr, &src.EmailAttr, &src.DisplayAttr} {
		*p = strings.TrimSpace(*p)
	}
	if src.UsernameAttr == "" {
		src.UsernameAttr = "uid"
	}
	if src.EmailAttr == "" {
		src.EmailAttr = "email"
	}
	if src.DisplayAttr == "" {
		src.DisplayAttr = "displayName"
	}
	id, err := randomUUID()
	if err != nil {
		return err
	}
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO saml_sources(id,name,idp_entity_id,sso_url,idp_cert_pem,username_attr,email_attr,display_attr,allow_create,allowed_domains) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`), id, src.Name, src.IdPEntityID, src.SSOURL, strings.TrimSpace(src.IdPCertPEM), src.UsernameAttr, src.EmailAttr, src.DisplayAttr, src.AllowCreate, domains); err != nil {
		return err
	}
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO saml_source_options(source_id,email_trusted) VALUES($1,$2)`), id, src.EmailTrusted); err != nil {
		return err
	}
	if src.EmailVerifiedTrusted {
		if err = s.storeSAMLEmailVerifiedTrusted(ctx, id, true); err != nil {
			return err
		}
	}
	return s.Audit(ctx, actorID, "saml_source.created", remote, map[string]any{"source_id": id, "name": src.Name, "email_trusted": src.EmailTrusted, "email_verified_trusted": src.EmailVerifiedTrusted})
}

func (s *Store) storeSAMLEmailVerifiedTrusted(ctx context.Context, id string, trusted bool) error {
	_, err := s.db.ExecContext(ctx, s.query(`INSERT INTO saml_source_verified_trust(source_id,email_verified_trusted) VALUES($1,$2) ON CONFLICT(source_id) DO UPDATE SET email_verified_trusted=excluded.email_verified_trusted`), id, trusted)
	return err
}

// samlEmailVerifiedTrusted reads the flag that lets the source's addresses count as verified (RG-8). A source without
// a row, including every source that existed before the flag, is not.
func (s *Store) samlEmailVerifiedTrusted(ctx context.Context, id string) bool {
	var trusted bool
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT email_verified_trusted FROM saml_source_verified_trust WHERE source_id=$1`), id).Scan(&trusted); err != nil {
		return false
	}
	return trusted
}

// samlVerifiedAccounts counts the accounts whose current address is recorded as verified through this source.
func (s *Store) samlVerifiedAccounts(ctx context.Context, id string) int {
	var n int
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM users u JOIN user_verified_emails v ON v.user_id=u.id AND lower(v.email)=lower(u.email) WHERE u.email<>'' AND v.verified_by=$1`), "source:"+id).Scan(&n); err != nil {
		return 0
	}
	return n
}

// SetSAMLSourceEmailVerifiedTrusted decides whether an address the provider asserts is recorded as verified (and so
// sent as email_verified=true). It needs the email to be trusted. Addresses already recorded are not changed.
func (s *Store) SetSAMLSourceEmailVerifiedTrusted(ctx context.Context, actorID, id string, trusted bool, remote string) error {
	src, err := s.SAMLSource(ctx, id)
	if err != nil {
		return err
	}
	if trusted && !src.EmailTrusted {
		return fmt.Errorf("recording addresses as verified needs the provider's email to be trusted first")
	}
	if err = s.storeSAMLEmailVerifiedTrusted(ctx, id, trusted); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "saml_source.email_verified_trust_changed", remote, map[string]any{"source_id": id, "email_verified_trusted": trusted})
}

// samlEmailTrusted reads the trust setting; a source without a row (created by an older release before the setting
// existed and not backfilled) is not trusted.
func (s *Store) samlEmailTrusted(ctx context.Context, id string) bool {
	var trusted bool
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT email_trusted FROM saml_source_options WHERE source_id=$1`), id).Scan(&trusted); err != nil {
		return false
	}
	return trusted
}

// SetSAMLSourceEmailTrusted decides whether the identity provider's email address counts as verified. Turning it off
// stops automatic account creation from working (it checks the domain), so it is refused while creation is on.
func (s *Store) SetSAMLSourceEmailTrusted(ctx context.Context, actorID, id string, trusted bool, remote string) error {
	src, err := s.SAMLSource(ctx, id)
	if err != nil {
		return err
	}
	if !trusted && src.AllowCreate {
		return fmt.Errorf("this source creates accounts on first sign-in, which needs the email to be trusted: turn that off first")
	}
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO saml_source_options(source_id,email_trusted) VALUES($1,$2) ON CONFLICT(source_id) DO UPDATE SET email_trusted=excluded.email_trusted`), id, trusted); err != nil {
		return err
	}
	// Verification is meaningless without trust, so withdrawing trust withdraws the opt-in with it.
	if !trusted && src.EmailVerifiedTrusted {
		if err = s.storeSAMLEmailVerifiedTrusted(ctx, id, false); err != nil {
			return err
		}
		_ = s.Audit(ctx, actorID, "saml_source.email_verified_trust_changed", remote, map[string]any{"source_id": id, "email_verified_trusted": false})
	}
	return s.Audit(ctx, actorID, "saml_source.email_trust_changed", remote, map[string]any{"source_id": id, "email_trusted": trusted})
}

const samlSourceColumns = `id,name,idp_entity_id,sso_url,idp_cert_pem,username_attr,email_attr,display_attr,allow_create,allowed_domains,active`

func (s *Store) ListSAMLSources(ctx context.Context, activeOnly bool) ([]domain.SAMLSource, error) {
	q := `SELECT ` + samlSourceColumns + ` FROM saml_sources`
	if activeOnly {
		q += ` WHERE active=true`
	}
	rows, err := s.db.QueryContext(ctx, q+` ORDER BY lower(name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.SAMLSource
	for rows.Next() {
		var x domain.SAMLSource
		if err = rows.Scan(&x.ID, &x.Name, &x.IdPEntityID, &x.SSOURL, &x.IdPCertPEM, &x.UsernameAttr, &x.EmailAttr, &x.DisplayAttr, &x.AllowCreate, &x.AllowedDomains, &x.Active); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for i := range out {
		out[i].EmailTrusted = s.samlEmailTrusted(ctx, out[i].ID)
		out[i].EmailVerifiedTrusted = out[i].EmailTrusted && s.samlEmailVerifiedTrusted(ctx, out[i].ID)
		out[i].VerifiedAccounts = s.samlVerifiedAccounts(ctx, out[i].ID)
	}
	return out, nil
}

func (s *Store) SAMLSource(ctx context.Context, id string) (domain.SAMLSource, error) {
	var x domain.SAMLSource
	err := s.db.QueryRowContext(ctx, s.query(`SELECT `+samlSourceColumns+` FROM saml_sources WHERE id=$1`), id).Scan(&x.ID, &x.Name, &x.IdPEntityID, &x.SSOURL, &x.IdPCertPEM, &x.UsernameAttr, &x.EmailAttr, &x.DisplayAttr, &x.AllowCreate, &x.AllowedDomains, &x.Active)
	if err == sql.ErrNoRows {
		return x, fmt.Errorf("SAML source not found")
	}
	if err == nil {
		x.EmailTrusted = s.samlEmailTrusted(ctx, x.ID)
		x.EmailVerifiedTrusted = x.EmailTrusted && s.samlEmailVerifiedTrusted(ctx, x.ID)
	}
	return x, err
}

func (s *Store) SetSAMLSourceActive(ctx context.Context, actorID, id string, active bool, remote string) error {
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE saml_sources SET active=$1 WHERE id=$2`), active, id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("SAML source not found")
	}
	return s.Audit(ctx, actorID, "saml_source.status_changed", remote, map[string]any{"source_id": id, "active": active})
}

func (s *Store) DeleteSAMLSource(ctx context.Context, actorID, id, remote string) error {
	result, err := s.db.ExecContext(ctx, s.query(`DELETE FROM saml_sources WHERE id=$1`), id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("SAML source not found")
	}
	return s.Audit(ctx, actorID, "saml_source.deleted", remote, map[string]any{"source_id": id})
}

// SAMLLoginState is what the ACS endpoint needs to finish a flow.
type SAMLLoginState struct{ SourceID, RequestID, LinkUserID, Next string }

// CreateSAMLLoginState stores the request ID of an outgoing AuthnRequest under a one-time state.
func (s *Store) CreateSAMLLoginState(ctx context.Context, sourceID, requestID, linkUserID, next string) (string, error) {
	state, err := randomToken(32)
	if err != nil {
		return "", err
	}
	_, err = s.db.ExecContext(ctx, s.query(`INSERT INTO saml_login_states(state_hash,source_id,request_id,link_user_id,next,expires_at) VALUES($1,$2,$3,$4,$5,$6)`), hash(state), sourceID, requestID, linkUserID, next, time.Now().UTC().Add(socialStateLifetime))
	return state, err
}

func (s *Store) ConsumeSAMLLoginState(ctx context.Context, state string) (SAMLLoginState, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return SAMLLoginState{}, err
	}
	defer tx.Rollback()
	var st SAMLLoginState
	var expires time.Time
	if err = tx.QueryRowContext(ctx, s.query(`SELECT source_id,request_id,link_user_id,next,expires_at FROM saml_login_states WHERE state_hash=$1`), hash(state)).Scan(&st.SourceID, &st.RequestID, &st.LinkUserID, &st.Next, &expires); err != nil {
		return SAMLLoginState{}, fmt.Errorf("unknown or used state")
	}
	result, err := tx.ExecContext(ctx, s.query(`DELETE FROM saml_login_states WHERE state_hash=$1`), hash(state))
	if err != nil {
		return SAMLLoginState{}, err
	}
	if n, _ := result.RowsAffected(); n != 1 || !expires.After(time.Now().UTC()) {
		return SAMLLoginState{}, fmt.Errorf("unknown or used state")
	}
	return st, tx.Commit()
}

func samlClaims(src domain.SAMLSource, res saml.Result) (socialoidc.Claims, string) {
	first := func(name string) string {
		if v := res.Attributes[name]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	c := socialoidc.Claims{Subject: res.NameID, Email: first(src.EmailAttr), Name: first(src.DisplayAttr), PreferredUsername: first(src.UsernameAttr)}
	// A bare NameID that looks like an email address counts as the email when no attribute carries one.
	if c.Email == "" && strings.Contains(res.NameID, "@") {
		c.Email = res.NameID
	}
	// An assertion is signed by the provider the administrator chose, but that does not make every address it asserts a
	// verified one (a directory may let people edit their own mail attribute). It counts as verified only for a source
	// the administrator marked as authoritative for email. This claim feeds the allowed-domain check; recording the
	// address as verified additionally needs src.EmailVerifiedTrusted (SAMLSourceSignIn).
	c.EmailVerified = c.Email != "" && src.EmailTrusted
	return c, res.NameID
}

// SAMLSourceSignIn resolves an assertion to a local user, exactly like SocialSignIn:
// an existing link wins, otherwise an account is created when the source allows
// it, and an existing local account is never taken over by name or email match.
func (s *Store) SAMLSourceSignIn(ctx context.Context, src domain.SAMLSource, res saml.Result, remote string) (domain.User, error) {
	claims, nameID := samlClaims(src, res)
	var user domain.User
	err := s.db.QueryRowContext(ctx, s.query(`SELECT u.id,u.username,u.email,u.display_name,u.is_admin,u.active,u.created_at FROM saml_identities i JOIN users u ON u.id=i.user_id WHERE i.source_id=$1 AND i.name_id=$2`), src.ID, nameID).
		Scan(&user.ID, &user.Username, &user.Email, &user.DisplayName, &user.IsAdmin, &user.Active, &user.CreatedAt)
	if err == nil {
		if !user.Active {
			return domain.User{}, ErrSocialDisabled
		}
		_ = s.Audit(ctx, user.ID, "saml_source.login", remote, map[string]any{"source": src.Name})
		return user, nil
	}
	if err != sql.ErrNoRows {
		return domain.User{}, err
	}
	if src.AllowedDomains == "" || !src.AllowCreate {
		return domain.User{}, ErrSocialUnlinked
	}
	if !emailDomainAllowed(src.AllowedDomains, claims.Email, claims.EmailVerified) {
		return domain.User{}, ErrSocialDenied
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.User{}, err
	}
	defer tx.Rollback()
	// If another account already has the address, the new account is created without it: an email is never shared.
	if taken, terr := emailInUse(ctx, tx, s, claims.Email); terr != nil {
		return domain.User{}, terr
	} else if taken {
		claims.Email = ""
	}
	id, err := randomUUID()
	if err != nil {
		return domain.User{}, err
	}
	base := socialUsername(src.Name, claims)
	username := base
	for i := 2; ; i++ {
		var n int
		if err = tx.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM users WHERE lower(username)=lower($1)`), username).Scan(&n); err != nil {
			return domain.User{}, err
		}
		if n == 0 {
			break
		}
		if i > 1000 {
			return domain.User{}, fmt.Errorf("could not choose a username")
		}
		username = fmt.Sprintf("%s-%d", base, i)
	}
	display := claims.Name
	if display == "" {
		display = username
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO users(id,username,email,display_name,password_hash,active) VALUES($1,$2,$3,$4,$5,true)`), id, username, claims.Email, display, unusablePasswordHash); err != nil {
		return domain.User{}, err
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO saml_identities(source_id,name_id,user_id,email,provisioned) VALUES($1,$2,$3,$4,true)`), src.ID, nameID, id, claims.Email); err != nil {
		return domain.User{}, err
	}
	// Only a source the administrator opted in for verification records the address as verified (RG-8); email_trusted
	// alone only lets the address pass the domain check.
	if claims.Email != "" && claims.EmailVerified && src.EmailVerifiedTrusted {
		if err = s.recordVerifiedEmail(ctx, tx, id, claims.Email, "source:"+src.ID); err != nil {
			return domain.User{}, err
		}
	}
	if err = tx.Commit(); err != nil {
		return domain.User{}, err
	}
	_ = s.Audit(ctx, id, "saml_source.user_created", remote, map[string]any{"source": src.Name})
	return domain.User{ID: id, Username: username, Email: claims.Email, DisplayName: display, Active: true, CreatedAt: time.Now().UTC()}, nil
}

func (s *Store) LinkSAMLSourceIdentity(ctx context.Context, userID string, src domain.SAMLSource, res saml.Result, remote string) error {
	claims, nameID := samlClaims(src, res)
	var owner string
	err := s.db.QueryRowContext(ctx, s.query(`SELECT user_id FROM saml_identities WHERE source_id=$1 AND name_id=$2`), src.ID, nameID).Scan(&owner)
	if err == nil {
		if owner == userID {
			return nil
		}
		return fmt.Errorf("that %s account is already linked to another user", src.Name)
	}
	if err != sql.ErrNoRows {
		return err
	}
	var existing int
	if err = s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM saml_identities WHERE source_id=$1 AND user_id=$2`), src.ID, userID).Scan(&existing); err != nil {
		return err
	}
	if existing > 0 {
		return fmt.Errorf("you already have a %s account linked; unlink it first", src.Name)
	}
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO saml_identities(source_id,name_id,user_id,email) VALUES($1,$2,$3,$4)`), src.ID, nameID, userID, claims.Email); err != nil {
		return err
	}
	return s.Audit(ctx, userID, "saml_source.linked", remote, map[string]any{"source": src.Name})
}

func (s *Store) ListSAMLLinks(ctx context.Context, userID string) ([]domain.SAMLLink, error) {
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT i.source_id,src.name,i.name_id,i.email,i.provisioned,i.linked_at FROM saml_identities i JOIN saml_sources src ON src.id=i.source_id WHERE i.user_id=$1 ORDER BY lower(src.name)`), userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.SAMLLink
	for rows.Next() {
		var l domain.SAMLLink
		if err = rows.Scan(&l.SourceID, &l.SourceName, &l.NameID, &l.Email, &l.Provisioned, &l.LinkedAt); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (s *Store) UnlinkSAMLSourceIdentity(ctx context.Context, userID, sourceID, remote string) error {
	var provisioned bool
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT provisioned FROM saml_identities WHERE source_id=$1 AND user_id=$2`), sourceID, userID).Scan(&provisioned); err != nil {
		return fmt.Errorf("that account is not linked")
	}
	if provisioned {
		var others int
		if err := s.db.QueryRowContext(ctx, s.query(`SELECT (SELECT COUNT(*) FROM saml_identities WHERE user_id=$1 AND source_id<>$2)+(SELECT COUNT(*) FROM social_identities WHERE user_id=$1)`), userID, sourceID).Scan(&others); err != nil {
			return err
		}
		if others == 0 {
			return fmt.Errorf("this account was created by signing in with that provider and has no password, so it cannot be unlinked")
		}
	}
	if _, err := s.db.ExecContext(ctx, s.query(`DELETE FROM saml_identities WHERE source_id=$1 AND user_id=$2`), sourceID, userID); err != nil {
		return err
	}
	return s.Audit(ctx, userID, "saml_source.unlinked", remote, map[string]any{"source_id": sourceID})
}

// SetSAMLLoginRequestID records the AuthnRequest ID once it is known (the state
// is created first because it travels as the RelayState inside the request).
func (s *Store) SetSAMLLoginRequestID(ctx context.Context, state, requestID string) error {
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE saml_login_states SET request_id=$1 WHERE state_hash=$2`), requestID, hash(state))
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("unknown state")
	}
	return nil
}
