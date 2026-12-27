package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"nativesso/internal/debugtrace"
	"regexp"
	"strings"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/safehttp"
	"nativesso/internal/socialoidc"
)

// Outcomes of a social sign-in that the HTTP layer reports differently.
var (
	ErrSocialUnlinked = errors.New("no local account is linked to this social identity")
	ErrSocialDenied   = errors.New("this social identity is not allowed")
	ErrSocialDisabled = errors.New("the linked account is disabled")
)

const socialStateLifetime = 10 * time.Minute

func normalizeDomains(raw string) (string, error) {
	var out []string
	for _, d := range strings.FieldsFunc(strings.ToLower(raw), func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == ';' }) {
		d = strings.TrimPrefix(d, "@")
		if !regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?\.[a-z]{2,}$`).MatchString(d) {
			return "", fmt.Errorf("%q is not a valid email domain", d)
		}
		out = append(out, d)
	}
	return strings.Join(out, ","), nil
}

func (s *Store) CreateSocialSource(ctx context.Context, actorID string, src domain.SocialSource, remote string) error {
	src.Name, src.Issuer, src.ClientID = strings.TrimSpace(src.Name), strings.TrimRight(strings.TrimSpace(src.Issuer), "/"), strings.TrimSpace(src.ClientID)
	if src.Name == "" || len(src.Name) > 60 || src.ClientID == "" {
		return fmt.Errorf("name and client ID are required (name up to 60 characters)")
	}
	if err := safehttp.CheckURL(src.Issuer); err != nil {
		return fmt.Errorf("issuer: %w", err)
	}
	scopes := strings.Fields(src.Scopes)
	if len(scopes) == 0 {
		scopes = []string{"openid", "email", "profile"}
	}
	hasOpenID := false
	for _, sc := range scopes {
		if sc == "openid" {
			hasOpenID = true
		}
	}
	if !hasOpenID {
		return fmt.Errorf("the openid scope is required")
	}
	domains, err := normalizeDomains(src.AllowedDomains)
	if src.AllowCreate && domains == "" {
		return fmt.Errorf("automatic provisioning requires an allowed email domain")
	}
	if err != nil {
		return err
	}
	id, err := randomUUID()
	if err != nil {
		return err
	}
	if src.ClientSecret, err = s.sealSecret("Social client:"+id, src.ClientSecret); err != nil {
		return err
	}
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO social_sources(id,name,issuer,client_id,client_secret,scopes,allow_create,allowed_domains) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`), id, src.Name, src.Issuer, src.ClientID, src.ClientSecret, strings.Join(scopes, " "), src.AllowCreate, domains); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "social_source.created", remote, map[string]any{"source_id": id, "name": src.Name, "allow_create": src.AllowCreate})
}

func (s *Store) scanSocialSources(rows *sql.Rows, withSecret bool) ([]domain.SocialSource, error) {
	defer rows.Close()
	var out []domain.SocialSource
	for rows.Next() {
		var src domain.SocialSource
		if err := rows.Scan(&src.ID, &src.Name, &src.Issuer, &src.ClientID, &src.ClientSecret, &src.Scopes, &src.AllowCreate, &src.AllowedDomains, &src.Active); err != nil {
			return nil, err
		}
		if !withSecret {
			src.ClientSecret = ""
		} else {
			var err error
			if src.ClientSecret, err = s.openSecret("Social client:"+src.ID, src.ClientSecret); err != nil {
				return nil, err
			}
		}
		out = append(out, src)
	}
	return out, rows.Err()
}

const socialColumns = `id,name,issuer,client_id,client_secret,scopes,allow_create,allowed_domains,active`

// ListSocialSources omits client secrets. activeOnly limits it to sources shown on the login page.
func (s *Store) ListSocialSources(ctx context.Context, activeOnly bool) ([]domain.SocialSource, error) {
	q := `SELECT ` + socialColumns + ` FROM social_sources`
	if activeOnly {
		q += ` WHERE active=true`
	}
	rows, err := s.db.QueryContext(ctx, q+` ORDER BY lower(name)`)
	if err != nil {
		return nil, err
	}
	return s.scanSocialSources(rows, false)
}

// SocialSource returns one source including its secret.
func (s *Store) SocialSource(ctx context.Context, id string) (domain.SocialSource, error) {
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT `+socialColumns+` FROM social_sources WHERE id=$1`), id)
	if err != nil {
		return domain.SocialSource{}, err
	}
	list, err := s.scanSocialSources(rows, true)
	if err != nil {
		return domain.SocialSource{}, err
	}
	if len(list) == 0 {
		return domain.SocialSource{}, fmt.Errorf("social source not found")
	}
	return list[0], nil
}

func (s *Store) SetSocialSourceActive(ctx context.Context, actorID, id string, active bool, remote string) error {
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE social_sources SET active=$1 WHERE id=$2`), active, id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("social source not found")
	}
	return s.Audit(ctx, actorID, "social_source.status_changed", remote, map[string]any{"source_id": id, "active": active})
}

// DeleteSocialSource removes a source and every link to it. Users created
// through it stay but lose that way to sign in.
func (s *Store) DeleteSocialSource(ctx context.Context, actorID, id, remote string) error {
	result, err := s.db.ExecContext(ctx, s.query(`DELETE FROM social_sources WHERE id=$1`), id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("social source not found")
	}
	return s.Audit(ctx, actorID, "social_source.deleted", remote, map[string]any{"source_id": id})
}

// TestSocialSource checks that discovery works.
func (s *Store) TestSocialSource(ctx context.Context, id string) error {
	src, err := s.SocialSource(ctx, id)
	if err != nil {
		return err
	}
	_, err = socialoidc.Discover(debugtrace.WithSource(ctx, src.ID), src.Issuer)
	return err
}

// SocialLoginState is what the callback needs to finish a flow.
type SocialLoginState = domain.SocialLoginState

// CreateSocialLoginState stores the one-time state for a flow and returns the
// values the authorization request needs. linkUserID is set when an already
// signed-in user is linking an account.
func (s *Store) CreateSocialLoginState(ctx context.Context, sourceID, linkUserID, next string) (state, nonce, verifier string, err error) {
	if state, err = randomToken(32); err != nil {
		return
	}
	if nonce, err = randomToken(24); err != nil {
		return
	}
	if verifier, err = randomToken(48); err != nil {
		return
	}
	digest := sha256.Sum256([]byte(state))
	_, err = s.db.ExecContext(ctx, s.query(`INSERT INTO social_login_states(state_hash,source_id,nonce,code_verifier,link_user_id,next,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7)`), digest[:], sourceID, nonce, verifier, linkUserID, next, time.Now().UTC().Add(socialStateLifetime))
	return
}

// ConsumeSocialLoginState returns and deletes a state; it works once.
func (s *Store) ConsumeSocialLoginState(ctx context.Context, state string) (SocialLoginState, error) {
	digest := sha256.Sum256([]byte(state))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return SocialLoginState{}, err
	}
	defer tx.Rollback()
	var st SocialLoginState
	var expires time.Time
	if err = tx.QueryRowContext(ctx, s.query(`SELECT source_id,nonce,code_verifier,link_user_id,next,expires_at FROM social_login_states WHERE state_hash=$1`), digest[:]).Scan(&st.SourceID, &st.Nonce, &st.CodeVerifier, &st.LinkUserID, &st.Next, &expires); err != nil {
		return SocialLoginState{}, fmt.Errorf("unknown or used state")
	}
	result, err := tx.ExecContext(ctx, s.query(`DELETE FROM social_login_states WHERE state_hash=$1`), digest[:])
	if err != nil {
		return SocialLoginState{}, err
	}
	if n, _ := result.RowsAffected(); n != 1 || !expires.After(time.Now().UTC()) {
		return SocialLoginState{}, fmt.Errorf("unknown or used state")
	}
	return st, tx.Commit()
}

var usernameChars = regexp.MustCompile(`[^a-z0-9._-]+`)

// socialUsername derives a JIT username. The name the identity provider sends is user-chosen at many providers,
// so it is never used verbatim: it is prefixed with the source's own name (for example "gitlab-jdoe"). That keeps
// a user at a social or SAML source from squatting the name of a directory user who has not been imported yet.
func socialUsername(sourceName string, c socialoidc.Claims) string {
	base := c.PreferredUsername
	if base == "" {
		base, _, _ = strings.Cut(c.Email, "@")
	}
	base = strings.Trim(usernameChars.ReplaceAllString(strings.ToLower(base), "-"), "-.")
	if base == "" {
		base = "user"
	}
	if len(base) > 40 {
		base = base[:40]
	}
	prefix := strings.Trim(usernameChars.ReplaceAllString(strings.ToLower(sourceName), "-"), "-.")
	if len(prefix) > 12 {
		prefix = strings.Trim(prefix[:12], "-.")
	}
	if prefix == "" {
		prefix = "ext"
	}
	return prefix + "-" + base
}

// emailInUse reports whether another account already has this address. Accounts created on first sign-in
// must not share an email with an existing one, or applications that identify people by email would
// confuse them.
func emailInUse(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, s *Store, email string) (bool, error) {
	if strings.TrimSpace(email) == "" {
		return false, nil
	}
	var n int
	err := q.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM users WHERE lower(email)=lower($1)`), email).Scan(&n)
	return n > 0, err
}

// emailTakenByOther reports whether an account other than excludeID already has this address.
func emailTakenByOther(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, s *Store, email, excludeID string) (bool, error) {
	if strings.TrimSpace(email) == "" {
		return false, nil
	}
	var n int
	err := q.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM users WHERE lower(email)=lower($1) AND id<>$2`), email, excludeID).Scan(&n)
	return n > 0, err
}

func emailDomainAllowed(domains, email string, verified bool) bool {
	if domains == "" {
		return true
	}
	_, host, ok := strings.Cut(strings.ToLower(email), "@")
	if !ok || !verified {
		return false
	}
	for _, d := range strings.Split(domains, ",") {
		if host == d {
			return true
		}
	}
	return false
}

// SocialSignIn resolves verified claims to a local user. An existing link wins;
// otherwise a user is created when the source allows it and the email domain
// rules pass. It never attaches a social identity to an existing local account
// by matching names or emails, which would let anyone who controls such an
// identity take over that account; use LinkSocialIdentity while signed in.
func (s *Store) SocialSignIn(ctx context.Context, src domain.SocialSource, c socialoidc.Claims, remote string) (domain.User, error) {
	var user domain.User
	err := s.db.QueryRowContext(ctx, s.query(`SELECT u.id,u.username,u.email,u.display_name,u.is_admin,u.active,u.created_at FROM social_identities i JOIN users u ON u.id=i.user_id WHERE i.source_id=$1 AND i.subject=$2`), src.ID, c.Subject).
		Scan(&user.ID, &user.Username, &user.Email, &user.DisplayName, &user.IsAdmin, &user.Active, &user.CreatedAt)
	if err == nil {
		if !user.Active {
			return domain.User{}, ErrSocialDisabled
		}
		_, _ = s.db.ExecContext(ctx, s.query(`UPDATE social_identities SET email=$1 WHERE source_id=$2 AND subject=$3`), c.Email, src.ID, c.Subject)
		_ = s.Audit(ctx, user.ID, "social.login", remote, map[string]any{"source": src.Name})
		return user, nil
	}
	if err != sql.ErrNoRows {
		return domain.User{}, err
	}
	if src.AllowedDomains == "" || !src.AllowCreate {
		return domain.User{}, ErrSocialUnlinked
	}
	if !emailDomainAllowed(src.AllowedDomains, c.Email, c.EmailVerified) {
		return domain.User{}, ErrSocialDenied
	}
	// An address the provider did not verify is not stored: applications may use the email as the user's identity.
	if !c.EmailVerified {
		c.Email = ""
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.User{}, err
	}
	defer tx.Rollback()
	// If another account already has the address, the new account is created without it: an email is never shared.
	if taken, terr := emailInUse(ctx, tx, s, c.Email); terr != nil {
		return domain.User{}, terr
	} else if taken {
		c.Email = ""
	}
	id, err := randomUUID()
	if err != nil {
		return domain.User{}, err
	}
	base := socialUsername(src.Name, c)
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
	display := c.Name
	if display == "" {
		display = username
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO users(id,username,email,display_name,password_hash,active) VALUES($1,$2,$3,$4,$5,true)`), id, username, c.Email, display, unusablePasswordHash); err != nil {
		return domain.User{}, err
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO social_identities(source_id,subject,user_id,email,provisioned) VALUES($1,$2,$3,$4,true)`), src.ID, c.Subject, id, c.Email); err != nil {
		return domain.User{}, err
	}
	// c.Email is blank unless the provider verified it (above).
	if c.Email != "" {
		if err = s.recordVerifiedEmail(ctx, tx, id, c.Email, "source:"+src.ID); err != nil {
			return domain.User{}, err
		}
	}
	if err = tx.Commit(); err != nil {
		return domain.User{}, err
	}
	_ = s.Audit(ctx, id, "social.user_created", remote, map[string]any{"source": src.Name})
	return domain.User{ID: id, Username: username, Email: c.Email, DisplayName: display, Active: true, CreatedAt: time.Now().UTC()}, nil
}

// LinkSocialIdentity attaches an identity to a signed-in user. One identity can
// belong to one account, and a user has at most one identity per source.
func (s *Store) LinkSocialIdentity(ctx context.Context, userID string, src domain.SocialSource, c socialoidc.Claims, remote string) error {
	var owner string
	err := s.db.QueryRowContext(ctx, s.query(`SELECT user_id FROM social_identities WHERE source_id=$1 AND subject=$2`), src.ID, c.Subject).Scan(&owner)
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
	if err = s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM social_identities WHERE source_id=$1 AND user_id=$2`), src.ID, userID).Scan(&existing); err != nil {
		return err
	}
	if existing > 0 {
		return fmt.Errorf("you already have a %s account linked; unlink it first", src.Name)
	}
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO social_identities(source_id,subject,user_id,email) VALUES($1,$2,$3,$4)`), src.ID, c.Subject, userID, c.Email); err != nil {
		return err
	}
	return s.Audit(ctx, userID, "social.linked", remote, map[string]any{"source": src.Name})
}

// ListSocialIdentities lists a user's linked accounts.
func (s *Store) ListSocialIdentities(ctx context.Context, userID string) ([]domain.SocialIdentity, error) {
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT i.source_id,src.name,i.subject,i.email,i.provisioned,i.linked_at FROM social_identities i JOIN social_sources src ON src.id=i.source_id WHERE i.user_id=$1 ORDER BY lower(src.name)`), userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.SocialIdentity
	for rows.Next() {
		var i domain.SocialIdentity
		if err = rows.Scan(&i.SourceID, &i.SourceName, &i.Subject, &i.Email, &i.Provisioned, &i.LinkedAt); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// UnlinkSocialIdentity removes a link. Accounts created through a social
// sign-in have no password, so their last such link cannot be removed.
func (s *Store) UnlinkSocialIdentity(ctx context.Context, userID, sourceID, remote string) error {
	var provisioned bool
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT provisioned FROM social_identities WHERE source_id=$1 AND user_id=$2`), sourceID, userID).Scan(&provisioned); err != nil {
		return fmt.Errorf("that account is not linked")
	}
	if provisioned {
		var others int
		if err := s.db.QueryRowContext(ctx, s.query(`SELECT (SELECT COUNT(*) FROM social_identities WHERE user_id=$1 AND source_id<>$2)+(SELECT COUNT(*) FROM saml_identities WHERE user_id=$1)`), userID, sourceID).Scan(&others); err != nil {
			return err
		}
		if others == 0 {
			return fmt.Errorf("this account was created by signing in with that provider and has no password, so it cannot be unlinked")
		}
	}
	if _, err := s.db.ExecContext(ctx, s.query(`DELETE FROM social_identities WHERE source_id=$1 AND user_id=$2`), sourceID, userID); err != nil {
		return err
	}
	return s.Audit(ctx, userID, "social.unlinked", remote, map[string]any{"source_id": sourceID})
}
