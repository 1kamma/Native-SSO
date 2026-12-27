package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
	"nativesso/internal/domain"
	"nativesso/internal/password"
	"nativesso/internal/radiussource"
)

//go:embed migrations/*.sql
var migrations embed.FS

type Store struct {
	db                 *sql.DB
	dialect            string
	dummyHash          string
	timingFloor        time.Duration
	encryptionKey      []byte
	publicBaseURL      string
	releaseMaintenance func()
	debug              debugState
}

// SetPublicBaseURL sets the externally reachable URL of this server; it is
// embedded in issued certificates (CRL, OCSP and issuer locations).
func (s *Store) SetPublicBaseURL(u string) { s.publicBaseURL = strings.TrimRight(u, "/") }

func (s *Store) SetEncryptionKey(key []byte) { s.encryptionKey = append([]byte(nil), key...) }

func Open(ctx context.Context, dialect, databaseURL string) (*Store, error) {
	driver := "pgx"
	if dialect == "sqlite" {
		driver = "sqlite"
	}
	db, err := sql.Open(driver, databaseURL)
	if err != nil {
		return nil, err
	}
	if dialect == "sqlite" {
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)
		for _, pragma := range []string{"PRAGMA foreign_keys=ON", "PRAGMA journal_mode=WAL", "PRAGMA busy_timeout=5000"} {
			if _, err = db.ExecContext(ctx, pragma); err != nil {
				db.Close()
				return nil, err
			}
		}
	} else {
		db.SetMaxOpenConns(20)
		db.SetMaxIdleConns(5)
	}
	if err = db.PingContext(ctx); err != nil {
		db.Close()
		return nil, err
	}
	if dialect == "sqlite" {
		restrictSQLiteFiles(databaseURL)
	}
	// The timing-equalising hash is made from a random value, never from a string an attacker could know.
	secret, err := randomToken(32)
	if err != nil {
		db.Close()
		return nil, err
	}
	dummyHash, err := password.Hash(secret)
	if err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db, dialect: dialect, dummyHash: dummyHash}, nil
}

// restrictSQLiteFiles makes the database file readable by its owner only: it holds password hashes and,
// until every secret is encrypted, signing keys. SQLite gives the -wal and -shm files the same mode.
func restrictSQLiteFiles(dsn string) {
	path := strings.TrimPrefix(dsn, "file:")
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	// "file:///abs/path" is the URL form of an absolute path (an empty authority); with a host it is not a local file.
	if strings.HasPrefix(path, "//") {
		path = strings.TrimPrefix(path, "//")
		if !strings.HasPrefix(path, "/") {
			return
		}
	}
	// The driver sees the unescaped path, so that is the file to protect (CR-17).
	if decoded, err := url.PathUnescape(path); err == nil {
		path = decoded
	}
	if path == "" || path == ":memory:" {
		return
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if err := os.Chmod(path+suffix, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
			slog.Warn("cannot restrict the database file to its owner; it may be readable by others", "file", path+suffix, "error", err)
		}
	}
}

func (s *Store) Close() {
	_ = s.db.Close()
	if s.releaseMaintenance != nil {
		s.releaseMaintenance()
		s.releaseMaintenance = nil
	}
}

// Migrate applies the schema. The script is idempotent and runs on every start, so it may only hold statements
// that are safe to repeat; one-time data steps belong in Go, guarded by whether the schema step is new.
func (s *Store) Migrate(ctx context.Context) error {
	data, err := migrations.ReadFile("migrations/" + s.dialect + ".sql")
	if err != nil {
		return err
	}
	var recorded int
	firstWithLDAPStates := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM nativesso_schema WHERE version=47").Scan(&recorded) != nil || recorded == 0
	// The full placeholder sweep (A-1) is recorded as done only after it has succeeded (security_markers), so a failure or
	// a restart part-way means it runs again on the next start. Recording it with the schema version, before the sweep,
	// would have skipped it for good.
	var swept int
	firstFullPlaceholderSweep := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM security_markers WHERE name='placeholder_sweep_full'").Scan(&swept) != nil || swept == 0
	for _, statement := range strings.Split(string(data), ";") {
		statement = strings.TrimSpace(statement)
		if statement == "" {
			continue
		}
		if _, err = s.db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("migration: %w", err)
		}
	}
	if err = s.ensureCaseInsensitiveNames(ctx); err != nil {
		return err
	}
	if err = s.invalidatePlaceholderPasswords(ctx, firstFullPlaceholderSweep); err != nil {
		return err
	}
	if firstFullPlaceholderSweep {
		if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO security_markers(name) VALUES('placeholder_sweep_full') ON CONFLICT(name) DO NOTHING`)); err != nil {
			return err
		}
	}
	// Start a bounded transition window for pre-expiry service accounts.
	now := time.Now().UTC()
	if _, err = s.db.ExecContext(ctx, s.query("INSERT INTO service_token_lifetime(account_id,issued_at,expires_at) SELECT id,$1,$2 FROM service_accounts WHERE true ON CONFLICT(account_id) DO NOTHING"), now, now.Add(90*24*time.Hour)); err != nil {
		return err
	}
	if firstWithLDAPStates {
		return s.backfillLDAPUserStates(ctx)
	}
	return nil
}

// unusablePasswordHash is stored for accounts that have no local password (federated, SCIM, directory-synchronized).
// It is not a valid encoding, so password.Verify rejects it for every input.
const unusablePasswordHash = "!"

// placeholderPassword is what earlier versions hashed into those accounts' password_hash. Anyone could read it in
// the source, so any account still holding that hash is closed.
const placeholderPassword = "not-a-real-user-password"

// invalidatePlaceholderPasswords closes accounts that still hold the hash of the public placeholder. Earlier
// versions gave every federated, SCIM and directory-synchronized account that hash, which let anyone sign in to
// such an account locally. Only accounts that came from an external system are examined, and each is closed once,
// so after the first start this touches (almost) nothing.
//
// Link rows are ON DELETE CASCADE from their source, so an account whose source was deleted before the upgrade has no
// link left and was missed by that test. On the first start with this version (full=true) every account that has a
// password hash is therefore checked, once.
func (s *Store) invalidatePlaceholderPasswords(ctx context.Context, full bool) error {
	scope := ` AND (`
	if full {
		scope = ` AND (1=1 OR `
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,password_hash FROM users WHERE password_hash<>'!'`+scope+`
		id IN (SELECT user_id FROM social_identities WHERE provisioned=`+s.boolLiteral(true)+`)
		OR id IN (SELECT user_id FROM saml_identities WHERE provisioned=`+s.boolLiteral(true)+`)
		OR id IN (SELECT user_id FROM external_ldap_users) OR id IN (SELECT user_id FROM external_radius_users)
		OR id IN (SELECT user_id FROM external_scim_users) OR id IN (SELECT resource_id FROM scim_provisioned WHERE kind='user'))`)
	if err != nil {
		return err
	}
	type account struct{ id, hash string }
	var all []account
	for rows.Next() {
		var a account
		if err = rows.Scan(&a.id, &a.hash); err != nil {
			rows.Close()
			return err
		}
		all = append(all, a)
	}
	rows.Close()
	for _, a := range all {
		if password.Verify(a.hash, placeholderPassword) {
			// Anyone could have signed in to this account, so whatever they hold (sessions, tokens) ends with the password.
			tx, terr := s.db.BeginTx(ctx, nil)
			if terr != nil {
				return terr
			}
			if _, err = tx.ExecContext(ctx, s.query(`UPDATE users SET password_hash=$1 WHERE id=$2`), unusablePasswordHash, a.id); err == nil {
				err = s.revokeUserCredentials(ctx, tx, a.id)
			}
			if err == nil {
				err = tx.Commit()
			} else {
				tx.Rollback()
			}
			if err != nil {
				return err
			}
			_ = s.Audit(ctx, a.id, "security.placeholder_password_closed", "startup", map[string]any{})
		}
	}
	return nil
}

// backfillLDAPUserStates runs once, when a database first gets the ldap_user_states table. Every LDAP user that
// is disabled at that point was disabled by a synchronization (before this, a sync was the only thing that
// re-enabled them too), so they are recorded as such and still come back by themselves when the directory
// returns them.
func (s *Store) backfillLDAPUserStates(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO ldap_user_states(source_id,user_id,external_dn,username,display_name,email,disabled_by_sync)
        SELECT e.source_id,e.user_id,e.external_dn,u.username,u.display_name,u.email,`+s.boolLiteral(true)+`
        FROM external_ldap_users e JOIN users u ON u.id=e.user_id WHERE u.active=`+s.boolLiteral(false)+`
        ON CONFLICT(source_id,user_id) DO NOTHING`)
	if err != nil {
		return fmt.Errorf("migration: %w", err)
	}
	return nil
}

func (s *Store) Initialized(ctx context.Context) (bool, error) {
	var initialized bool
	err := s.db.QueryRowContext(ctx, "SELECT initialized FROM system_state WHERE id=1").Scan(&initialized)
	return initialized, err
}

func (s *Store) CreateInitialAdmin(ctx context.Context, username, email, displayName, rawPassword, remote string) error {
	hash, err := password.Hash(rawPassword)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, "UPDATE system_state SET initialized=true WHERE id=1 AND initialized=false")
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return fmt.Errorf("initial administrator already exists")
	}
	id, err := randomUUID()
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO users(id,username,email,display_name,password_hash,is_admin) VALUES($1,$2,$3,$4,$5,true)`), id, username, email, displayName, hash); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO audit_events(actor_id,event_type,remote_address,payload) VALUES($1,'setup.admin_created',$2,'{}')`), id, nullableIP(remote)); err != nil {
		return err
	}
	return tx.Commit()
}

// SetTimingFloor sets the least time a password check takes (see config.Config.TimingFloor).
func (s *Store) SetTimingFloor(d time.Duration) { s.timingFloor = d }

// padTo waits until the floor has passed since start, so a check that was quick (an unknown user, a local account) does
// not answer measurably sooner than one that needed the directory. It gives up with the context.
func (s *Store) padTo(ctx context.Context, start time.Time) {
	if wait := s.timingFloor - time.Since(start); wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
		}
	}
}

func (s *Store) Authenticate(ctx context.Context, username, rawPassword string) (domain.User, error) {
	// Non-web callers (LDAP, RADIUS, account re-verification) share one failure
	// budget per username, so guessing there cannot bypass the web lockout.
	remote := remoteFrom(ctx)
	// The attempt is reserved before the password is checked, so concurrent guesses cannot all slip under the limit.
	wait, reservation, berr := s.reserveService(ctx, username, remote)
	if berr != nil || wait > 0 {
		return domain.User{}, fmt.Errorf("invalid credentials")
	}
	user, challenge, err := s.AuthenticateInteractive(ctx, username, rawPassword)
	if err != nil {
		reservation.Fail()
		return domain.User{}, err
	}
	reservation.Release()
	// Non-interactive callers (LDAP and RADIUS server roles, APIs) cannot answer a challenge.
	if challenge != nil {
		return domain.User{}, fmt.Errorf("invalid credentials")
	}
	return user, nil
}

// AuthenticateInteractive is Authenticate for callers that can ask the user a
// follow-up question: when an external RADIUS source answers with an
// Access-Challenge it returns the challenge instead of a user.
func (s *Store) AuthenticateInteractive(ctx context.Context, username, rawPassword string) (domain.User, *domain.RADIUSChallenge, error) {
	start := time.Now()
	user, challenge, err := s.authenticateInteractive(ctx, username, rawPassword)
	s.padTo(ctx, start)
	return user, challenge, err
}

func (s *Store) authenticateInteractive(ctx context.Context, username, rawPassword string) (domain.User, *domain.RADIUSChallenge, error) {
	var user domain.User
	var hash string
	err := s.db.QueryRowContext(ctx, s.query(`SELECT id,username,email,display_name,is_admin,active,created_at,password_hash FROM users WHERE lower(username)=lower($1)`), username).
		Scan(&user.ID, &user.Username, &user.Email, &user.DisplayName, &user.IsAdmin, &user.Active, &user.CreatedAt, &hash)
	if err != nil {
		password.Verify(s.dummyHash, rawPassword)
		if errors.Is(err, sql.ErrNoRows) {
			// A name that is not in canonical form (padding, invisible characters) never reaches an upstream server or
			// becomes an account: it would be a look-alike of another name.
			normalized, nameErr := NormalizeUsername(username)
			sources, sourceErr := s.ActiveJITRADIUSSources(ctx)
			if nameErr != nil || normalized != username {
				sourceErr = fmt.Errorf("username not in canonical form")
			}
			if sourceErr == nil {
				for _, source := range sources {
					out, exErr := radiussource.Exchange(source, username, rawPassword, nil)
					if exErr != nil || out.Code == radiussource.Reject {
						continue
					}
					if out.Code == radiussource.Challenge {
						ch, cerr := s.storeRADIUSChallenge(ctx, source.ID, username, "", out, 1)
						if cerr == nil {
							return domain.User{}, ch, nil
						}
						continue
					}
					provisioned, provisionErr := s.ProvisionRADIUSUser(ctx, source.ID, username)
					if provisionErr == nil {
						_ = s.Audit(ctx, provisioned.ID, "radius_source.user_provisioned", "", map[string]any{"source_id": source.ID})
						return provisioned, nil, nil
					}
				}
			}
		}
		return domain.User{}, nil, fmt.Errorf("invalid credentials")
	}
	if !user.Active {
		password.Verify(s.dummyHash, rawPassword)
		return domain.User{}, nil, fmt.Errorf("invalid credentials")
	}
	source, sourceErr := s.ExternalLDAPSourceForUser(ctx, user.ID)
	if sourceErr == nil {
		password.Verify(s.dummyHash, rawPassword)
		if source.Active && s.authenticateLinkedLDAP(ctx, source, user.ID, rawPassword) {
			return user, nil, nil
		}
		return domain.User{}, nil, fmt.Errorf("invalid credentials")
	}
	if !errors.Is(sourceErr, sql.ErrNoRows) {
		return domain.User{}, nil, fmt.Errorf("invalid credentials")
	}
	radiusSource, radiusErr := s.ExternalRADIUSSourceForUser(ctx, user.ID)
	if radiusErr == nil {
		password.Verify(s.dummyHash, rawPassword)
		if radiusSource.Active {
			out, exErr := radiussource.Exchange(radiusSource, user.Username, rawPassword, nil)
			if exErr == nil && out.Code == radiussource.Accept {
				return user, nil, nil
			}
			if exErr == nil && out.Code == radiussource.Challenge {
				if ch, cerr := s.storeRADIUSChallenge(ctx, radiusSource.ID, user.Username, user.ID, out, 1); cerr == nil {
					return domain.User{}, ch, nil
				}
			}
		}
		return domain.User{}, nil, fmt.Errorf("invalid credentials")
	}
	if !errors.Is(radiusErr, sql.ErrNoRows) {
		return domain.User{}, nil, fmt.Errorf("invalid credentials")
	}
	if hash == unusablePasswordHash {
		password.Verify(s.dummyHash, rawPassword)
		return domain.User{}, nil, fmt.Errorf("invalid credentials")
	}
	if password.Verify(hash, rawPassword) {
		return user, nil, nil
	}
	return domain.User{}, nil, fmt.Errorf("invalid credentials")
}

func (s *Store) CreateSession(ctx context.Context, userID string, lifetime time.Duration, remote string) (string, string, error) {
	return s.createSession(ctx, userID, lifetime, remote, "password", false, "password")
}

// CreateSourcedSession opens a session and records how the user signed in
// (see domain.Session.Source), so applications can accept only some methods.
// assured marks a sign-in that already included a second factor.
func (s *Store) CreateSourcedSession(ctx context.Context, userID string, lifetime time.Duration, remote, method, source string, assured bool) (string, string, error) {
	if source == "" {
		source = "password"
	}
	return s.createSession(ctx, userID, lifetime, remote, method, assured, source)
}

func (s *Store) CreateAssuredSession(ctx context.Context, userID string, lifetime time.Duration, remote, method string) (string, string, error) {
	source := "password"
	if method == "passkey" {
		source = "passkey"
	}
	return s.createSession(ctx, userID, lifetime, remote, method, true, source)
}

func (s *Store) createSession(ctx context.Context, userID string, lifetime time.Duration, remote, method string, assured bool, source string) (string, string, error) {
	token, err := randomToken(32)
	if err != nil {
		return "", "", err
	}
	csrf, err := randomToken(32)
	if err != nil {
		return "", "", err
	}
	digest := sha256.Sum256([]byte(token))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", "", err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, s.query(`INSERT INTO sessions(token_hash,user_id,csrf_token,expires_at) VALUES($1,$2,$3,$4)`), digest[:], userID, csrf, time.Now().UTC().Add(lifetime))
	if err != nil {
		return "", "", err
	}
	var mfaAt any
	if assured {
		mfaAt = time.Now().UTC()
	}
	_, err = tx.ExecContext(ctx, s.query(`INSERT INTO session_assurance(session_hash,auth_method,mfa_at) VALUES($1,$2,$3)`), digest[:], method, mfaAt)
	if err != nil {
		return "", "", err
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO session_sources(session_hash,source) VALUES($1,$2)`), digest[:], source); err != nil {
		return "", "", err
	}
	if err = tx.Commit(); err != nil {
		return "", "", err
	}
	_ = s.Audit(ctx, userID, "auth.login", remote, map[string]any{"method": method, "mfa": assured, "source": source})
	return token, csrf, err
}

func (s *Store) Session(ctx context.Context, token string) (domain.Session, error) {
	var session domain.Session
	var authenticatedAt *time.Time
	var sessionCreatedAt time.Time
	digest := sha256.Sum256([]byte(token))
	err := s.db.QueryRowContext(ctx, s.query(`SELECT u.id,u.username,u.email,u.display_name,u.is_admin,u.active,u.created_at,`+emailVerifiedSQL("u")+`,s.csrf_token,s.expires_at,COALESCE(a.auth_method,'unknown'),a.authenticated_at,s.created_at,a.mfa_at,COALESCE(src.source,'') FROM sessions s JOIN users u ON u.id=s.user_id LEFT JOIN session_assurance a ON a.session_hash=s.token_hash LEFT JOIN session_sources src ON src.session_hash=s.token_hash WHERE s.token_hash=$1 AND s.expires_at>CURRENT_TIMESTAMP AND u.active=true`), digest[:]).
		Scan(&session.User.ID, &session.User.Username, &session.User.Email, &session.User.DisplayName, &session.User.IsAdmin, &session.User.Active, &session.User.CreatedAt, &session.User.EmailVerified, &session.CSRFToken, &session.ExpiresAt, &session.AuthMethod, &authenticatedAt, &sessionCreatedAt, &session.MFAAt, &session.Source)
	if err == nil {
		// Sessions opened before sign-in sources were recorded.
		if session.Source == "" {
			session.Source = "password"
			if session.AuthMethod == "passkey" {
				session.Source = "passkey"
			}
		}
		session.AuthenticatedAt = sessionCreatedAt
		if authenticatedAt != nil {
			session.AuthenticatedAt = *authenticatedAt
		}
	}
	return session, err
}

func (s *Store) MarkSessionMFA(ctx context.Context, token, method, remote string) error {
	digest := sha256.Sum256([]byte(token))
	result, err := s.db.ExecContext(ctx, s.query(`INSERT INTO session_assurance(session_hash,auth_method,authenticated_at,mfa_at) SELECT token_hash,$2,created_at,CURRENT_TIMESTAMP FROM sessions WHERE token_hash=$1 AND expires_at>CURRENT_TIMESTAMP ON CONFLICT(session_hash) DO UPDATE SET auth_method=$2,mfa_at=CURRENT_TIMESTAMP`), digest[:], method)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return fmt.Errorf("session expired")
	}
	session, err := s.Session(ctx, token)
	if err == nil {
		_ = s.Audit(ctx, session.User.ID, "auth.step_up", remote, map[string]any{"method": method})
	}
	return err
}

// RotateSession gives a session a new token and CSRF token, keeping everything else (user, expiry, assurance,
// sign-in source, idle clock, the application sessions it approved). It is used when a session's assurance is
// raised (step-up), so a session identifier or CSRF token that leaked before the user proved a second factor
// does not carry the raised assurance with it.
func (s *Store) RotateSession(ctx context.Context, token string) (string, string, error) {
	newToken, err := randomToken(32)
	if err != nil {
		return "", "", err
	}
	csrf, err := randomToken(32)
	if err != nil {
		return "", "", err
	}
	oldHash, newHash := sha256.Sum256([]byte(token)), sha256.Sum256([]byte(newToken))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", "", err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, s.query(`INSERT INTO sessions(token_hash,user_id,csrf_token,expires_at,created_at) SELECT $1,user_id,$2,expires_at,created_at FROM sessions WHERE token_hash=$3 AND expires_at>CURRENT_TIMESTAMP`), newHash[:], csrf, oldHash[:])
	if err != nil {
		return "", "", err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return "", "", fmt.Errorf("session expired")
	}
	// Each statement gets exactly the arguments it uses (PostgreSQL cannot type a parameter a statement ignores), and
	// a parameter in a select list is cast so PostgreSQL knows what it is. SQLite must not be given the cast: it would
	// treat "bytea" as a numeric affinity and mangle the hash.
	hashParam := "$1"
	if s.dialect == "postgres" {
		hashParam = "CAST($1 AS bytea)"
	}
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO session_assurance(session_hash,auth_method,authenticated_at,mfa_at) SELECT ` + hashParam + `,auth_method,authenticated_at,mfa_at FROM session_assurance WHERE session_hash=$2`, []any{newHash[:], oldHash[:]}},
		{`INSERT INTO session_sources(session_hash,source) SELECT ` + hashParam + `,source FROM session_sources WHERE session_hash=$2`, []any{newHash[:], oldHash[:]}},
		{`INSERT INTO session_idle(session_hash,idle_reset_at) SELECT ` + hashParam + `,idle_reset_at FROM session_idle WHERE session_hash=$2`, []any{newHash[:], oldHash[:]}},
		{`UPDATE proxy_session_origin SET idp_session_hash=$1 WHERE idp_session_hash=$2`, []any{newHash[:], oldHash[:]}},
		{`DELETE FROM sessions WHERE token_hash=$1`, []any{oldHash[:]}},
	} {
		if _, err = tx.ExecContext(ctx, s.query(statement.sql), statement.args...); err != nil {
			return "", "", err
		}
	}
	if err = tx.Commit(); err != nil {
		return "", "", err
	}
	return newToken, csrf, nil
}

func (s *Store) DeleteSession(ctx context.Context, token string) error {
	digest := sha256.Sum256([]byte(token))
	_, err := s.db.ExecContext(ctx, s.query("DELETE FROM sessions WHERE token_hash=$1"), digest[:])
	return err
}

func (s *Store) ListUsers(ctx context.Context) ([]domain.User, error) {
	rows, err := s.db.QueryContext(ctx, `WITH RECURSIVE eg(user_id,gid) AS (SELECT user_id,group_id FROM group_memberships UNION SELECT e.user_id,p.parent_group_id FROM group_parents p JOIN eg e ON p.child_group_id=e.gid)
		SELECT id,username,email,display_name,is_admin,active,created_at,`+emailVerifiedSQL("users")+`,EXISTS (SELECT 1 FROM eg JOIN admin_groups a ON a.group_id=eg.gid WHERE eg.user_id=users.id) FROM users ORDER BY lower(username)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var users []domain.User
	for rows.Next() {
		var user domain.User
		if err = rows.Scan(&user.ID, &user.Username, &user.Email, &user.DisplayName, &user.IsAdmin, &user.Active, &user.CreatedAt, &user.EmailVerified, &user.AdminViaGroup); err != nil {
			return nil, err
		}
		users = append(users, user)
	}
	return users, rows.Err()
}

func (s *Store) CreateUser(ctx context.Context, actorID, username, email, displayName, rawPassword, remote string) error {
	if username == "" || displayName == "" {
		return fmt.Errorf("username and display name are required")
	}
	if taken, takenErr := emailTakenByOther(ctx, s.db, s, email, ""); takenErr != nil {
		return takenErr
	} else if taken {
		return fmt.Errorf("email address %q is already used by another account", email)
	}
	if taken, takenErr := nameTaken(ctx, s.db, "users", "username", username, ""); takenErr != nil {
		return takenErr
	} else if taken {
		return fmt.Errorf("a user with a name that looks the same already exists")
	}
	hash, err := password.Hash(rawPassword)
	if err != nil {
		return err
	}
	id, err := randomUUID()
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, s.query(`INSERT INTO users(id,username,email,display_name,password_hash) VALUES($1,$2,$3,$4,$5)`), id, username, email, displayName, hash)
	if err == nil {
		_ = s.Audit(ctx, actorID, "user.created", remote, map[string]any{"username": username})
	}
	return err
}

func (s *Store) Audit(ctx context.Context, actorID, event, remote string, payload map[string]any) error {
	stored := payload
	// Request details read from the HTTP headers are recorded with every event raised during that request.
	if meta, ok := RequestMetaFrom(ctx); ok && len(meta) > 0 {
		stored = make(map[string]any, len(payload)+1)
		for k, v := range payload {
			stored[k] = v
		}
		if _, exists := stored["request"]; !exists {
			stored["request"] = meta
		}
	}
	data, err := json.Marshal(stored)
	if err != nil {
		slog.Error("audit serialization failed", "event", event)
		return err
	}
	var actor any
	if actorID != "" {
		actor = actorID
	}
	statement := `INSERT INTO audit_events(actor_id,event_type,remote_address,payload) VALUES($1,$2,$3,$4)`
	if s.dialect == "postgres" {
		statement = `INSERT INTO audit_events(actor_id,event_type,remote_address,payload) VALUES($1,$2,$3,CAST($4 AS jsonb))`
	}
	_, err = s.db.ExecContext(ctx, s.query(statement), actor, event, nullableIP(remote), string(data))
	if err == nil {
		s.dispatchNotifications(ctx, actorID, event, time.Now(), payload)
	} else {
		slog.Error("audit persistence failed", "event", event)
	}
	return err
}

func randomToken(size int) (string, error) {
	b := make([]byte, size)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func randomUUID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
func nullableIP(remote string) any {
	host, _, err := net.SplitHostPort(remote)
	if err == nil {
		return host
	}
	if net.ParseIP(remote) != nil {
		return remote
	}
	return nil
}

func (s *Store) query(statement string) string {
	if s.dialect != "sqlite" {
		return statement
	}
	for index := 9; index >= 1; index-- {
		statement = strings.ReplaceAll(statement, fmt.Sprintf("$%d", index), fmt.Sprintf("?%d", index))
	}
	return statement
}

// ensureCaseInsensitiveNames makes user names and group names unique ignoring case on PostgreSQL (RG-17), as they
// are on SQLite. Two concurrent creates that differ only in case could otherwise both pass the COUNT check. An index
// is created only when no duplicate exists yet, so an installation that has one still starts: it logs a warning, and
// the index can be added by hand after the duplicate is renamed.
func (s *Store) ensureCaseInsensitiveNames(ctx context.Context) error {
	if s.dialect != "postgres" {
		return nil
	}
	for _, index := range []struct{ name, table, column string }{
		{"users_username_lower_idx", "users", "username"},
		{"groups_name_lower_idx", "groups", "name"},
	} {
		var duplicates int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT 1 FROM `+index.table+` GROUP BY lower(`+index.column+`) HAVING COUNT(*) > 1) d`).Scan(&duplicates); err != nil {
			return err
		}
		if duplicates > 0 {
			slog.Warn("a unique index on lower("+index.column+") was not created because two names differ only in case; rename one and restart", "index", index.name, "table", index.table)
			continue
		}
		if _, err := s.db.ExecContext(ctx, `CREATE UNIQUE INDEX IF NOT EXISTS `+index.name+` ON `+index.table+` (lower(`+index.column+`))`); err != nil {
			return fmt.Errorf("migration: %w", err)
		}
	}
	return nil
}
