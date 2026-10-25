package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"nativesso/internal/domain"
	"nativesso/internal/password"
)

//go:embed migrations/*.sql
var migrations embed.FS

type Store struct {
	pool      *pgxpool.Pool
	dummyHash string
}

func Open(ctx context.Context, databaseURL string) (*Store, error) {
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil { return nil, err }
	if err = pool.Ping(ctx); err != nil { pool.Close(); return nil, err }
	dummyHash, err := password.Hash("not-a-real-user-password")
	if err != nil { pool.Close(); return nil, err }
	return &Store{pool: pool, dummyHash: dummyHash}, nil
}

func (s *Store) Close() { s.pool.Close() }

func (s *Store) Migrate(ctx context.Context) error {
	sql, err := migrations.ReadFile("migrations/0001.sql")
	if err != nil { return err }
	_, err = s.pool.Exec(ctx, string(sql), pgx.QueryExecModeSimpleProtocol)
	return err
}

func (s *Store) Initialized(ctx context.Context) (bool, error) {
	var initialized bool
	err := s.pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM users)").Scan(&initialized)
	return initialized, err
}

func (s *Store) CreateInitialAdmin(ctx context.Context, username, email, displayName, rawPassword, remote string) error {
	hash, err := password.Hash(rawPassword)
	if err != nil { return err }
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil { return err }
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(704621819)"); err != nil { return err }
	var exists bool
	if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM users)").Scan(&exists); err != nil { return err }
	if exists { return fmt.Errorf("initial administrator already exists") }
	id, err := randomUUID()
	if err != nil { return err }
	if _, err = tx.Exec(ctx, `INSERT INTO users(id,username,email,display_name,password_hash,is_admin) VALUES($1,$2,$3,$4,$5,true)`, id, username, email, displayName, hash); err != nil { return err }
	if _, err = tx.Exec(ctx, `INSERT INTO audit_events(actor_id,event_type,remote_address,payload) VALUES($1,'setup.admin_created',$2,'{}')`, id, nullableIP(remote)); err != nil { return err }
	return tx.Commit(ctx)
}

func (s *Store) Authenticate(ctx context.Context, username, rawPassword string) (domain.User, error) {
	var user domain.User
	var hash string
	err := s.pool.QueryRow(ctx, `SELECT id::text,username,email,display_name,is_admin,active,created_at,password_hash FROM users WHERE lower(username)=lower($1)`, username).
		Scan(&user.ID,&user.Username,&user.Email,&user.DisplayName,&user.IsAdmin,&user.Active,&user.CreatedAt,&hash)
	if err != nil {
		password.Verify(s.dummyHash, rawPassword)
		return domain.User{}, fmt.Errorf("invalid credentials")
	}
	if !user.Active || !password.Verify(hash, rawPassword) { return domain.User{}, fmt.Errorf("invalid credentials") }
	return user, nil
}

func (s *Store) CreateSession(ctx context.Context, userID string, lifetime time.Duration, remote string) (string, string, error) {
	token, err := randomToken(32); if err != nil { return "", "", err }
	csrf, err := randomToken(32); if err != nil { return "", "", err }
	digest := sha256.Sum256([]byte(token))
	_, err = s.pool.Exec(ctx, `INSERT INTO sessions(token_hash,user_id,csrf_token,expires_at) VALUES($1,$2,$3,$4)`, digest[:], userID, csrf, time.Now().Add(lifetime))
	if err == nil { _ = s.Audit(ctx, userID, "auth.login", remote, map[string]any{}) }
	return token, csrf, err
}

func (s *Store) Session(ctx context.Context, token string) (domain.Session, error) {
	var session domain.Session
	digest := sha256.Sum256([]byte(token))
	err := s.pool.QueryRow(ctx, `SELECT u.id::text,u.username,u.email,u.display_name,u.is_admin,u.active,u.created_at,s.csrf_token,s.expires_at FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.expires_at>now() AND u.active`, digest[:]).
		Scan(&session.User.ID,&session.User.Username,&session.User.Email,&session.User.DisplayName,&session.User.IsAdmin,&session.User.Active,&session.User.CreatedAt,&session.CSRFToken,&session.ExpiresAt)
	return session, err
}

func (s *Store) DeleteSession(ctx context.Context, token string) error {
	digest := sha256.Sum256([]byte(token)); _, err := s.pool.Exec(ctx, "DELETE FROM sessions WHERE token_hash=$1", digest[:]); return err
}

func (s *Store) ListUsers(ctx context.Context) ([]domain.User, error) {
	rows, err := s.pool.Query(ctx, `SELECT id::text,username,email,display_name,is_admin,active,created_at FROM users ORDER BY lower(username)`)
	if err != nil { return nil, err }; defer rows.Close()
	var users []domain.User
	for rows.Next() { var u domain.User; if err=rows.Scan(&u.ID,&u.Username,&u.Email,&u.DisplayName,&u.IsAdmin,&u.Active,&u.CreatedAt); err != nil { return nil, err }; users=append(users,u) }
	return users, rows.Err()
}

func (s *Store) CreateUser(ctx context.Context, actorID, username, email, displayName, rawPassword, remote string) error {
	if username == "" || displayName == "" { return fmt.Errorf("username and display name are required") }
	hash, err := password.Hash(rawPassword); if err != nil { return err }
	id, err := randomUUID(); if err != nil { return err }
	_, err = s.pool.Exec(ctx, `INSERT INTO users(id,username,email,display_name,password_hash) VALUES($1,$2,$3,$4,$5)`, id, username, email, displayName, hash)
	if err == nil { _ = s.Audit(ctx, actorID, "user.created", remote, map[string]any{"username":username}) }
	return err
}

func (s *Store) Audit(ctx context.Context, actorID, event, remote string, payload map[string]any) error {
	data, err := json.Marshal(payload); if err != nil { return err }
	var actor any; if actorID != "" { actor = actorID }
	_, err = s.pool.Exec(ctx, `INSERT INTO audit_events(actor_id,event_type,remote_address,payload) VALUES($1,$2,$3,$4)`, actor,event,nullableIP(remote),data)
	return err
}

func randomToken(size int) (string,error) { b:=make([]byte,size); if _,err:=rand.Read(b);err!=nil{return "",err}; return base64.RawURLEncoding.EncodeToString(b),nil }
func randomUUID() (string,error) { b:=make([]byte,16);if _,err:=rand.Read(b);err!=nil{return "",err};b[6]=(b[6]&0x0f)|0x40;b[8]=(b[8]&0x3f)|0x80;return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",b[0:4],b[4:6],b[6:8],b[8:10],b[10:16]),nil }
func nullableIP(remote string) any { host,_,err:=net.SplitHostPort(remote);if err==nil{return host};if net.ParseIP(remote)!=nil{return remote};return nil }

