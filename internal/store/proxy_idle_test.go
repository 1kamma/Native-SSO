package store

import (
	"context"
	"testing"
	"time"

	"nativesso/internal/domain"
)

// AU-3: an application session ends with the idle timeout of the IdP session it came from, even if that session
// row is never touched again.
func TestProxySessionHonoursIdleTimeout(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, "proxy-idle.db")
	admin, _ := s.UserByUsername(ctx, "admin")
	idp, _, err := s.CreateSession(ctx, admin.ID, time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO proxy_apps(id,name,external_url,host,mode) VALUES('app1','app1','https://app.example.com','app.example.com','forward')`)); err != nil {
		t.Fatal(err)
	}
	appToken := "app-session-token"
	exp := time.Now().UTC().Add(time.Hour)
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO proxy_sessions(token_hash,app_id,user_id,expires_at) VALUES($1,'app1',$2,$3)`), hash(appToken), admin.ID, exp); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO proxy_session_origin(token_hash,idp_session_hash) VALUES($1,$2)`), hash(appToken), hash(idp)); err != nil {
		t.Fatal(err)
	}
	if err = s.SaveSessionSettings(ctx, admin.ID, domain.SessionSettings{SessionLifetimeMinutes: 720, IdleTimeoutMinutes: 10}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err = s.ProxySessionUser(ctx, appToken, "app1"); err != nil {
		t.Fatalf("fresh session refused: %v", err)
	}
	if _, err = s.TouchSessionIdle(ctx, idp, 10); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.ExecContext(ctx, s.query(`UPDATE session_idle SET idle_reset_at=$1 WHERE session_hash=$2`), time.Now().UTC().Add(-11*time.Minute), hash(idp)); err != nil {
		t.Fatal(err)
	}
	if _, err = s.ProxySessionUser(ctx, appToken, "app1"); err == nil {
		t.Fatal("application session outlived the idle timeout")
	}
}
