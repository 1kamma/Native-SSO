package store

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"nativesso/internal/webhook"
)

func openTestStore(t *testing.T, name string) *Store {
	t.Helper()
	ctx := context.Background()
	database, err := openTest(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(database.Close)
	if err = database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err = database.CreateInitialAdmin(ctx, "admin", "a@example.com", "Admin", "correct horse battery staple", ""); err != nil {
		t.Fatal(err)
	}
	return database
}

func TestScheduledTasksCleanupLeasesAndRetention(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "tasks.db")
	admin, _ := database.UserByUsername(ctx, "admin")
	tasks, err := database.ListScheduledTasks(ctx)
	if err != nil || len(tasks) != 6 {
		t.Fatalf("built-in tasks: %#v %v", tasks, err)
	}

	// expired and live data
	expired, live := time.Now().Add(-time.Hour).UTC(), time.Now().Add(time.Hour).UTC()
	for i, exp := range []time.Time{expired, live} {
		if _, err = database.db.ExecContext(ctx, database.tq(`INSERT INTO sessions(token_hash,user_id,csrf_token,expires_at) VALUES(?,?,?,?)`), []byte{byte(i)}, admin.ID, "c", exp); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().AddDate(0, 0, -60).UTC()
	if _, err = database.db.ExecContext(ctx, database.tq(`INSERT INTO email_outbox(id,to_address,subject,body,status,sent_at) VALUES('old','a@example.com','s','b','sent',?)`), old); err != nil {
		t.Fatal(err)
	}
	if _, err = database.db.ExecContext(ctx, database.tq(`INSERT INTO audit_events(event_type,occurred_at,payload) VALUES('ancient',?,'{}')`), time.Now().AddDate(-3, 0, 0).UTC()); err != nil {
		t.Fatal(err)
	}

	if err = database.RunDueScheduledTasks(ctx, "w1", time.Minute); err != nil {
		t.Fatal(err)
	}
	var sessions, mails, ancient int
	database.db.QueryRowContext(ctx, database.tq(`SELECT COUNT(*) FROM sessions`)).Scan(&sessions)
	database.db.QueryRowContext(ctx, database.tq(`SELECT COUNT(*) FROM email_outbox`)).Scan(&mails)
	database.db.QueryRowContext(ctx, database.tq(`SELECT COUNT(*) FROM audit_events WHERE event_type='ancient'`)).Scan(&ancient)
	if sessions != 1 || mails != 0 {
		t.Fatalf("cleanup left sessions=%d mails=%d", sessions, mails)
	}
	if ancient != 1 {
		t.Fatal("audit-retention is disabled by default and must not delete anything")
	}
	tasks, _ = database.ListScheduledTasks(ctx)
	for _, task := range tasks {
		if task.Name == "cleanup" && (task.LastRunAt == nil || !strings.HasPrefix(task.LastStatus, "removed") || !task.NextRunAt.After(time.Now().Add(50*time.Minute))) {
			t.Fatalf("cleanup bookkeeping: %#v", task)
		}
	}
	// not due again until its interval passes
	before := tasks
	if err = database.RunDueScheduledTasks(ctx, "w2", time.Minute); err != nil {
		t.Fatal(err)
	}
	after, _ := database.ListScheduledTasks(ctx)
	named := func(list []ScheduledTask, name string) ScheduledTask {
		for _, task := range list {
			if task.Name == name {
				return task
			}
		}
		t.Fatalf("task %q not found", name)
		return ScheduledTask{}
	}
	if b, a := named(before, "cleanup"), named(after, "cleanup"); b.LastRunAt == nil || a.LastRunAt == nil || !a.LastRunAt.Equal(*b.LastRunAt) {
		t.Fatal("task ran again before it was due")
	}

	// enable retention and request an immediate run
	if err = database.UpdateScheduledTask(ctx, admin.ID, "audit-retention", true, 60, 365, ""); err != nil {
		t.Fatal(err)
	}
	if err = database.UpdateScheduledTask(ctx, admin.ID, "audit-retention", true, 0, 365, ""); err == nil {
		t.Fatal("accepted a zero interval")
	}
	if err = database.UpdateScheduledTask(ctx, admin.ID, "missing", true, 60, 1, ""); err == nil {
		t.Fatal("updated a missing task")
	}
	if err = database.RunScheduledTaskNow(ctx, admin.ID, "audit-retention", ""); err != nil {
		t.Fatal(err)
	}
	if err = database.RunDueScheduledTasks(ctx, "w1", time.Minute); err != nil {
		t.Fatal(err)
	}
	database.db.QueryRowContext(ctx, database.tq(`SELECT COUNT(*) FROM audit_events WHERE event_type='ancient'`)).Scan(&ancient)
	if ancient != 0 {
		t.Fatal("audit retention did not run")
	}

	// a leased task is not claimed by another worker
	if _, err = database.db.ExecContext(ctx, database.tq(`UPDATE scheduled_tasks SET next_run_at=?, lease_owner='w9', lease_until=? WHERE name='cleanup'`), expired, live); err != nil {
		t.Fatal(err)
	}
	var lastRun sql.NullTime
	database.db.QueryRowContext(ctx, database.tq(`SELECT last_run_at FROM scheduled_tasks WHERE name='cleanup'`)).Scan(&lastRun)
	if err = database.RunDueScheduledTasks(ctx, "w1", time.Minute); err != nil {
		t.Fatal(err)
	}
	var after2 sql.NullTime
	database.db.QueryRowContext(ctx, database.tq(`SELECT last_run_at FROM scheduled_tasks WHERE name='cleanup'`)).Scan(&after2)
	if !after2.Time.Equal(lastRun.Time) {
		t.Fatal("a task leased by another worker was run")
	}
}

func TestNotificationRulesDispatchToEmailAndWebhook(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "notify.db")
	admin, _ := database.UserByUsername(ctx, "admin")

	for _, bad := range [][]string{
		{"x", "bad pattern", "email", "a@example.com"}, {"x", "a*b", "email", "a@example.com"},
		{"x", "auth.*", "email", "nonsense"}, {"x", "auth.*", "sms", "a@example.com"},
		{"x", "auth.*", "webhook", "http://example.com/hook"}, {"x", "auth.*", "webhook", "https://169.254.169.254/latest"},
		{"x", "auth.*", "webhook", "https://user:pw@example.com/"}, {"", "auth.*", "email", "a@example.com"},
	} {
		if err := database.CreateNotificationRule(ctx, admin.ID, bad[0], bad[1], bad[2], bad[3], "", ""); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	if err := database.CreateNotificationRule(ctx, admin.ID, "mail-admin", "user.*", "email", "ops@example.com", "ignored", ""); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateNotificationRule(ctx, admin.ID, "hook-all", "*", "webhook", "https://hooks.example.com/x", "s3cret", ""); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateNotificationRule(ctx, admin.ID, "paused", "role.created", "email", "never@example.com", "", ""); err != nil {
		t.Fatal(err)
	}
	rules, _ := database.ListNotificationRules(ctx)
	for _, r := range rules {
		if r.Name == "paused" {
			if err := database.SetNotificationRuleActive(ctx, admin.ID, r.ID, false, ""); err != nil {
				t.Fatal(err)
			}
		}
	}
	drain := func() {
		database.db.ExecContext(ctx, database.tq(`DELETE FROM email_outbox`))
		database.db.ExecContext(ctx, database.tq(`DELETE FROM webhook_outbox`))
	}
	drain()

	if err := database.CreateUser(ctx, admin.ID, "frank", "f@example.com", "Frank", "frank original password", ""); err != nil {
		t.Fatal(err)
	} // audits user.created
	var mailTo, mailSubject string
	if err := database.db.QueryRowContext(ctx, database.tq(`SELECT to_address,subject FROM email_outbox`)).Scan(&mailTo, &mailSubject); err != nil || mailTo != "ops@example.com" || !strings.Contains(mailSubject, "user.created") {
		t.Fatalf("email rule: %q %q %v", mailTo, mailSubject, err)
	}
	hook, err := database.ClaimDueWebhook(ctx, "w", time.Minute)
	if err != nil || !strings.Contains(hook.Body, `"event":"user.created"`) || hook.Secret != "s3cret" {
		t.Fatalf("webhook rule: %#v %v", hook, err)
	}
	var n int
	database.db.QueryRowContext(ctx, database.tq(`SELECT COUNT(*) FROM email_outbox WHERE to_address='never@example.com'`)).Scan(&n)
	if n != 0 {
		t.Fatal("a paused rule fired")
	}

	// the wildcard webhook rule sees events the email rule ignores, and delivery does not recurse
	drain()
	if err = database.CreateGroup(ctx, admin.ID, "g", "", ""); err != nil {
		t.Fatal(err)
	}
	database.db.QueryRowContext(ctx, database.tq(`SELECT COUNT(*) FROM email_outbox`)).Scan(&n)
	if n != 0 {
		t.Fatalf("user.* matched group.created")
	}
	database.db.QueryRowContext(ctx, database.tq(`SELECT COUNT(*) FROM webhook_outbox`)).Scan(&n)
	if n != 1 {
		t.Fatalf("webhook queue has %d messages, want exactly 1 (no feedback loop)", n)
	}

	// retry bookkeeping
	hook, _ = database.ClaimDueWebhook(ctx, "w", time.Minute)
	if err = database.FinishWebhook(ctx, "w", hook.ID, context_err{}); err != nil {
		t.Fatal(err)
	}
	if _, err = database.ClaimDueWebhook(ctx, "w", time.Minute); err == nil {
		t.Fatal("failed webhook retried immediately")
	}
	if err = database.DeleteNotificationRule(ctx, admin.ID, rules[0].ID, ""); err != nil {
		t.Fatal(err)
	}
	if err = database.DeleteNotificationRule(ctx, admin.ID, rules[0].ID, ""); err == nil {
		t.Fatal("deleted twice")
	}
}

type context_err struct{}

func (context_err) Error() string { return "receiver down" }

func TestWebhookSignatureAndTransportRules(t *testing.T) {
	var gotSig, gotBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := new(strings.Builder)
		b := make([]byte, 512)
		for {
			n, err := r.Body.Read(b)
			buf.Write(b[:n])
			if err != nil {
				break
			}
		}
		gotSig, gotBody = r.Header.Get("X-NativeSSO-Signature"), buf.String()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	body := []byte(`{"event":"x"}`)
	if err := webhook.Send(context.Background(), server.URL, "key", body); err != nil {
		t.Fatal(err)
	}
	if gotBody != string(body) || gotSig != webhook.Sign("key", body) || !strings.HasPrefix(gotSig, "sha256=") {
		t.Fatalf("body %q sig %q", gotBody, gotSig)
	}
	if webhook.Sign("key", body) == webhook.Sign("other", body) {
		t.Fatal("signature ignores the secret")
	}

	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:1/", http.StatusFound)
	}))
	defer failing.Close()
	if err := webhook.Send(context.Background(), failing.URL, "", body); err == nil {
		t.Fatal("redirect was treated as success")
	}
	if err := webhook.Send(context.Background(), "http://169.254.169.254/latest", "", body); err == nil {
		t.Fatal("link-local address was contacted")
	}
}
