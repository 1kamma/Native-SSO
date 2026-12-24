package store

import (
	"context"
	"database/sql"
	"fmt"
	"nativesso/internal/domain"
	"time"
)

type ScheduledTask = domain.ScheduledTask

// taskRunners are the built-in jobs. Names are the primary keys in scheduled_tasks.
func (s *Store) taskRunner(name string) func(ctx context.Context, param int) (string, error) {
	switch name {
	case "cleanup":
		return s.runCleanup
	case "audit-retention":
		return s.runAuditRetention
	case "scim-sync":
		return s.runSCIMSync
	case "app-provisioning":
		return s.runAppProvisioning
	case "key-rotation":
		return s.runKeyRotation
	case "pki-expiry":
		return s.runPKIExpiry
	}
	return nil
}

func (s *Store) ListScheduledTasks(ctx context.Context) ([]ScheduledTask, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name,description,interval_minutes,enabled,param,next_run_at,last_run_at,last_status,last_duration_ms FROM scheduled_tasks ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tasks []ScheduledTask
	for rows.Next() {
		var t ScheduledTask
		var last sql.NullTime
		if err = rows.Scan(&t.Name, &t.Description, &t.IntervalMinutes, &t.Enabled, &t.Param, &t.NextRunAt, &last, &t.LastStatus, &t.LastDurationMS); err != nil {
			return nil, err
		}
		if last.Valid {
			v := last.Time
			t.LastRunAt = &v
		}
		tasks = append(tasks, t)
	}
	return tasks, rows.Err()
}

// MinAuditRetentionDays is the shortest audit retention a user who is not an administrator may configure.
const MinAuditRetentionDays = 90

// UpdateScheduledTask changes a task's schedule and retention parameter.
func (s *Store) UpdateScheduledTask(ctx context.Context, actorID, name string, enabled bool, intervalMinutes, param int, remote string) error {
	if intervalMinutes < 1 || intervalMinutes > 525600 {
		return fmt.Errorf("interval must be between 1 minute and 1 year")
	}
	if param < 1 || param > 36500 {
		return fmt.Errorf("retention must be between 1 and 36500 days")
	}
	// A delegated user with tasks.manage could erase the audit trail of what they did by setting the retention to a
	// day and running the task. Keeping fewer than MinAuditRetentionDays is an administrator's decision.
	if name == "audit-retention" && enabled && param < MinAuditRetentionDays {
		if err := s.requireAdminActor(ctx); err != nil {
			return fmt.Errorf("audit retention below %d days can only be set by an administrator", MinAuditRetentionDays)
		}
	}
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE scheduled_tasks SET enabled=$1,interval_minutes=$2,param=$3 WHERE name=$4`), enabled, intervalMinutes, param, name)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("task not found")
	}
	return s.Audit(ctx, actorID, "task.updated", remote, map[string]any{"task": name, "enabled": enabled, "interval_minutes": intervalMinutes, "retention_days": param})
}

// RunScheduledTaskNow makes a task due immediately; a worker picks it up.
func (s *Store) RunScheduledTaskNow(ctx context.Context, actorID, name, remote string) error {
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE scheduled_tasks SET next_run_at=$1 WHERE name=$2 AND enabled=true`), time.Now().UTC().Add(-time.Second), name)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("task not found or disabled")
	}
	return s.Audit(ctx, actorID, "task.run_requested", remote, map[string]any{"task": name})
}

// RunDueScheduledTasks claims and runs every due task on behalf of owner. The
// conditional update lets several workers share one database: only one wins.
func (s *Store) RunDueScheduledTasks(ctx context.Context, owner string, lease time.Duration) error {
	now := time.Now().UTC()
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT name,param,interval_minutes FROM scheduled_tasks WHERE enabled=true AND next_run_at<=$1 AND (lease_until IS NULL OR lease_until<$1)`), now)
	if err != nil {
		return err
	}
	type due struct {
		name            string
		param, interval int
	}
	var tasks []due
	for rows.Next() {
		var d due
		if err = rows.Scan(&d.name, &d.param, &d.interval); err != nil {
			rows.Close()
			return err
		}
		tasks = append(tasks, d)
	}
	rows.Close()
	for _, task := range tasks {
		result, err := s.db.ExecContext(ctx, s.query(`UPDATE scheduled_tasks SET lease_owner=$1,lease_until=$2 WHERE name=$3 AND enabled=true AND next_run_at<=$4 AND (lease_until IS NULL OR lease_until<$4)`), owner, now.Add(lease), task.name, now)
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n != 1 {
			continue
		}
		started := time.Now()
		status := "ok"
		run := s.taskRunner(task.name)
		var runErr error
		if run == nil {
			runErr = fmt.Errorf("unknown task")
		} else {
			status, runErr = run(ctx, task.param)
		}
		if runErr != nil {
			status = "failed: " + runErr.Error()
		}
		if len(status) > 500 {
			status = status[:500]
		}
		finished := time.Now().UTC()
		if _, err = s.db.ExecContext(ctx, s.query(`UPDATE scheduled_tasks SET lease_owner='',lease_until=NULL,last_run_at=$1,last_status=$2,last_duration_ms=$3,next_run_at=$4 WHERE name=$5 AND lease_owner=$6`), finished, status, int(time.Since(started).Milliseconds()), finished.Add(time.Duration(task.interval)*time.Minute), task.name, owner); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) runCleanup(ctx context.Context, retentionDays int) (string, error) {
	now := time.Now().UTC()
	old := now.AddDate(0, 0, -retentionDays)
	total, err := s.PruneRetiredSigningKeys(ctx)
	if err != nil {
		return "", err
	}
	for _, statement := range cleanupStatements(now, old) {
		var result sql.Result
		var err error
		if statement.arg == nil { // a statement with no placeholder is run with no argument: PostgreSQL cannot type an unused one
			result, err = s.db.ExecContext(ctx, s.query(statement.sql))
		} else {
			result, err = s.db.ExecContext(ctx, s.query(statement.sql), statement.arg)
		}
		if err != nil {
			return "", err
		}
		n, _ := result.RowsAffected()
		total += n
	}
	return fmt.Sprintf("removed %d expired rows", total), nil
}

func (s *Store) runAuditRetention(ctx context.Context, days int) (string, error) {
	result, err := s.db.ExecContext(ctx, s.query(`DELETE FROM audit_events WHERE occurred_at<$1`), time.Now().UTC().AddDate(0, 0, -days))
	if err != nil {
		return "", err
	}
	n, _ := result.RowsAffected()
	return fmt.Sprintf("removed %d audit events older than %d days", n, days), nil
}

// cleanupStatement is one DELETE of the cleanup task: arg is bound to $1, or nil when the statement has no placeholder.
type cleanupStatement struct {
	sql string
	arg any
}

func cleanupStatements(now, old time.Time) []cleanupStatement {
	return []cleanupStatement{
		{`DELETE FROM saml_debug_messages WHERE created_at<$1`, now.Add(-samlDebugMaxAge)},
		{`DELETE FROM sessions WHERE expires_at<$1`, now},
		{`DELETE FROM oidc_authorization_codes WHERE expires_at<$1`, now},
		{`DELETE FROM oidc_access_tokens WHERE expires_at<$1`, now},
		{`DELETE FROM oidc_refresh_tokens WHERE expires_at<$1`, now},
		{`DELETE FROM password_reset_tokens WHERE expires_at<$1`, now},
		{`DELETE FROM social_login_states WHERE expires_at<$1`, now},
		{`DELETE FROM saml_login_states WHERE expires_at<$1`, now},
		{`DELETE FROM radius_source_challenges WHERE expires_at<$1`, now},
		{`DELETE FROM proxy_sessions WHERE expires_at<$1`, now},
		{`DELETE FROM saml_idp_retired WHERE retired_at<$1`, now.AddDate(0, 0, -31)},
		{`DELETE FROM login_attempts WHERE occurred_at<$1`, now.AddDate(0, 0, -91)},
		{`DELETE FROM radius_challenges WHERE expires_at<$1`, now},
		{`DELETE FROM radius_sessions WHERE status='stopped' AND stopped_at<$1`, old},
		{`DELETE FROM proxy_logins WHERE expires_at<$1`, now},
		// Origins of proxy logins that were authorized but never completed (closed tab, blocked cookies): their login row
		// has just been removed, and nothing else would ever remove them.
		{`DELETE FROM proxy_login_origin WHERE NOT EXISTS (SELECT 1 FROM proxy_logins l WHERE l.state_hash=proxy_login_origin.state_hash)`, nil},
		{`DELETE FROM oidc_used_codes WHERE expires_at<$1`, now},
		{`DELETE FROM email_outbox WHERE subject='Reset your NativeSSO password' AND created_at<=$1`, now.Add(-passwordResetLifetime)},
		{`DELETE FROM email_outbox WHERE status='failed' AND created_at<$1`, old},
		{`DELETE FROM webhook_outbox WHERE status='failed' AND created_at<$1`, old},
		{`DELETE FROM email_outbox WHERE status='sent' AND sent_at<$1`, old},
		{`DELETE FROM webhook_outbox WHERE status='sent' AND sent_at<$1`, old},
	}
}
