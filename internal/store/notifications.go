package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"nativesso/internal/domain"
	"net"
	"net/mail"
	"net/url"
	"strings"
	"time"
)

type NotificationRule = domain.NotificationRule

func patternMatches(pattern, event string) bool {
	if pattern == "*" {
		return true
	}
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(event, strings.TrimSuffix(pattern, "*"))
	}
	return pattern == event
}

func validWebhookURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return fmt.Errorf("webhook URL must be an absolute URL without credentials")
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	loopback := host == "localhost" || (ip != nil && ip.IsLoopback())
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback) {
		return fmt.Errorf("webhook URL must use HTTPS (HTTP only for loopback)")
	}
	if ip != nil && (ip.IsLinkLocalUnicast() || ip.IsUnspecified()) {
		return fmt.Errorf("webhook URL must not target link-local or unspecified addresses")
	}
	return nil
}

func (s *Store) ListNotificationRules(ctx context.Context) ([]NotificationRule, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,name,event_pattern,channel,target,secret<>'',active,created_at FROM notification_rules ORDER BY lower(name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var rules []NotificationRule
	for rows.Next() {
		var r NotificationRule
		if err = rows.Scan(&r.ID, &r.Name, &r.EventPattern, &r.Channel, &r.Target, &r.HasSecret, &r.Active, &r.CreatedAt); err != nil {
			return nil, err
		}
		if r.Channel == "webhook" {
			r.Target = redactWebhookTarget(s.openTarget("Webhook rule target:"+r.ID, r.Target))
		}
		rules = append(rules, r)
	}
	return rules, rows.Err()
}

// CreateNotificationRule adds a rule. For webhooks, secret signs each payload
// with HMAC-SHA256 so receivers can verify it came from this server.
func (s *Store) CreateNotificationRule(ctx context.Context, actorID, name, pattern, channel, target, secret, remote string) error {
	name, pattern, target = strings.TrimSpace(name), strings.TrimSpace(pattern), strings.TrimSpace(target)
	if name == "" || len(name) > 100 {
		return fmt.Errorf("name must contain 1 to 100 characters")
	}
	star := strings.Index(pattern, "*")
	if pattern == "" || len(pattern) > 100 || strings.ContainsAny(pattern, " \t\r\n") || (star >= 0 && star != len(pattern)-1) {
		return fmt.Errorf("event pattern must be an event name, a prefix ending in *, or *")
	}
	// A wildcard rule sends a stream of audit events (failed-login names, addresses, admin actions) to an outside
	// target, so it needs the right to read the audit log.
	if star >= 0 {
		if err := s.requireCoversPermissions(ctx, []string{"audit.read"}); err != nil {
			return fmt.Errorf("a wildcard event pattern needs the audit.read permission")
		}
	}
	switch channel {
	case "email":
		if _, err := mail.ParseAddress(target); err != nil {
			return fmt.Errorf("invalid email address")
		}
		secret = ""
	case "webhook":
		if err := validWebhookURL(target); err != nil {
			return err
		}
	default:
		return fmt.Errorf("channel must be email or webhook")
	}
	id, err := randomUUID()
	if err != nil {
		return err
	}
	if secret, err = s.sealSecret("Webhook rule:"+id, secret); err != nil {
		return err
	}
	// Chat webhook URLs (Slack, Teams, Discord) are credentials: whoever has the URL can post. Store them sealed.
	storedTarget := target
	if channel == "webhook" {
		if storedTarget, err = s.sealSecret("Webhook rule target:"+id, target); err != nil {
			return err
		}
	}
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO notification_rules(id,name,event_pattern,channel,target,secret) VALUES($1,$2,$3,$4,$5,$6)`), id, name, pattern, channel, storedTarget, secret); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "notification_rule.created", remote, map[string]any{"rule_id": id, "pattern": pattern, "channel": channel})
}

func (s *Store) SetNotificationRuleActive(ctx context.Context, actorID, id string, active bool, remote string) error {
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE notification_rules SET active=$1 WHERE id=$2`), active, id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("rule not found")
	}
	return s.Audit(ctx, actorID, "notification_rule.status_changed", remote, map[string]any{"rule_id": id, "active": active})
}

func (s *Store) DeleteNotificationRule(ctx context.Context, actorID, id, remote string) error {
	result, err := s.db.ExecContext(ctx, s.query(`DELETE FROM notification_rules WHERE id=$1`), id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("rule not found")
	}
	return s.Audit(ctx, actorID, "notification_rule.deleted", remote, map[string]any{"rule_id": id})
}

// openTarget returns a stored webhook URL: sealed values are decrypted, older plain ones are returned as they are.
func (s *Store) openTarget(purpose, stored string) string {
	if !strings.HasPrefix(stored, sealedPrefix) {
		return stored
	}
	plain, err := s.openSecret(purpose, stored)
	if err != nil {
		return ""
	}
	return plain
}

// redactWebhookTarget shows where a webhook goes without showing the secret part of its URL.
func redactWebhookTarget(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(webhook)"
	}
	return u.Scheme + "://" + u.Host + "/…"
}

// dispatchNotifications queues a message for each matching rule. It never
// calls Audit, so notifications cannot trigger further notifications.
func (s *Store) dispatchNotifications(ctx context.Context, actorID, event string, occurred time.Time, payload map[string]any) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,event_pattern,channel,target,secret FROM notification_rules WHERE active=true`)
	if err != nil {
		slog.Error("notification rules unavailable")
		return
	}
	type rule struct{ id, pattern, channel, target, secret string }
	var rules []rule
	for rows.Next() {
		var r rule
		if rows.Scan(&r.id, &r.pattern, &r.channel, &r.target, &r.secret) == nil && patternMatches(r.pattern, event) {
			rules = append(rules, r)
		}
	}
	rows.Close()
	if len(rules) == 0 {
		return
	}
	body, _ := json.Marshal(map[string]any{"event": event, "actor_id": actorID, "occurred_at": occurred.UTC().Format(time.RFC3339), "payload": payload})
	for _, r := range rules {
		id, err := randomUUID()
		if err != nil {
			continue
		}
		switch r.channel {
		case "email":
			text := fmt.Sprintf("NativeSSO recorded the event %q at %s.\n\n%s\n", event, occurred.UTC().Format(time.RFC1123), body)
			if sealed, sealErr := s.sealSecret("Recovery email:"+id, text); sealErr == nil {
				text = sealed
			} else {
				slog.Error("notification email could not be sealed", "rule", r.id)
				continue
			}
			_, err = s.db.ExecContext(ctx, s.query(`INSERT INTO email_outbox(id,to_address,subject,body) VALUES($1,$2,$3,$4)`), id, r.target, "NativeSSO event: "+event, text)
		case "webhook":
			secret, e := s.openSecret("Webhook rule:"+r.id, r.secret)
			if e == nil {
				secret, e = s.sealSecret("Webhook delivery:"+id, secret)
			}
			if e != nil {
				slog.Error("webhook secret unavailable", "rule", r.id)
				continue
			}
			target := s.openTarget("Webhook rule target:"+r.id, r.target)
			if target == "" {
				slog.Error("webhook target unavailable", "rule", r.id)
				continue
			}
			if target, e = s.sealSecret("Webhook delivery url:"+id, target); e != nil {
				slog.Error("webhook target could not be sealed", "rule", r.id)
				continue
			}
			_, err = s.db.ExecContext(ctx, s.query(`INSERT INTO webhook_outbox(id,url,body,secret) VALUES($1,$2,$3,$4)`), id, target, string(body), secret)
		}
		if err != nil {
			slog.Error("notification enqueue failed", "rule", r.id)
		}
	}
}

// OutboxWebhook is a queued webhook delivery.
type OutboxWebhook struct {
	ID, URL, Body, Secret string
	Attempts              int
}

// ClaimDueWebhook leases one due webhook, safely across several workers.
func (s *Store) ClaimDueWebhook(ctx context.Context, owner string, lease time.Duration) (OutboxWebhook, error) {
	now := time.Now().UTC()
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT id FROM webhook_outbox WHERE status='pending' AND next_attempt_at<=$1 AND (lease_until IS NULL OR lease_until<$1) ORDER BY next_attempt_at LIMIT 10`), now)
	if err != nil {
		return OutboxWebhook{}, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return OutboxWebhook{}, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	for _, id := range ids {
		result, err := s.db.ExecContext(ctx, s.query(`UPDATE webhook_outbox SET lease_owner=$1,lease_until=$2 WHERE id=$3 AND status='pending' AND (lease_until IS NULL OR lease_until<$4)`), owner, now.Add(lease), id, now)
		if err != nil {
			return OutboxWebhook{}, err
		}
		if n, _ := result.RowsAffected(); n != 1 {
			continue
		}
		var w OutboxWebhook
		if err = s.db.QueryRowContext(ctx, s.query(`SELECT id,url,body,secret,attempts FROM webhook_outbox WHERE id=$1`), id).Scan(&w.ID, &w.URL, &w.Body, &w.Secret, &w.Attempts); err != nil {
			return OutboxWebhook{}, err
		}
		if w.Secret, err = s.openSecret("Webhook delivery:"+w.ID, w.Secret); err != nil {
			return OutboxWebhook{}, err
		}
		w.URL = s.openTarget("Webhook delivery url:"+w.ID, w.URL)
		if w.URL == "" {
			return OutboxWebhook{}, fmt.Errorf("the webhook target cannot be read")
		}
		return w, nil
	}
	return OutboxWebhook{}, sql.ErrNoRows
}

// FinishWebhook records a delivery result with the same backoff as email.
func (s *Store) FinishWebhook(ctx context.Context, owner, id string, sendErr error) error {
	var attempts int
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT attempts FROM webhook_outbox WHERE id=$1 AND lease_owner=$2`), id, owner).Scan(&attempts); err != nil {
		return fmt.Errorf("webhook lease was lost")
	}
	attempts++
	now := time.Now().UTC()
	if sendErr == nil {
		result, err := s.db.ExecContext(ctx, s.query(`UPDATE webhook_outbox SET status='sent',secret='',attempts=$1,sent_at=$2,lease_owner='',lease_until=NULL,last_error='' WHERE id=$3 AND lease_owner=$4`), attempts, now, id, owner)
		return checkDelivery(result, err)
	}
	message := sendErr.Error()
	if len(message) > 500 {
		message = message[:500]
	}
	status := "pending"
	if attempts >= maxEmailAttempts {
		status = "failed"
	}
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE webhook_outbox SET status=$1,secret=CASE WHEN $1='failed' THEN '' ELSE secret END,attempts=$2,next_attempt_at=$3,lease_owner='',lease_until=NULL,last_error=$4 WHERE id=$5 AND lease_owner=$6`), status, attempts, now.Add(emailBackoff(attempts)), message, id, owner)
	return checkDelivery(result, err)
}
