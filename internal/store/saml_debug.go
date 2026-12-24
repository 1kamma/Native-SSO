package store

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"time"

	"nativesso/internal/domain"
)

// SAML message recording keeps at most this many messages, none older than four hours.
const (
	samlDebugKeep   = 500
	samlDebugMaxAge = 4 * time.Hour
	samlDebugMaxXML = 256 * 1024
)

// SAMLDebugUntil returns when SAML message recording stops, or nil when it is off.
func (s *Store) SAMLDebugUntil(ctx context.Context) (*time.Time, error) {
	var until sql.NullTime
	err := s.db.QueryRowContext(ctx, `SELECT record_until FROM saml_debug_settings WHERE id=1`).Scan(&until)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !until.Valid) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	t := until.Time.UTC()
	return &t, nil
}

// SetSAMLDebug starts recording SAML messages until the given time, or stops
// it when until is nil.
func (s *Store) SetSAMLDebug(ctx context.Context, actorID string, until *time.Time, remote string) error {
	var value any
	if until != nil {
		value = until.UTC()
	}
	if _, err := s.db.ExecContext(ctx, s.query(`INSERT INTO saml_debug_settings(id,record_until) VALUES(1,$1) ON CONFLICT(id) DO UPDATE SET record_until=excluded.record_until`), value); err != nil {
		return err
	}
	if until == nil {
		return s.Audit(ctx, actorID, "saml.debug_stopped", remote, map[string]any{})
	}
	return s.Audit(ctx, actorID, "saml.debug_started", remote, map[string]any{"until": until.UTC().Format(time.RFC3339)})
}

// RecordSAMLDebug stores one message and drops old ones.
func (s *Store) RecordSAMLDebug(ctx context.Context, m domain.SAMLDebugMessage) error {
	id, err := randomUUID()
	if err != nil {
		return err
	}
	if m.CreatedAt.IsZero() {
		m.CreatedAt = time.Now()
	}
	if len(m.XML) > samlDebugMaxXML {
		m.XML = m.XML[:samlDebugMaxXML]
	}
	m.XML = redactSAMLSignatures(m.XML)
	clip := func(v string, n int) string {
		if len(v) > n {
			return v[:n]
		}
		return v
	}
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO saml_debug_messages(id,created_at,direction,party,message_type,binding,endpoint,relay_state,outcome,xml) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`),
		id, m.CreatedAt.UTC(), m.Direction, clip(m.Party, 500), clip(m.MessageType, 100), clip(m.Binding, 200), clip(m.Endpoint, 1000), clip(m.RelayState, 1000), clip(m.Outcome, 2000), m.XML); err != nil {
		return err
	}
	if _, err = s.db.ExecContext(ctx, s.query(`DELETE FROM saml_debug_messages WHERE created_at<$1`), time.Now().UTC().Add(-samlDebugMaxAge)); err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, s.query(`DELETE FROM saml_debug_messages WHERE id NOT IN (SELECT id FROM saml_debug_messages ORDER BY created_at DESC LIMIT $1)`), samlDebugKeep)
	return err
}

// ListSAMLDebug returns the recorded messages, newest first.
func (s *Store) ListSAMLDebug(ctx context.Context, limit int) ([]domain.SAMLDebugMessage, error) {
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT id,created_at,direction,party,message_type,binding,endpoint,relay_state,outcome,xml FROM saml_debug_messages WHERE created_at >= $2 ORDER BY created_at DESC LIMIT $1`), limit, time.Now().UTC().Add(-samlDebugMaxAge))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.SAMLDebugMessage
	for rows.Next() {
		var m domain.SAMLDebugMessage
		if err = rows.Scan(&m.ID, &m.CreatedAt, &m.Direction, &m.Party, &m.MessageType, &m.Binding, &m.Endpoint, &m.RelayState, &m.Outcome, &m.XML); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ClearSAMLDebug deletes every recorded message.
func (s *Store) ClearSAMLDebug(ctx context.Context, actorID, remote string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM saml_debug_messages`); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "saml.debug_cleared", remote, map[string]any{})
}

var signatureValue = regexp.MustCompile(`(?s)(<(?:[A-Za-z0-9_]+:)?(?:SignatureValue|DigestValue)\b[^>]*>)[^<]*(</)`)

// redactSAMLSignatures blanks the signature and digest values in a recorded message. A recorded assertion with
// its signature intact could be replayed to a service provider that does not track assertion IDs, and the log is
// kept in the database and in backups; without the values the structure, issuer, audience, conditions and
// attributes are all still there to debug with.
func redactSAMLSignatures(xml string) string {
	return signatureValue.ReplaceAllString(xml, "${1}[redacted]${2}")
}
