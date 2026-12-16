package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/radiusserver"
)

const radiusChallengeLifetime = 3 * time.Minute

const effectiveGroupsCTE = `WITH RECURSIVE effective_groups(id) AS (
        SELECT group_id FROM group_memberships WHERE user_id=$1
        UNION SELECT p.parent_group_id FROM group_parents p JOIN effective_groups g ON p.child_group_id=g.id
    ) `

func (s *Store) radiusClientID(ctx context.Context, name string) (string, error) {
	var id string
	err := s.db.QueryRowContext(ctx, s.query(`SELECT id FROM radius_clients WHERE lower(name)=lower($1)`), name).Scan(&id)
	if err == sql.ErrNoRows { return "", nil } // e.g. the environment fallback client: no policies apply
	return id, err
}

// RADIUSUserAllowed enforces the client's required group, when it has one. A
// deleted required group denies everyone. The account must also be active.
func (s *Store) RADIUSUserAllowed(ctx context.Context, client, userID string) (bool, error) {
	var active bool
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT active FROM users WHERE id=$1`), userID).Scan(&active); err != nil || !active { return false, nil }
	clientID, err := s.radiusClientID(ctx, client)
	if err != nil || clientID == "" { return err == nil, err }
	var required string
	if err = s.db.QueryRowContext(ctx, s.query(`SELECT required_group_id FROM radius_client_policies WHERE client_id=$1`), clientID).Scan(&required); err == sql.ErrNoRows || (err == nil && required == "") { return true, nil }
	if err != nil { return false, err }
	var n int
	err = s.db.QueryRowContext(ctx, s.query(effectiveGroupsCTE+`SELECT COUNT(*) FROM effective_groups WHERE id=$2`), userID, required).Scan(&n)
	return n > 0, err
}

// RADIUSReplyAttributes returns the attributes that apply to a user on a client.
func (s *Store) RADIUSReplyAttributes(ctx context.Context, client, userID string) ([]domain.RADIUSReplyAttribute, error) {
	clientID, err := s.radiusClientID(ctx, client)
	if err != nil { return nil, err }
	rows, err := s.db.QueryContext(ctx, s.query(effectiveGroupsCTE+`SELECT a.id,a.name,a.value FROM radius_reply_attributes a
        WHERE (a.client_id='' OR a.client_id=$2) AND (a.group_id='' OR a.group_id IN (SELECT id FROM effective_groups)) ORDER BY a.created_at,a.id`), userID, clientID)
	if err != nil { return nil, err }
	defer rows.Close()
	var out []domain.RADIUSReplyAttribute
	for rows.Next() { var a domain.RADIUSReplyAttribute; if err = rows.Scan(&a.ID, &a.Name, &a.Value); err != nil { return nil, err }; out = append(out, a) }
	return out, rows.Err()
}

func (s *Store) ListRADIUSReplyAttributes(ctx context.Context) ([]domain.RADIUSReplyAttribute, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT a.id,a.client_id,COALESCE(c.name,''),a.group_id,COALESCE(g.name,''),a.name,a.value FROM radius_reply_attributes a
        LEFT JOIN radius_clients c ON c.id=a.client_id LEFT JOIN groups g ON g.id=a.group_id ORDER BY a.created_at,a.id`)
	if err != nil { return nil, err }
	defer rows.Close()
	var out []domain.RADIUSReplyAttribute
	for rows.Next() { var a domain.RADIUSReplyAttribute; if err = rows.Scan(&a.ID, &a.ClientID, &a.ClientName, &a.GroupID, &a.GroupName, &a.Name, &a.Value); err != nil { return nil, err }; out = append(out, a) }
	return out, rows.Err()
}

func (s *Store) CreateRADIUSReplyAttribute(ctx context.Context, actorID, clientID, groupID, name, value, remote string) error {
	name, value = strings.TrimSpace(name), strings.TrimSpace(value)
	if _, err := radiusserver.EncodeReplyAttribute(name, value); err != nil { return err }
	for table, id := range map[string]string{"radius_clients": clientID, "groups": groupID} {
		if id == "" { continue }
		var n int
		if err := s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM `+table+` WHERE id=$1`), id).Scan(&n); err != nil { return err }
		if n == 0 { return fmt.Errorf("the selected client or group does not exist") }
	}
	id, err := randomUUID()
	if err != nil { return err }
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO radius_reply_attributes(id,client_id,group_id,name,value) VALUES($1,$2,$3,$4,$5)`), id, clientID, groupID, name, value); err != nil { return err }
	return s.Audit(ctx, actorID, "radius.reply_attribute_created", remote, map[string]any{"attribute_id": id, "name": name})
}

func (s *Store) DeleteRADIUSReplyAttribute(ctx context.Context, actorID, id, remote string) error {
	result, err := s.db.ExecContext(ctx, s.query(`DELETE FROM radius_reply_attributes WHERE id=$1`), id)
	if err != nil { return err }
	if n, _ := result.RowsAffected(); n != 1 { return fmt.Errorf("attribute not found") }
	return s.Audit(ctx, actorID, "radius.reply_attribute_deleted", remote, map[string]any{"attribute_id": id})
}

// SetRADIUSClientRequiredGroup restricts a client to members of a group ("" removes the restriction).
func (s *Store) SetRADIUSClientRequiredGroup(ctx context.Context, actorID, clientID, groupID, remote string) error {
	var n int
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM radius_clients WHERE id=$1`), clientID).Scan(&n); err != nil || n == 0 { return fmt.Errorf("RADIUS client not found") }
	if groupID != "" {
		if err := s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM groups WHERE id=$1`), groupID).Scan(&n); err != nil || n == 0 { return fmt.Errorf("the group does not exist") }
	}
	if _, err := s.db.ExecContext(ctx, s.query(`INSERT INTO radius_client_policies(client_id,required_group_id) VALUES($1,$2) ON CONFLICT(client_id) DO UPDATE SET required_group_id=excluded.required_group_id`), clientID, groupID); err != nil { return err }
	return s.Audit(ctx, actorID, "radius.client_policy_changed", remote, map[string]any{"client_id": clientID, "required_group_id": groupID})
}

// RADIUSClientRequiredGroups maps client IDs to their required group IDs.
func (s *Store) RADIUSClientRequiredGroups(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT client_id,required_group_id FROM radius_client_policies`)
	if err != nil { return nil, err }
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() { var c, g string; if err = rows.Scan(&c, &g); err != nil { return nil, err }; out[c] = g }
	return out, rows.Err()
}

// CreateRADIUSChallenge opens an Access-Challenge for a user and returns its State.
func (s *Store) CreateRADIUSChallenge(ctx context.Context, userID, client string) (string, error) {
	state, err := randomToken(24)
	if err != nil { return "", err }
	_, err = s.db.ExecContext(ctx, s.query(`INSERT INTO radius_challenges(state_hash,user_id,client,expires_at) VALUES($1,$2,$3,$4)`), hash(state), userID, client, time.Now().UTC().Add(radiusChallengeLifetime))
	return state, err
}

// ConsumeRADIUSChallenge resolves a State to its user exactly once.
func (s *Store) ConsumeRADIUSChallenge(ctx context.Context, state, client string) (string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil { return "", err }
	defer tx.Rollback()
	var userID, owner string
	var expires time.Time
	if err = tx.QueryRowContext(ctx, s.query(`SELECT user_id,client,expires_at FROM radius_challenges WHERE state_hash=$1`), hash(state)).Scan(&userID, &owner, &expires); err != nil { return "", fmt.Errorf("unknown challenge") }
	result, err := tx.ExecContext(ctx, s.query(`DELETE FROM radius_challenges WHERE state_hash=$1`), hash(state))
	if err != nil { return "", err }
	if n, _ := result.RowsAffected(); n != 1 || owner != client || !expires.After(time.Now().UTC()) { return "", fmt.Errorf("unknown challenge") }
	return userID, tx.Commit()
}

// RecordRADIUSAccounting upserts a tracked session from an accounting request.
func (s *Store) RecordRADIUSAccounting(ctx context.Context, client string, r domain.RADIUSAccounting) error {
	now := time.Now().UTC()
	var stopped any
	status := "active"
	if r.Status == "stop" { status, stopped = "stopped", now }
	_, err := s.db.ExecContext(ctx, s.query(`INSERT INTO radius_sessions(client,session_id,username,nas_ip,framed_ip,status,started_at,last_update,stopped_at,input_octets,output_octets,session_time,terminate_cause)
        VALUES($1,$2,$3,$4,$5,$6,$7,$7,$8,$9,$10,$11,$12)
        ON CONFLICT(client,session_id) DO UPDATE SET status=excluded.status,last_update=excluded.last_update,stopped_at=excluded.stopped_at,
        input_octets=excluded.input_octets,output_octets=excluded.output_octets,session_time=excluded.session_time,
        terminate_cause=CASE WHEN excluded.terminate_cause<>'' THEN excluded.terminate_cause ELSE radius_sessions.terminate_cause END,
        framed_ip=CASE WHEN excluded.framed_ip<>'' THEN excluded.framed_ip ELSE radius_sessions.framed_ip END`),
		client, r.SessionID, r.Username, r.NASIP, r.FramedIP, status, now, stopped, int64(r.InputOctets), int64(r.OutputOctets), int64(r.SessionTime), r.TerminateCause)
	return err
}

// ListRADIUSSessions returns recent sessions, newest first.
func (s *Store) ListRADIUSSessions(ctx context.Context, activeOnly bool, limit int) ([]domain.RADIUSSession, error) {
	q := `SELECT client,session_id,username,nas_ip,framed_ip,status,started_at,last_update,stopped_at,input_octets,output_octets,session_time,terminate_cause FROM radius_sessions`
	if activeOnly { q += ` WHERE status='active'` }
	rows, err := s.db.QueryContext(ctx, s.query(q+` ORDER BY last_update DESC LIMIT $1`), limit)
	if err != nil { return nil, err }
	defer rows.Close()
	var out []domain.RADIUSSession
	for rows.Next() {
		var r domain.RADIUSSession
		var stopped sql.NullTime
		var in, outb, dur int64
		if err = rows.Scan(&r.Client, &r.SessionID, &r.Username, &r.NASIP, &r.FramedIP, &r.Status, &r.StartedAt, &r.LastUpdate, &stopped, &in, &outb, &dur, &r.TerminateCause); err != nil { return nil, err }
		if stopped.Valid { t := stopped.Time; r.StoppedAt = &t }
		r.InputOctets, r.OutputOctets, r.SessionTime = uint64(in), uint64(outb), dur
		out = append(out, r)
	}
	return out, rows.Err()
}
