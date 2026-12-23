package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"nativesso/internal/domain"
)

// ClaimDueLDAPSource leases one due source. The conditional update makes the
// claim safe when multiple worker processes share the same database.
func (s *Store) ClaimDueLDAPSource(ctx context.Context, owner string, lease time.Duration) (domain.LDAPSource, error) {
	now := time.Now().UTC()
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT sc.source_id FROM ldap_source_schedules sc JOIN ldap_sources ls ON ls.id=sc.source_id WHERE ls.active=true AND sc.interval_minutes>0 AND (sc.next_sync_at IS NULL OR sc.next_sync_at<=$1) AND (sc.lease_until IS NULL OR sc.lease_until<$1) ORDER BY sc.next_sync_at LIMIT 20`), now)
	if err != nil {
		return domain.LDAPSource{}, err
	}
	var candidates []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return domain.LDAPSource{}, err
		}
		candidates = append(candidates, id)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return domain.LDAPSource{}, err
	}
	rows.Close()
	for _, id := range candidates {
		result, claimErr := s.db.ExecContext(ctx, s.query(`UPDATE ldap_source_schedules SET lease_owner=$1,lease_until=$2,updated_at=CURRENT_TIMESTAMP WHERE source_id=$3 AND interval_minutes>0 AND (next_sync_at IS NULL OR next_sync_at<=$4) AND (lease_until IS NULL OR lease_until<$4) AND EXISTS (SELECT 1 FROM ldap_sources WHERE id=$3 AND active=true)`), owner, now.Add(lease), id, now)
		if claimErr != nil {
			return domain.LDAPSource{}, claimErr
		}
		changed, claimErr := result.RowsAffected()
		if claimErr != nil {
			return domain.LDAPSource{}, claimErr
		}
		if changed == 1 {
			source, loadErr := s.LDAPSource(ctx, id)
			if loadErr != nil {
				_ = s.ReleaseLDAPSourceLease(context.Background(), owner, id)
				return domain.LDAPSource{}, loadErr
			}
			return source, nil
		}
	}
	return domain.LDAPSource{}, sql.ErrNoRows
}

// FinishLDAPSourceSync records the outcome, releases the lease and schedules
// the next full reconciliation from the completion time.
func (s *Store) FinishLDAPSourceSync(ctx context.Context, owner, sourceID string, success bool, users, groups int, status string) error {
	now := time.Now().UTC()
	var interval int
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT interval_minutes FROM ldap_source_schedules WHERE source_id=$1 AND lease_owner=$2`), sourceID, owner).Scan(&interval); err != nil {
		return err
	}
	next := now.Add(time.Duration(interval) * time.Minute)
	if len(status) > 1000 {
		status = status[:1000]
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var scheduleResult sql.Result
	if success {
		if _, err = tx.ExecContext(ctx, s.query(`UPDATE ldap_sources SET last_status=$1,last_user_count=$2,last_group_count=$3,last_checked_at=$4 WHERE id=$5`), status, users, groups, now, sourceID); err != nil {
			return err
		}
		scheduleResult, err = tx.ExecContext(ctx, s.query(`UPDATE ldap_source_schedules SET last_sync_at=$1,next_sync_at=$2,lease_owner='',lease_until=NULL,updated_at=CURRENT_TIMESTAMP WHERE source_id=$3 AND lease_owner=$4`), now, next, sourceID, owner)
		if err != nil {
			return err
		}
	} else {
		if _, err = tx.ExecContext(ctx, s.query(`UPDATE ldap_sources SET last_status=$1,last_checked_at=$2 WHERE id=$3`), status, now, sourceID); err != nil {
			return err
		}
		scheduleResult, err = tx.ExecContext(ctx, s.query(`UPDATE ldap_source_schedules SET next_sync_at=$1,lease_owner='',lease_until=NULL,updated_at=CURRENT_TIMESTAMP WHERE source_id=$2 AND lease_owner=$3`), next, sourceID, owner)
		if err != nil {
			return err
		}
	}
	changed, err := scheduleResult.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return fmt.Errorf("LDAP source lease was lost")
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	event := "ldap_source.sync_succeeded"
	if !success {
		event = "ldap_source.sync_failed"
	}
	return s.Audit(ctx, "", event, "", map[string]any{"source_id": sourceID, "users": users, "groups": groups, "status": strings.TrimSpace(status)})
}

func (s *Store) ReleaseLDAPSourceLease(ctx context.Context, owner, sourceID string) error {
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE ldap_source_schedules SET lease_owner='',lease_until=NULL,updated_at=CURRENT_TIMESTAMP WHERE source_id=$1 AND lease_owner=$2`), sourceID, owner)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return fmt.Errorf("LDAP source lease was lost")
	}
	return nil
}
