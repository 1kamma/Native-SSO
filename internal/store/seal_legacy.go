package store

import (
	"context"
	"fmt"
)

// SealLegacyPlaintext seals webhook URLs and queued email bodies that were written before sealing existed (CR-12).
// Key rotation only re-seals values that are already sealed, so without this step they stay readable in a database
// dump. It returns how many values it sealed and is safe to run on every start.
func (s *Store) SealLegacyPlaintext(ctx context.Context) (int, error) {
	if len(s.encryptionKey) != 32 {
		return 0, nil
	}
	sealed := 0
	for _, f := range []struct{ table, column, purpose, condition string }{
		{"email_outbox", "body", "Recovery email", ""},
		{"notification_rules", "target", "Webhook rule target", " AND channel='webhook'"},
		{"webhook_outbox", "url", "Webhook delivery url", ""},
	} {
		n, err := s.sealPlainColumn(ctx, f.table, f.column, f.purpose, f.condition)
		if err != nil {
			return sealed, fmt.Errorf("seal %s.%s: %w", f.table, f.column, err)
		}
		sealed += n
	}
	return sealed, nil
}

// sealPlainColumn: the identifiers come from the constants above; no request data becomes SQL.
func (s *Store) sealPlainColumn(ctx context.Context, table, column, purpose, condition string) (int, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id,"+column+" FROM "+table+" WHERE "+column+"<>'' AND "+column+" NOT LIKE 'sealed:v%'"+condition)
	if err != nil {
		return 0, err
	}
	type plain struct{ id, value string }
	var found []plain
	for rows.Next() {
		var p plain
		if err = rows.Scan(&p.id, &p.value); err != nil {
			rows.Close()
			return 0, err
		}
		found = append(found, p)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return 0, err
	}
	n := 0
	for _, p := range found {
		value, err := s.sealSecret(purpose+":"+p.id, p.value)
		if err != nil {
			return n, err
		}
		// The old value is compared too, so a row changed by another node in the meantime is left alone.
		result, err := s.db.ExecContext(ctx, s.query("UPDATE "+table+" SET "+column+"=$1 WHERE id=$2 AND "+column+"=$3"), value, p.id, p.value)
		if err != nil {
			return n, err
		}
		if c, _ := result.RowsAffected(); c == 1 {
			n++
		}
	}
	return n, nil
}
