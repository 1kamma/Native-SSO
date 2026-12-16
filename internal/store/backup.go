package store

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

// SQLitePath extracts the file path from a SQLite database URL such as file:/var/lib/x.db?_pragma=...
func SQLitePath(databaseURL string) (string, error) {
	raw := strings.TrimPrefix(databaseURL, "file:")
	if raw == databaseURL && !strings.HasPrefix(databaseURL, "/") { raw = databaseURL }
	if i := strings.Index(raw, "?"); i >= 0 { raw = raw[:i] }
	if decoded, err := url.PathUnescape(raw); err == nil { raw = decoded }
	if raw == "" || raw == ":memory:" { return "", fmt.Errorf("the database is not a file") }
	return raw, nil
}

// BackupSQLite writes a transactionally consistent copy of the live database to
// dest using VACUUM INTO, which is safe while the server runs. It refuses to
// overwrite an existing file, creates the copy with mode 0600, and verifies it.
func (s *Store) BackupSQLite(ctx context.Context, dest string) error {
	if s.dialect != "sqlite" { return fmt.Errorf("online file backup is only available for SQLite") }
	if _, err := os.Stat(dest); err == nil { return fmt.Errorf("%s already exists", dest) }
	dest, err := filepath.Abs(dest)
	if err != nil { return err }
	if _, err = s.db.ExecContext(ctx, `VACUUM INTO `+quoteSQLiteString(dest)); err != nil { return fmt.Errorf("backup: %w", err) }
	if err = os.Chmod(dest, 0o600); err != nil { return err }
	if _, err = VerifyBackup(ctx, dest); err != nil { _ = os.Remove(dest); return fmt.Errorf("the backup failed verification and was removed: %w", err) }
	return nil
}

func quoteSQLiteString(v string) string { return "'" + strings.ReplaceAll(v, "'", "''") + "'" }

// BackupInfo summarizes a verified backup file.
type BackupInfo struct {
	SchemaVersion int
	Users         int
}

// VerifyBackup opens a SQLite file read-only, runs the integrity check and
// confirms it is a NativeSSO database.
func VerifyBackup(ctx context.Context, path string) (BackupInfo, error) {
	if _, err := os.Stat(path); err != nil { return BackupInfo{}, err }
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil { return BackupInfo{}, err }
	defer db.Close()
	var result string
	if err = db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&result); err != nil { return BackupInfo{}, err }
	if result != "ok" { return BackupInfo{}, fmt.Errorf("integrity check failed: %s", result) }
	var info BackupInfo
	if err = db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version),0) FROM nativesso_schema`).Scan(&info.SchemaVersion); err != nil { return BackupInfo{}, fmt.Errorf("not a NativeSSO database: %w", err) }
	if err = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&info.Users); err != nil { return BackupInfo{}, fmt.Errorf("not a NativeSSO database: %w", err) }
	return info, nil
}

// CurrentSchemaVersion is the highest schema version this binary knows.
func CurrentSchemaVersion() int {
	data, err := migrations.ReadFile("migrations/sqlite.sql")
	if err != nil { return 0 }
	max, text := 0, string(data)
	for _, part := range strings.Split(text, "INSERT INTO nativesso_schema(version) VALUES (")[1:] {
		var v int
		if _, err := fmt.Sscanf(part, "%d)", &v); err == nil && v > max { max = v }
	}
	return max
}
