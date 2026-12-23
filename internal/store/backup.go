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
	if raw == databaseURL && !strings.HasPrefix(databaseURL, "/") {
		raw = databaseURL
	}
	if i := strings.Index(raw, "?"); i >= 0 {
		raw = raw[:i]
	}
	if decoded, err := url.PathUnescape(raw); err == nil {
		raw = decoded
	}
	if raw == "" || raw == ":memory:" {
		return "", fmt.Errorf("the database is not a file")
	}
	return raw, nil
}

// BackupSQLite writes a transactionally consistent copy of the live database to
// dest using VACUUM INTO, which is safe while the server runs. It refuses to
// overwrite an existing file, creates the copy with mode 0600, and verifies it.
func (s *Store) BackupSQLite(ctx context.Context, dest string) error {
	if s.dialect != "sqlite" {
		return fmt.Errorf("online file backup is only available for SQLite")
	}
	return PrivateBackup(dest, func(tmp string) error {
		if _, err := s.db.ExecContext(ctx, "VACUUM INTO ?", tmp); err != nil {
			return fmt.Errorf("backup: %w", err)
		}
		_, err := VerifyBackup(ctx, tmp)
		return err
	})
}

// PrivateBackup stages and verifies in the private destination directory.
// Link publishes without replacing an existing file, even with concurrent writers.
func PrivateBackup(dest string, writeAndCheck func(string) error) error {
	path, err := filepath.Abs(dest)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".backup-*")
	if err != nil {
		return err
	}
	name := file.Name()
	defer os.Remove(name)
	if err = file.Close(); err != nil {
		return err
	}
	if err = writeAndCheck(name); err != nil {
		return err
	}
	if err = SyncFile(name); err != nil {
		return err
	}
	if err = os.Link(name, path); err != nil {
		return err
	}
	return SyncFile(filepath.Dir(path))
}

func SyncFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// PrepareSQLiteRestore retains all committed WAL content before replacing a
// stopped database. The caller must keep the exclusive lock through rename.
func (s *Store) PrepareSQLiteRestore(ctx context.Context, target string) error {
	if err := s.LockMaintenance(ctx, target, true); err != nil {
		return err
	}
	if err := s.BackupSQLite(ctx, target+".before-restore"); err != nil {
		return err
	}
	var busy, log, done int
	if err := s.db.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &log, &done); err != nil {
		return err
	}
	if busy != 0 || log != done {
		return fmt.Errorf("database busy during checkpoint")
	}
	return s.db.Close()
}

// BackupInfo summarizes a verified backup file.
type BackupInfo struct {
	SchemaVersion int
	Users         int
}

// VerifyBackup opens a SQLite file read-only, runs the integrity check and
// confirms it is a NativeSSO database.
func VerifyBackup(ctx context.Context, path string) (BackupInfo, error) {
	if _, err := os.Stat(path); err != nil {
		return BackupInfo{}, err
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return BackupInfo{}, err
	}
	uri := url.URL{Scheme: "file", Path: absolute, RawQuery: "mode=ro&immutable=1"}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return BackupInfo{}, err
	}
	defer db.Close()
	var result string
	if err = db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&result); err != nil {
		return BackupInfo{}, err
	}
	if result != "ok" {
		return BackupInfo{}, fmt.Errorf("integrity check failed: %s", result)
	}
	var info BackupInfo
	if err = db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version),0) FROM nativesso_schema`).Scan(&info.SchemaVersion); err != nil {
		return BackupInfo{}, fmt.Errorf("not a NativeSSO database: %w", err)
	}
	if err = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&info.Users); err != nil {
		return BackupInfo{}, fmt.Errorf("not a NativeSSO database: %w", err)
	}
	if info.SchemaVersion <= 0 {
		return BackupInfo{}, fmt.Errorf("missing schema version")
	}
	return info, nil
}

// CurrentSchemaVersion is the highest schema version this binary knows.
func CurrentSchemaVersion() int {
	data, err := migrations.ReadFile("migrations/sqlite.sql")
	if err != nil {
		return 0
	}
	max, text := 0, string(data)
	for _, part := range strings.Split(text, "INSERT INTO nativesso_schema(version) VALUES (")[1:] {
		var v int
		if _, err := fmt.Sscanf(part, "%d)", &v); err == nil && v > max {
			max = v
		}
	}
	return max
}
