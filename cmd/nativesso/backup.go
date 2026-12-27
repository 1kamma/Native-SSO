package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"nativesso/internal/config"
	"nativesso/internal/store"
)

const backupUsage = `usage:
  nativesso backup --to FILE            write a consistent backup (safe while the server runs)
  nativesso backup-verify FILE          verify SQLite or PostgreSQL custom archive
  nativesso restore --from FILE [--force]   restore a backup; stop the server first

SQLite backups use the database's own online backup. PostgreSQL backups call
pg_dump/pg_restore, which must be installed. Backups contain secrets (signing
keys, connector credentials, encrypted MFA secrets): store them like the
database itself, and keep NATIVESSO_ENCRYPTION_KEY separately; without it the
protected secrets in a restored backup cannot be read.`

func runBackup(args []string) error {
	flags := flag.NewFlagSet("backup", flag.ContinueOnError)
	to := flags.String("to", "", "destination file")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *to == "" {
		return fmt.Errorf("--to is required\n\n%s", backupUsage)
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx := context.Background()
	if cfg.DatabaseDriver == "postgres" {
		err = store.PrivateBackup(*to, func(tmp string) error {
			cmd, err := postgresTool(ctx, "pg_dump", cfg.DatabaseURL, "--format=custom", "--no-owner", "--file", tmp)
			if err != nil {
				return err
			}
			if err = cmd.Run(); err != nil {
				return fmt.Errorf("pg_dump failed: %w", err)
			}
			_, err = verifyPostgres(ctx, tmp)
			return err
		})
		if err != nil {
			return err
		}
		fmt.Printf("PostgreSQL backup written to %s\n", *to)
		return nil
	}
	database, err := store.Open(ctx, "sqlite", cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer database.Close()
	if err = database.BackupSQLite(ctx, *to); err != nil {
		return err
	}
	info, err := store.VerifyBackup(ctx, *to)
	if err != nil {
		return err
	}
	fmt.Printf("backup written to %s (schema v%d, %d users, integrity ok)\n", *to, info.SchemaVersion, info.Users)
	return nil
}

func runBackupVerify(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("%s", backupUsage)
	}
	file, err := os.Open(args[0])
	if err != nil {
		return err
	}
	var magic [5]byte
	_, err = io.ReadFull(file, magic[:])
	file.Close()
	if err != nil {
		return err
	}
	if string(magic[:]) == "PGDMP" {
		version, err := verifyPostgres(context.Background(), args[0])
		if err != nil {
			return err
		}
		fmt.Printf("PostgreSQL archive readable, schema v%d. Validate by restoring into a fresh database.\n", version)
		return nil
	}
	info, err := store.VerifyBackup(context.Background(), args[0])
	if err != nil {
		return err
	}
	note := ""
	if info.SchemaVersion > store.CurrentSchemaVersion() {
		note = fmt.Sprintf(" (NEWER than this binary's v%d: restore with a newer release)", store.CurrentSchemaVersion())
	}
	fmt.Printf("%s: integrity ok, schema v%d, %d users%s\n", args[0], info.SchemaVersion, info.Users, note)
	return nil
}

func runRestore(args []string) error {
	flags := flag.NewFlagSet("restore", flag.ContinueOnError)
	from := flags.String("from", "", "backup file")
	force := flags.Bool("force", false, "overwrite an existing database")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *from == "" {
		return fmt.Errorf("--from is required\n\n%s", backupUsage)
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx := context.Background()
	if cfg.DatabaseDriver == "postgres" {
		if !*force {
			return fmt.Errorf("restore only a trusted backup to a fresh, empty database with --force")
		}
		if _, err = verifyPostgres(ctx, *from); err != nil {
			return err
		}
		db, err := sql.Open("pgx", cfg.DatabaseURL)
		if err != nil {
			return err
		}
		defer db.Close()
		var occupied bool
		if err = db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname<>'information_schema')").Scan(&occupied); err != nil {
			return err
		}
		if occupied {
			return fmt.Errorf("restore requires a fresh, empty PostgreSQL database")
		}
		cmd, err := postgresTool(ctx, "pg_restore", cfg.DatabaseURL, "--exit-on-error", "--single-transaction", "--no-owner", "--no-privileges", "--", *from)
		if err != nil {
			return err
		}
		if err = cmd.Run(); err != nil {
			return fmt.Errorf("pg_restore failed: %w", err)
		}
		fmt.Println("PostgreSQL restore complete")
		return nil
	}
	info, err := store.VerifyBackup(ctx, *from)
	if err != nil {
		return fmt.Errorf("refusing to restore: %w", err)
	}
	if info.SchemaVersion > store.CurrentSchemaVersion() {
		return fmt.Errorf("the backup is schema v%d but this binary only knows v%d; use a newer release", info.SchemaVersion, store.CurrentSchemaVersion())
	}
	target, err := store.SQLitePath(cfg.DatabaseURL)
	if err != nil {
		return err
	}
	dir := filepath.Dir(target)
	dst, err := os.CreateTemp(dir, ".restore-*")
	if err != nil {
		return err
	}
	name := dst.Name()
	defer os.Remove(name)
	src, err := os.Open(*from)
	if err != nil {
		dst.Close()
		return err
	}
	_, err = io.Copy(dst, src)
	src.Close()
	if err == nil {
		err = dst.Sync()
	}
	closeErr := dst.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	staged, err := store.VerifyBackup(ctx, name)
	if err != nil {
		return err
	}
	if staged != info {
		return fmt.Errorf("backup changed during restore")
	}
	current, statErr := os.Lstat(target)
	if statErr == nil {
		if !current.Mode().IsRegular() || !*force {
			return fmt.Errorf("restore requires a stopped regular database and --force")
		}
		db, err := store.Open(ctx, "sqlite", cfg.DatabaseURL)
		if err != nil {
			return err
		}
		defer db.Close()
		if err = db.PrepareSQLiteRestore(ctx, target); err != nil {
			return err
		}
	} else if !os.IsNotExist(statErr) {
		return statErr
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, e := os.Lstat(target + suffix); !os.IsNotExist(e) {
			return fmt.Errorf("unresolved database sidecar %s, refusing restore", suffix)
		}
	}
	if statErr == nil {
		err = os.Rename(name, target)
	} else {
		err = os.Link(name, target)
	}
	if err != nil {
		return err
	}
	if err = store.SyncFile(dir); err != nil {
		return err
	}
	fmt.Printf("restored %s (schema v%d, %d users)\n", target, info.SchemaVersion, info.Users)
	return nil
}

// Keep the password and unrelated NativeSSO secrets out of process arguments
// and the child environment respectively. Prefer a private libpq passfile.
func postgresTool(ctx context.Context, tool, dsn string, args ...string) (*exec.Cmd, error) {
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return nil, fmt.Errorf("backup and restore require a PostgreSQL URL")
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, fmt.Errorf("invalid PostgreSQL URL parameters")
	}
	password, has := u.User.Password()
	if has {
		u.User = url.User(u.User.Username())
	}
	if query.Has("password") {
		password = query.Get("password")
		has = true
		query.Del("password")
	}
	if query.Has("sslpassword") {
		return nil, fmt.Errorf("use a client certificate agent instead of sslpassword in the URL")
	}
	u.RawQuery = query.Encode()
	cmd := exec.CommandContext(ctx, tool, append([]string{"--dbname", u.String()}, args...)...)
	cmd.Stderr = os.Stderr
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "NATIVESSO_") || (has && strings.HasPrefix(entry, "PGPASSWORD=")) {
			continue
		}
		cmd.Env = append(cmd.Env, entry)
	}
	if has {
		cmd.Env = append(cmd.Env, "PGPASSWORD="+password)
	}
	return cmd, nil
}

// withoutNativeSSOEnv is the environment for child tools: NATIVESSO_* (the encryption key, admin password, ...) is never
// handed to them (CR-18).
func withoutNativeSSOEnv() []string {
	var env []string
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "NATIVESSO_") {
			env = append(env, entry)
		}
	}
	return env
}

func verifyPostgres(ctx context.Context, path string) (int, error) {
	// Stream every archive entry before inspecting just the schema ledger.
	cmd := exec.CommandContext(ctx, "pg_restore", "--file=-", "--", path)
	cmd.Env = withoutNativeSSOEnv()
	cmd.Stdout = io.Discard
	if err := cmd.Run(); err != nil {
		return 0, fmt.Errorf("unreadable PostgreSQL archive: %w", err)
	}
	schemaCmd := exec.CommandContext(ctx, "pg_restore", "--file=-", "--data-only", "--table=nativesso_schema", "--", path)
	schemaCmd.Env = withoutNativeSSOEnv()
	out, err := schemaCmd.Output()
	if err != nil {
		return 0, err
	}
	version := 0
	inside := false
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "COPY ") && strings.Contains(line, "nativesso_schema (version,") {
			inside = true
			continue
		}
		if line == "\\." {
			inside = false
		}
		if !inside {
			continue
		}
		field, _, _ := strings.Cut(line, "\t")
		n, e := strconv.Atoi(field)
		if e != nil {
			return 0, fmt.Errorf("invalid schema ledger")
		}
		if n > version {
			version = n
		}
	}
	if version < 1 || version > store.CurrentSchemaVersion() {
		return 0, fmt.Errorf("missing or unsupported NativeSSO schema v%d", version)
	}
	return version, nil
}
