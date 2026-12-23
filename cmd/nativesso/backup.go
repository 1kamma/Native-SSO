package main

import (
	"net/url"
	"syscall"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"nativesso/internal/config"
	"nativesso/internal/store"
)

const backupUsage = `usage:
  nativesso backup --to FILE            write a consistent backup (safe while the server runs)
  nativesso backup-verify FILE          check a SQLite backup (integrity, schema version)
  nativesso restore --from FILE [--force]   restore a backup; stop the server first

SQLite backups use the database's own online backup. PostgreSQL backups call
pg_dump/pg_restore, which must be installed. Backups contain secrets (signing
keys, connector credentials, encrypted MFA secrets): store them like the
database itself, and keep NATIVESSO_ENCRYPTION_KEY separately; without it the
MFA secrets in a restored backup cannot be read.`

// pgCommand runs a PostgreSQL client tool against dsn without putting the password on the command line, where
// every local user can read it in the process list: the password travels in PGPASSWORD instead.
func pgCommand(ctx context.Context, tool, dsn string, args ...string) *exec.Cmd {
	env := os.Environ()
	if u, err := url.Parse(dsn); err == nil && u.User != nil {
		if password, ok := u.User.Password(); ok {
			env = append(env, "PGPASSWORD="+password)
			u.User = url.User(u.User.Username())
			dsn = u.String()
		}
	}
	cmd := exec.CommandContext(ctx, tool, append([]string{"--dbname", dsn}, args...)...)
	cmd.Env = env
	return cmd
}

func runBackup(args []string) error {
	// Backups hold every secret: nothing this command creates may be readable by others, even briefly.
	syscall.Umask(0o077)
	flags := flag.NewFlagSet("backup", flag.ContinueOnError)
	to := flags.String("to", "", "destination file")
	if err := flags.Parse(args); err != nil { return err }
	if *to == "" { return fmt.Errorf("--to is required\n\n%s", backupUsage) }
	cfg, err := config.Load()
	if err != nil { return err }
	ctx := context.Background()
	if cfg.DatabaseDriver == "postgres" {
		if _, statErr := os.Stat(*to); statErr == nil { return fmt.Errorf("%s already exists", *to) }
		cmd := pgCommand(ctx, "pg_dump", cfg.DatabaseURL, "--format=custom", "--no-owner", "--file", *to)
		cmd.Stderr = os.Stderr
		if err = cmd.Run(); err != nil { _ = os.Remove(*to); return fmt.Errorf("pg_dump failed: %w", err) }
		_ = os.Chmod(*to, 0o600)
		fmt.Printf("PostgreSQL backup written to %s\n", *to)
		return nil
	}
	database, err := store.Open(ctx, "sqlite", cfg.DatabaseURL)
	if err != nil { return err }
	defer database.Close()
	if err = database.BackupSQLite(ctx, *to); err != nil { return err }
	info, _ := store.VerifyBackup(ctx, *to)
	fmt.Printf("backup written to %s (schema v%d, %d users, integrity ok)\n", *to, info.SchemaVersion, info.Users)
	return nil
}

func runBackupVerify(args []string) error {
	if len(args) != 1 { return fmt.Errorf("%s", backupUsage) }
	info, err := store.VerifyBackup(context.Background(), args[0])
	if err != nil { return err }
	note := ""
	if info.SchemaVersion > store.CurrentSchemaVersion() { note = fmt.Sprintf(" (NEWER than this binary's v%d: restore with a newer release)", store.CurrentSchemaVersion()) }
	fmt.Printf("%s: integrity ok, schema v%d, %d users%s\n", args[0], info.SchemaVersion, info.Users, note)
	return nil
}

func runRestore(args []string) error {
	flags := flag.NewFlagSet("restore", flag.ContinueOnError)
	from := flags.String("from", "", "backup file")
	force := flags.Bool("force", false, "overwrite an existing database")
	if err := flags.Parse(args); err != nil { return err }
	if *from == "" { return fmt.Errorf("--from is required\n\n%s", backupUsage) }
	cfg, err := config.Load()
	if err != nil { return err }
	ctx := context.Background()
	if cfg.DatabaseDriver == "postgres" {
		cmd := pgCommand(ctx, "pg_restore", cfg.DatabaseURL, "--clean", "--if-exists", "--no-owner", *from)
		cmd.Stderr = os.Stderr
		if !*force { return fmt.Errorf("restoring over a PostgreSQL database replaces its contents; repeat with --force") }
		if err = cmd.Run(); err != nil { return fmt.Errorf("pg_restore failed: %w", err) }
		fmt.Println("PostgreSQL restore complete")
		return nil
	}
	info, err := store.VerifyBackup(ctx, *from)
	if err != nil { return fmt.Errorf("refusing to restore: %w", err) }
	if info.SchemaVersion > store.CurrentSchemaVersion() { return fmt.Errorf("the backup is schema v%d but this binary only knows v%d; use a newer release", info.SchemaVersion, store.CurrentSchemaVersion()) }
	target, err := store.SQLitePath(cfg.DatabaseURL)
	if err != nil { return err }
	if _, statErr := os.Stat(target); statErr == nil {
		if !*force { return fmt.Errorf("%s exists; repeat with --force (the current file is kept as %s.before-restore)", target, target) }
		if err = os.Rename(target, target+".before-restore"); err != nil { return err }
		_ = os.Remove(target + "-wal")
		_ = os.Remove(target + "-shm")
	}
	if err = copyFile(*from, target); err != nil { return err }
	fmt.Printf("restored %s (schema v%d, %d users); start the server to migrate to v%d if needed\n", target, info.SchemaVersion, info.Users, store.CurrentSchemaVersion())
	return nil
}

func copyFile(from, to string) error {
	src, err := os.Open(from)
	if err != nil { return err }
	defer src.Close()
	tmp := filepath.Join(filepath.Dir(to), fmt.Sprintf(".restore-%d.tmp", time.Now().UnixNano()))
	dst, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil { return err }
	if _, err = io.Copy(dst, src); err != nil { dst.Close(); os.Remove(tmp); return err }
	if err = dst.Sync(); err != nil { dst.Close(); os.Remove(tmp); return err }
	if err = dst.Close(); err != nil { os.Remove(tmp); return err }
	return os.Rename(tmp, to)
}
