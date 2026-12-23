package store

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"syscall"
	"time"
)

// LockMaintenance coordinates application processes during offline maintenance.
// PostgreSQL session locks are scoped to the database. SQLite uses its local file.
// Older versions and external writers must be stopped separately.
func (s *Store) LockMaintenance(ctx context.Context, url string, exclusive bool) error {
	if s.releaseMaintenance != nil {
		return fmt.Errorf("maintenance lock already acquired")
	}
	busy := fmt.Errorf("database in use: stop all NativeSSO roles before maintenance")
	if s.dialect == "sqlite" {
		path, err := SQLitePath(url)
		if err != nil {
			return err
		}
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		mode := syscall.LOCK_SH
		if exclusive {
			mode = syscall.LOCK_EX
		}
		if err = syscall.Flock(int(file.Fd()), mode|syscall.LOCK_NB); err != nil {
			file.Close()
			return fmt.Errorf("%w: %v", busy, err)
		}
		s.releaseMaintenance = func() { file.Close() }
		return nil
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	q := "SELECT pg_try_advisory_lock_shared(1853059951)"
	if exclusive {
		q = "SELECT pg_try_advisory_lock(1853059951)"
	}
	var ok bool
	if err = conn.QueryRowContext(ctx, q).Scan(&ok); err != nil {
		conn.Close()
		return err
	}
	if !ok {
		conn.Close()
		return busy
	}
	// Closing the pool first prevents reuse of the session carrying the lock.
	unlock := "SELECT pg_advisory_unlock_shared(1853059951)"
	if exclusive {
		unlock = "SELECT pg_advisory_unlock(1853059951)"
	}
	s.releaseMaintenance = func() {
		defer conn.Close()
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var released bool
		if err := conn.QueryRowContext(cleanup, unlock).Scan(&released); err != nil || !released {
			slog.Error("database maintenance lock lost or unavailable during shutdown")
		}
	}
	return nil
}
