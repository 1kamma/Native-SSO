package main

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
)

// newLogger builds the process logger. level is debug, info, warn or error (empty means info) and format is text or
// json (empty means text). Logs go to stderr, which systemd sends to the journal and a container runtime to its log.
func newLogger(level, format string, w io.Writer) (*slog.Logger, error) {
	var lvl slog.Level
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "", "info":
		lvl = slog.LevelInfo
	case "debug":
		lvl = slog.LevelDebug
	case "warn", "warning":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		return nil, fmt.Errorf("NATIVESSO_LOG_LEVEL %q is not one of debug, info, warn, error", level)
	}
	options := &slog.HandlerOptions{Level: lvl}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "text":
		return slog.New(slog.NewTextHandler(w, options)), nil
	case "json":
		return slog.New(slog.NewJSONHandler(w, options)), nil
	}
	return nil, fmt.Errorf("NATIVESSO_LOG_FORMAT %q is not text or json", format)
}

// configureLogging applies NATIVESSO_LOG_LEVEL and NATIVESSO_LOG_FORMAT. For the long-running roles a bad value stops
// the start with a clear message: silently logging at the wrong level would hide exactly what the operator tried to
// see. A command-line command (admin, backup, restore, update, blueprint) never fails on it, so a typo in the
// environment file cannot block the tools used to recover: it keeps the defaults and says so.
func configureLogging(strict bool) error {
	logger, err := newLogger(os.Getenv("NATIVESSO_LOG_LEVEL"), os.Getenv("NATIVESSO_LOG_FORMAT"), os.Stderr)
	if err != nil {
		if strict {
			return err
		}
		slog.Warn("ignoring the log settings", "error", err)
		return nil
	}
	slog.SetDefault(logger)
	return nil
}

// longRunning lists the commands that run as services.
func longRunning(command string) bool {
	switch command {
	case "server", "worker", "ldap", "radius":
		return true
	}
	return false
}
