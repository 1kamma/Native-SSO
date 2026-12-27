package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestNewLoggerLevelAndFormat(t *testing.T) {
	var out bytes.Buffer
	logger, err := newLogger("warn", "json", &out)
	if err != nil {
		t.Fatal(err)
	}
	logger.Info("hidden")
	logger.Warn("shown", "k", "v")
	if strings.Contains(out.String(), "hidden") || !strings.Contains(out.String(), `"msg":"shown"`) || !strings.Contains(out.String(), `"k":"v"`) {
		t.Errorf("warn level, json format: %q", out.String())
	}
	out.Reset()
	logger, err = newLogger("", "", &out)
	if err != nil {
		t.Fatal(err)
	}
	logger.Debug("no")
	logger.Info("yes")
	if strings.Contains(out.String(), "no") || !strings.Contains(out.String(), "msg=yes") {
		t.Errorf("defaults are info and text: %q", out.String())
	}
	out.Reset()
	logger, _ = newLogger("DEBUG", "text", &out)
	logger.Debug("deep")
	if !strings.Contains(out.String(), "deep") {
		t.Error("debug level did not show debug lines")
	}
	for _, bad := range [][2]string{{"loud", ""}, {"", "xml"}} {
		if _, err = newLogger(bad[0], bad[1], &out); err == nil {
			t.Errorf("accepted level %q format %q", bad[0], bad[1])
		}
	}
}

// A typo in the log settings stops a service, but never a command-line command used to recover.
func TestBadLogSettingsOnlyStopServices(t *testing.T) {
	t.Setenv("NATIVESSO_LOG_LEVEL", "verbose")
	if err := configureLogging(true); err == nil {
		t.Error("a service started with a bad log level")
	}
	if err := configureLogging(false); err != nil {
		t.Errorf("a command-line command was stopped: %v", err)
	}
	for command, want := range map[string]bool{"server": true, "worker": true, "ldap": true, "radius": true, "admin": false, "backup": false, "restore": false, "update": false, "blueprint": false, "version": false} {
		if longRunning(command) != want {
			t.Errorf("%s: %v", command, !want)
		}
	}
}
