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
