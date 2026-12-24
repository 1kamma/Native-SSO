package config

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// DefaultEnvFile is where the setup wizard writes the environment that the
// systemd units load.
const DefaultEnvFile = "/etc/nativesso/nativesso.env"

// LoadEnvFile reads KEY=VALUE lines (comments with #, optional "export ",
// optional single or double quotes) into the process environment. Variables
// that are already set win, so an explicit export overrides the file. It
// returns the number of variables it set.
//
// Only NATIVESSO_* names are loaded: a file that could set LD_PRELOAD, PGSSLKEY or PATH would be a way to run code
// in this process and in child processes such as pg_dump. A file that group or others can write is refused, since
// whoever can edit it controls the configuration (the encryption key and database URL included).
func LoadEnvFile(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	if info, statErr := f.Stat(); statErr == nil && info.Mode().Perm()&0o022 != 0 {
		return 0, fmt.Errorf("%s is writable by group or others (mode %o): make it owner-writable only, for example chmod 600", path, info.Mode().Perm())
	}
	set := 0
	scanner := bufio.NewScanner(f)
	for line := 1; scanner.Scan(); line++ {
		text := strings.TrimSpace(scanner.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		text = strings.TrimSpace(strings.TrimPrefix(text, "export "))
		key, value, ok := strings.Cut(text, "=")
		key = strings.TrimSpace(key)
		if !ok || key == "" {
			return set, fmt.Errorf("%s:%d: expected KEY=VALUE", path, line)
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		if !strings.HasPrefix(key, "NATIVESSO_") {
			continue // not a NativeSSO setting: never let a file set the process environment at large
		}
		if _, exists := os.LookupEnv(key); exists {
			continue
		}
		if err := os.Setenv(key, value); err != nil {
			return set, err
		}
		set++
	}
	return set, scanner.Err()
}
