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
func LoadEnvFile(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil { return 0, err }
	defer f.Close()
	set := 0
	scanner := bufio.NewScanner(f)
	for line := 1; scanner.Scan(); line++ {
		text := strings.TrimSpace(scanner.Text())
		if text == "" || strings.HasPrefix(text, "#") { continue }
		text = strings.TrimSpace(strings.TrimPrefix(text, "export "))
		key, value, ok := strings.Cut(text, "=")
		key = strings.TrimSpace(key)
		if !ok || key == "" { return set, fmt.Errorf("%s:%d: expected KEY=VALUE", path, line) }
		value = strings.TrimSpace(value)
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] { value = value[1 : len(value)-1] }
		if _, exists := os.LookupEnv(key); exists { continue }
		if err := os.Setenv(key, value); err != nil { return set, err }
		set++
	}
	return set, scanner.Err()
}
