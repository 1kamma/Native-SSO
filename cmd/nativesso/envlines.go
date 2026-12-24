package main

import "strings"

func splitLines(text string) []string { return strings.Split(text, "\n") }

// cutEnvLine reads KEY=VALUE from an environment-file line (comments, "export " and quotes handled).
func cutEnvLine(line string) (string, string, bool) {
	text := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "export "))
	if text == "" || strings.HasPrefix(text, "#") {
		return "", "", false
	}
	key, value, ok := strings.Cut(text, "=")
	if !ok {
		return "", "", false
	}
	value = strings.TrimSpace(value)
	if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
		value = value[1 : len(value)-1]
	}
	return strings.TrimSpace(key), value, true
}
