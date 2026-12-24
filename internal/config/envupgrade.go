package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Setting is one variable UpgradeEnvFile may add, with the value that keeps the installation working.
type Setting struct{ Key, Value, Comment string }

// UpgradeSettings decides what to add to an environment file written by an earlier release. Most values keep the
// installation as it was; NATIVESSO_ALLOW_PRIVATE_EGRESS=false is the exception: it records the new default, under which
// calls to localhost are refused where earlier releases allowed them (the server warns at startup about configured
// targets that are affected). A variable the file
// already sets (even to a different value) is never touched.
//
//	ldapInstalled, radiusInstalled: the systemd unit for that role exists, so the role is running and must stay enabled.
//	insecureDatabase: the PostgreSQL URL would now be refused (remote host, no TLS), so the override is set until the
//	operator fixes the URL.
func UpgradeSettings(ldapInstalled, radiusInstalled, insecureDatabase bool) []Setting {
	b := func(v bool) string {
		if v {
			return "true"
		}
		return "false"
	}
	settings := []Setting{
		{"NATIVESSO_LDAP_ENABLED", b(ldapInstalled), "The built-in LDAP server starts only when this is true (set from whether its service is installed)."},
		{"NATIVESSO_RADIUS_ENABLED", b(radiusInstalled), "The built-in RADIUS server starts only when this is true (set from whether its service is installed)."},
		{"NATIVESSO_ALLOW_PRIVATE_EGRESS", "false", "Outbound calls to webhooks, identity providers, SCIM and signing services may no longer reach loopback or private networks (earlier releases allowed loopback). Set true if any of yours are on localhost or an internal network."},
	}
	if insecureDatabase {
		settings = append(settings, Setting{"NATIVESSO_DATABASE_ALLOW_INSECURE", "true", "ADDED BY UPGRADE: the PostgreSQL connection to another host is not encrypted. Add sslmode=verify-full to NATIVESSO_DATABASE_URL, then set this to false."})
	}
	return settings
}

// UpgradeEnvFile appends the settings the file does not define yet and returns their names. The file keeps its mode
// and owner; it is replaced atomically. A file that group or others can write is left alone (see LoadEnvFile).
func UpgradeEnvFile(path string, settings []Setting) ([]string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s is writable by group or others (mode %o); fix that first", path, info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defined := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		text := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "export "))
		if key, _, ok := strings.Cut(text, "="); ok && !strings.HasPrefix(text, "#") {
			defined[strings.TrimSpace(key)] = true
		}
	}
	var added []string
	var out strings.Builder
	out.Write(data)
	for _, s := range settings {
		if defined[s.Key] {
			continue
		}
		if out.Len() > 0 && !strings.HasSuffix(out.String(), "\n") {
			out.WriteString("\n")
		}
		fmt.Fprintf(&out, "\n# Added by NativeSSO upgrade. %s\n%s=%s\n", s.Comment, s.Key, s.Value)
		added = append(added, s.Key)
	}
	if len(added) == 0 {
		return nil, nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".nativesso-env-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.WriteString(out.String()); err != nil {
		tmp.Close()
		return nil, err
	}
	if err = tmp.Chmod(info.Mode().Perm()); err != nil {
		tmp.Close()
		return nil, err
	}
	keepOwner(tmp, info)
	if err = tmp.Close(); err != nil {
		return nil, err
	}
	return added, os.Rename(tmp.Name(), path)
}
