package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"nativesso/internal/config"
)

// runMigrateEnv adds the settings a new release needs to an environment file written by an older one, with the
// values that keep the installation working as it was. It changes nothing that the file already sets. Run it as root
// (the file is normally owned by the service user, and the services cannot write /etc); the systemd units do so before
// they start.
func runMigrateEnv(args []string) error {
	flags := flag.NewFlagSet("migrate-env", flag.ContinueOnError)
	path := flags.String("env-file", config.DefaultEnvFile, "environment file to update")
	quiet := flags.Bool("quiet", false, "print nothing when there is nothing to do")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if _, err := os.Stat(*path); err != nil {
		if os.IsNotExist(err) && *quiet {
			return nil
		}
		return err
	}
	return migrateEnvFile(*path, *quiet)
}

// unitDirs are where systemd looks for unit files: one installed by hand or by the setup wizard is in /etc, one from a
// package in /usr/lib or /lib.
var unitDirs = []string{"/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"}

// installed reports whether the systemd unit for a role exists, which means the role is meant to run.
func installed(role string) bool {
	for _, dir := range unitDirs {
		if _, err := os.Stat(filepath.Join(dir, "nativesso-"+role+".service")); err == nil {
			return true
		}
	}
	return false
}

// roleEnabled decides whether `nativesso ldap` / `nativesso radius` may start. The setting wins when it is present.
// When it is absent (an environment file from before the setting existed that was not migrated) a role whose service
// is installed still starts, with a warning: exiting 0 there would look like a clean stop and take the service down
// without any failure to notice.
func roleEnabled(variable string, configured bool, role string) bool {
	if _, set := os.LookupEnv(variable); set {
		return configured
	}
	if installed(role) {
		slog.Warn(variable+" is not set; starting because the "+role+" service is installed. Run `sudo nativesso migrate-env` to record the setting.", "role", role)
		return true
	}
	return configured
}

func migrateEnvFile(path string, quiet bool) error {
	// Would the PostgreSQL URL in this file be refused now? Read it without touching this process's environment.
	insecure := false
	if data, err := os.ReadFile(path); err == nil {
		values := map[string]string{}
		for _, line := range splitLines(string(data)) {
			if k, v, ok := cutEnvLine(line); ok {
				values[k] = v
			}
		}
		if values["NATIVESSO_DATABASE_DRIVER"] == "postgres" || (values["NATIVESSO_DATABASE_DRIVER"] == "" && values["NATIVESSO_DATABASE_URL"] != "") {
			if _, set := values["NATIVESSO_DATABASE_ALLOW_INSECURE"]; !set && config.ValidateDatabaseTLS(values["NATIVESSO_DATABASE_URL"], "") != nil {
				insecure = true
			}
		}
	}
	added, err := config.UpgradeEnvFile(path, config.UpgradeSettings(installed("ldap"), installed("radius"), insecure))
	if err != nil {
		return err
	}
	if len(added) == 0 {
		if !quiet {
			fmt.Printf("%s already has every setting this release needs\n", path)
		}
		return nil
	}
	fmt.Printf("added to %s: %v (review them; see docs/en/operations.md)\n", path, added)
	return nil
}
