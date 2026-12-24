package main

import (
	"flag"
	"fmt"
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

func installed(role string) bool {
	_, err := os.Stat(filepath.Join("/etc/systemd/system", "nativesso-"+role+".service"))
	return err == nil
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
