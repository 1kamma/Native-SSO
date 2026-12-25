package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"nativesso/internal/config"
	"nativesso/internal/safehttp"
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

// Where systemd keeps units. A unit in the administrator's directory (/etc, which is where the setup wizard and hand
// installs put it) means the role is meant to run. A unit shipped by a package (/usr/lib, /lib) may never have been
// enabled, and counting it would switch on a network listener nobody asked for, so it counts only when it is enabled:
// systemd then links it from a *.wants directory under /etc/systemd/system.
var (
	adminUnitDir    = "/etc/systemd/system"
	packageUnitDirs = []string{"/usr/lib/systemd/system", "/lib/systemd/system"}
)

// installed reports whether the role's service is installed and meant to run.
func installed(role string) bool {
	unit := "nativesso-" + role + ".service"
	if _, err := os.Stat(filepath.Join(adminUnitDir, unit)); err == nil {
		return true
	}
	for _, dir := range packageUnitDirs {
		if _, err := os.Stat(filepath.Join(dir, unit)); err != nil {
			continue
		}
		if links, _ := filepath.Glob(filepath.Join(adminUnitDir, "*.wants", unit)); len(links) > 0 {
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
	if data, err := os.ReadFile(path); err == nil {
		values := map[string]string{}
		for _, line := range splitLines(string(data)) {
			if k, v, ok := cutEnvLine(line); ok {
				values[k] = v
			}
		}
		if values["NATIVESSO_DATABASE_DRIVER"] == "postgres" || (values["NATIVESSO_DATABASE_DRIVER"] == "" && values["NATIVESSO_DATABASE_URL"] != "") {
			if _, set := values["NATIVESSO_DATABASE_ALLOW_INSECURE"]; !set && config.ValidateDatabaseTLS(values["NATIVESSO_DATABASE_URL"], "") != nil {
				fmt.Fprintln(os.Stderr, "error: NATIVESSO_DATABASE_URL in "+path+" connects to another host without verified TLS and the server will refuse to start. Add sslmode=verify-full, or set NATIVESSO_DATABASE_ALLOW_INSECURE=true yourself to accept the risk.")
			}
		}
	}
	added, err := config.UpgradeEnvFile(path, config.UpgradeSettings(installed("ldap"), installed("radius")))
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
	for _, key := range added {
		if key == "NATIVESSO_ALLOW_PRIVATE_EGRESS" {
			fmt.Println("note: NATIVESSO_ALLOW_PRIVATE_EGRESS=false is a behaviour change: webhooks, identity providers, SCIM sources and signing services on localhost or private networks are now refused. Set it to true if you use any.")
		}
	}
	return nil
}

// warnPrivateEgress logs configured outbound destinations on localhost or private networks when private egress is not
// allowed: calls to them are refused, which is a change from earlier releases (loopback used to be allowed).
func warnPrivateEgress(ctx context.Context, database interface {
	PrivateEgressTargets(context.Context) []string
}) {
	if safehttp.AllowPrivateEgress() {
		return
	}
	if targets := database.PrivateEgressTargets(ctx); len(targets) > 0 {
		slog.Warn("outbound calls to localhost or private addresses are refused; set NATIVESSO_ALLOW_PRIVATE_EGRESS=true if these are meant to work", "targets", targets)
	}
}
