package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"sort"

	"nativesso/internal/blueprint"
	"nativesso/internal/config"
)

const blueprintUsage = `usage:
  nativesso blueprint validate FILE
  nativesso blueprint apply [--dry-run] FILE

A blueprint is a YAML (or JSON) file declaring groups, roles, OIDC applications,
SAML providers, proxy applications and notification rules. Applying is idempotent
and additive: missing objects are created, nothing is ever deleted, and existing
roles are not rewritten. Secrets of newly created confidential applications are
printed once.`

func runBlueprint(args []string) error {
	if len(args) == 0 { return fmt.Errorf("%s", blueprintUsage) }
	flags := flag.NewFlagSet("blueprint", flag.ContinueOnError)
	dry := flags.Bool("dry-run", false, "show what would change without changing anything")
	if err := flags.Parse(args[1:]); err != nil { return err }
	if flags.NArg() != 1 { return fmt.Errorf("%s", blueprintUsage) }
	data, err := os.ReadFile(flags.Arg(0))
	if err != nil { return err }
	doc, err := blueprint.Parse(data)
	if err != nil { return err }
	switch args[0] {
	case "validate":
		fmt.Println("blueprint is valid")
		return nil
	case "apply":
		cfg, err := config.Load()
		if err != nil { return err }
		ctx := context.Background()
		database, err := openDatabase(ctx, cfg)
		if err != nil { return err }
		defer database.Close()
		report, err := blueprint.Apply(ctx, database, doc, "", *dry)
		for _, a := range report.Actions {
			if a.Result == "unchanged" { continue }
			fmt.Printf("%-10s %-18s %s %s\n", a.Result, a.Kind, a.Name, a.Detail)
		}
		if *dry { fmt.Println("(dry run: nothing was changed)") }
		names := make([]string, 0, len(report.Secrets))
		for n := range report.Secrets { names = append(names, n) }
		sort.Strings(names)
		for _, n := range names { fmt.Printf("client secret for %q (shown once): %s\n", n, report.Secrets[n]) }
		return err
	}
	return fmt.Errorf("unknown blueprint command %q\n\n%s", args[0], blueprintUsage)
}
