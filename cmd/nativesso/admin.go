package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"flag"
	"fmt"
	"golang.org/x/term"
	"os"
	"strings"

	"nativesso/internal/config"
)

const adminUsage = `usage: nativesso admin <command> [flags]

commands:
  create          --username NAME [--email ADDR] [--display-name TEXT]
  reset-password  --username NAME
  enable          --username NAME
  disable         --username NAME
  test-email      --to ADDRESS   (queues a message for the worker)
  rotate-signing-key      publish a new OIDC signing key now [--compromised: also drop every older OIDC key and retired SAML certificate at once]
  protect-secrets         offline migration of legacy secrets
  rotate-encryption-key   re-encrypt secrets under NATIVESSO_NEW_ENCRYPTION_KEY

Create and reset-password read the password from NATIVESSO_ADMIN_PASSWORD or,
when unset, from the first line of standard input. Run with the same
environment as the server (database settings).`

// runAdmin implements headless account recovery for operators with database access.
func runAdmin(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%s", adminUsage)
	}
	command := args[0]
	flags := flag.NewFlagSet("admin "+command, flag.ContinueOnError)
	username := flags.String("username", "", "username")
	email := flags.String("email", "", "email address")
	display := flags.String("display-name", "", "display name")
	to := flags.String("to", "", "recipient for test-email")
	compromised := flags.Bool("compromised", false, "rotate-signing-key: the old keys are compromised; stop publishing them immediately")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if command != "test-email" && command != "rotate-signing-key" && command != "protect-secrets" && command != "rotate-encryption-key" && strings.TrimSpace(*username) == "" {
		return fmt.Errorf("--username is required\n\n%s", adminUsage)
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx := context.Background()
	database, err := openLockedDatabase(ctx, cfg, command == "rotate-encryption-key" || command == "protect-secrets")
	if err != nil {
		return err
	}
	defer database.Close()
	switch command {
	case "protect-secrets":
		n, err := database.ProtectSecrets(ctx)
		if err != nil {
			return err
		}
		fmt.Printf("Protected %d secrets. Keep the key and the migration backup in separate secure locations.\n", n)
	case "rotate-signing-key":
		kid, err := database.RotateSigningKey(ctx, "", "", "cli")
		if err != nil {
			return err
		}
		if !*compromised {
			fmt.Printf("new signing key %s is now active; the previous key stays published for 24 hours\n", kid)
			break
		}
		oidcKeys, samlCerts, err := database.PurgeRetiredSigningKeys(ctx, "", "cli")
		if err != nil {
			return err
		}
		fmt.Printf("new signing key %s is now active; removed %d older OIDC keys and %d retired SAML certificates. Tokens signed with the old keys no longer verify. Stage and activate a new SAML key in the admin UI if the SAML key was compromised.\n", kid, oidcKeys, samlCerts)
	case "rotate-encryption-key":
		encoded := strings.TrimSpace(os.Getenv("NATIVESSO_NEW_ENCRYPTION_KEY"))
		var key []byte
		for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
			if k, derr := enc.DecodeString(encoded); derr == nil {
				key = k
				break
			}
		}
		if len(key) != 32 {
			return fmt.Errorf("set NATIVESSO_NEW_ENCRYPTION_KEY to a base64-encoded 32-byte key (openssl rand -base64 32)")
		}
		if len(cfg.EncryptionKey) != 32 {
			return fmt.Errorf("NATIVESSO_ENCRYPTION_KEY (the current key) must be set")
		}
		count, err := database.RotateEncryptionKey(ctx, key)
		if err != nil {
			return err
		}
		fmt.Printf("re-encrypted %d secrets. Now set NATIVESSO_ENCRYPTION_KEY to the new key on every server and restart; retain the old key separately for earlier backups.\n", count)
	case "test-email":
		if *to == "" {
			return fmt.Errorf("--to is required")
		}
		if sender, _, mailErr := effectiveMailer(ctx, cfg, database); mailErr != nil {
			return mailErr
		} else if sender == nil {
			return fmt.Errorf("email is not configured: set it in the administration interface (Email) or set NATIVESSO_SMTP_HOST")
		}
		id, err := database.EnqueueEmail(ctx, *to, "NativeSSO test message", "This message confirms that NativeSSO can deliver email.\n")
		if err != nil {
			return err
		}
		fmt.Printf("test message %s queued; the worker will send it\n", id)
	case "create":
		secret, err := adminPassword()
		if err != nil {
			return err
		}
		if err = database.CreateAdminUser(ctx, *username, *email, *display, secret); err != nil {
			return err
		}
		fmt.Printf("administrator %q created\n", *username)
	case "reset-password":
		secret, err := adminPassword()
		if err != nil {
			return err
		}
		user, err := database.UserByUsername(ctx, *username)
		if err != nil {
			return err
		}
		if err = database.SetUserPassword(ctx, "", user.ID, secret, "cli"); err != nil {
			return err
		}
		fmt.Printf("password for %q reset; existing sessions and tokens were revoked\n", user.Username)
	case "enable", "disable":
		user, err := database.UserByUsername(ctx, *username)
		if err != nil {
			return err
		}
		if err = database.SetUserActive(ctx, "", user.ID, command == "enable", "cli"); err != nil {
			return err
		}
		fmt.Printf("user %q %sd\n", user.Username, command)
	default:
		return fmt.Errorf("unknown admin command %q\n\n%s", command, adminUsage)
	}
	return nil
}

func adminPassword() (string, error) {
	if value := os.Getenv("NATIVESSO_ADMIN_PASSWORD"); value != "" {
		return value, nil
	}
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, "New password: ")
		first, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		defer clear(first)
		fmt.Fprint(os.Stderr, "Confirm password: ")
		second, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		defer clear(second)
		if len(first) == 0 || string(first) != string(second) {
			return "", fmt.Errorf("passwords must be nonempty and match")
		}
		return string(first), nil
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", fmt.Errorf("no password provided")
	}
	return strings.TrimRight(line, "\r\n"), nil
}
