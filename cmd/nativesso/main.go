package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"nativesso/internal/config"
	"nativesso/internal/debugtrace"
	"nativesso/internal/httpserver"
	"nativesso/internal/ldapserver"
	"nativesso/internal/ldapsource"
	"nativesso/internal/mailer"
	"nativesso/internal/radiusserver"
	"nativesso/internal/setupwizard"
	"nativesso/internal/store"
	"nativesso/internal/version"
	"nativesso/internal/webhook"
)

func main() {
	if err := run(); err != nil {
		slog.Error("command failed", "error", err)
		os.Exit(1)
	}
}

func run() error {
	args := os.Args[1:]
	explicit := ""
	// --env-file PATH may precede the command: nativesso --env-file /etc/nativesso/nativesso.env admin ...
	if len(args) >= 2 && args[0] == "--env-file" {
		explicit, args = args[1], args[2:]
	}
	command := "server"
	if len(args) > 0 {
		command = args[0]
	}
	os.Args = append([]string{os.Args[0]}, args...)
	if err := checkPlatform(command, lockingPlatform); err != nil {
		return err
	}
	if command != "setup" && command != "version" && command != "migrate-env" {
		if err := loadEnvironment(explicit); err != nil {
			return err
		}
	}
	if err := configureLogging(longRunning(command)); err != nil {
		return err
	}
	switch command {
	case "server":
		return runServer()
	case "worker":
		return runWorker()
	case "ldap":
		return runLDAP()
	case "radius":
		return runRADIUS()
	case "blueprint":
		return runBlueprint(os.Args[2:])
	case "migrate-env":
		return runMigrateEnv(os.Args[2:])
	case "update":
		return runUpdate(os.Args[2:])
	case "backup":
		return runBackup(os.Args[2:])
	case "backup-verify":
		return runBackupVerify(os.Args[2:])
	case "restore":
		return runRestore(os.Args[2:])
	case "admin":
		return runAdmin(os.Args[2:])
	case "setup":
		return setupwizard.Run(os.Args[2:])
	case "version":
		fmt.Println(version.String())
		return nil
	default:
		return fmt.Errorf("unknown command %q; use setup, admin, blueprint, update, backup, backup-verify, restore, server, worker, ldap, radius, migrate-env, or version", command)
	}
}

func shutdownContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
}

func runServer() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx, stop := shutdownContext()
	defer stop()
	database, err := openDatabase(ctx, cfg)
	if err != nil {
		return err
	}
	defer database.Close()
	database.SetPublicBaseURL(cfg.Issuer)
	warnPrivateEgress(ctx, database)
	server := &http.Server{
		Addr:              cfg.ListenAddress,
		Handler:           httpserver.New(cfg, database),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       90 * time.Second,
	}
	done := make(chan error, 1)
	go func() {
		slog.Info("server listening", "address", cfg.ListenAddress, "issuer", cfg.Issuer)
		done <- server.ListenAndServe()
	}()
	select {
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		return server.Shutdown(shutdown)
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func runWorker() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx, stop := shutdownContext()
	defer stop()
	database, err := openDatabase(ctx, cfg)
	if err != nil {
		return err
	}
	defer database.Close()
	hostname, _ := os.Hostname()
	owner := fmt.Sprintf("%s:%d", hostname, os.Getpid())
	if _, err = mailer.New(mailer.Config{Host: cfg.SMTPHost, Port: cfg.SMTPPort, Username: cfg.SMTPUsername, Password: cfg.SMTPPassword, From: cfg.SMTPFrom, TLSMode: cfg.SMTPTLSMode}); err != nil {
		return fmt.Errorf("email configuration: %w", err)
	}
	lastMailOrigin := "unset"
	slog.Info("worker started", "worker_id", owner)
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		for {
			source, claimErr := database.ClaimDueLDAPSource(ctx, owner, 10*time.Minute)
			if errors.Is(claimErr, sql.ErrNoRows) {
				break
			}
			if claimErr != nil {
				if ctx.Err() != nil {
					break
				}
				slog.Error("claim scheduled LDAP synchronization", "error", claimErr)
				break
			}
			snapshot, syncErr := ldapsource.Fetch(source)
			if syncErr == nil {
				syncErr = database.SyncLDAPSource(ctx, "", source.ID, snapshot, "worker")
			}
			status := "trusted connection; scheduled directory synchronization succeeded"
			if syncErr != nil {
				status = syncErr.Error()
				slog.Error("scheduled LDAP synchronization failed", "source", source.Name, "error", syncErr)
			}
			if finishErr := database.FinishLDAPSourceSync(ctx, owner, source.ID, syncErr == nil, len(snapshot.Users), len(snapshot.Groups), status); finishErr != nil {
				slog.Error("finish scheduled LDAP synchronization", "source", source.Name, "error", finishErr)
				_ = database.ReleaseLDAPSourceLease(context.Background(), owner, source.ID)
			}
		}
		// Email settings saved in the administration interface take precedence
		// over the environment and are re-read every cycle, so no restart is needed.
		mailSender, origin, mailErr := effectiveMailer(ctx, cfg, database)
		if origin != lastMailOrigin {
			switch {
			case mailErr != nil:
				slog.Error("email configuration", "error", mailErr)
			case mailSender == nil:
				slog.Info("email delivery disabled; configure it in the administration interface or set NATIVESSO_SMTP_HOST")
			default:
				slog.Info("email delivery enabled", "settings", origin)
			}
			lastMailOrigin = origin
		}
		if mailSender != nil {
			deliverEmails(ctx, database, mailSender, owner)
		}
		deliverWebhooks(ctx, database, owner)
		if err := database.RunDueScheduledTasks(ctx, owner, 10*time.Minute); err != nil && ctx.Err() == nil {
			slog.Error("scheduled tasks", "error", err)
		}
		select {
		case <-ctx.Done():
			slog.Info("worker stopped")
			return nil
		case <-ticker.C:
		}
	}
}

// effectiveMailer builds the email sender from the saved settings, or from the
// environment when none are saved. origin names the source for logging.
func effectiveMailer(ctx context.Context, cfg config.Config, database *store.Store) (*mailer.Sender, string, error) {
	saved, err := database.SMTPSettings(ctx)
	if err != nil {
		return nil, "error: " + err.Error(), err
	}
	mc, origin := mailer.Config{Host: cfg.SMTPHost, Port: cfg.SMTPPort, Username: cfg.SMTPUsername, Password: cfg.SMTPPassword, From: cfg.SMTPFrom, TLSMode: cfg.SMTPTLSMode}, "environment"
	if saved.Host != "" {
		mc, origin = mailer.Config{Host: saved.Host, Port: saved.Port, Username: saved.Username, Password: saved.Password, From: saved.From, TLSMode: saved.TLSMode}, "administration interface"
	}
	if mc.Host == "" {
		return nil, "disabled", nil
	}
	sender, err := mailer.New(mc)
	if err != nil {
		return nil, "error: " + err.Error(), err
	}
	return sender, origin, nil
}

// deliverWebhooks drains the due part of the webhook outbox.
func deliverWebhooks(ctx context.Context, database *store.Store, owner string) {
	for ctx.Err() == nil {
		hook, err := database.ClaimDueWebhook(ctx, owner, 2*time.Minute)
		if errors.Is(err, sql.ErrNoRows) {
			return
		}
		if err != nil {
			slog.Error("claim webhook", "error", err)
			return
		}
		sendErr := webhook.Send(ctx, hook.URL, hook.Secret, []byte(hook.Body))
		if sendErr != nil {
			slog.Error("webhook delivery failed", "attempt", hook.Attempts+1, "error", sendErr)
		}
		if err = database.FinishWebhook(ctx, owner, hook.ID, sendErr); err != nil {
			slog.Error("record webhook result", "error", err)
			return
		}
	}
}

// deliverEmails drains the due part of the durable outbox.
func deliverEmails(ctx context.Context, database *store.Store, sender *mailer.Sender, owner string) {
	for ctx.Err() == nil {
		message, err := database.ClaimDueEmail(ctx, owner, 5*time.Minute)
		if errors.Is(err, sql.ErrNoRows) {
			return
		}
		if err != nil {
			slog.Error("claim email", "error", err)
			return
		}
		sendErr := sender.Send(ctx, mailer.Message{To: message.To, Subject: message.Subject, Body: message.Body})
		if sendErr != nil {
			slog.Error("email delivery failed", "attempt", message.Attempts+1, "error", sendErr)
		}
		if err = database.FinishEmail(ctx, owner, message.ID, sendErr); err != nil {
			slog.Error("record email result", "error", err)
			return
		}
	}
}

func openDatabase(ctx context.Context, cfg config.Config) (*store.Store, error) {
	return openLockedDatabase(ctx, cfg, false)
}
func openLockedDatabase(ctx context.Context, cfg config.Config, maintenance bool) (*store.Store, error) {
	if len(cfg.EncryptionKey) != 32 {
		return nil, fmt.Errorf("set NATIVESSO_ENCRYPTION_KEY before startup and back it up separately")
	}
	database, err := store.Open(ctx, cfg.DatabaseDriver, cfg.DatabaseURL)
	if err != nil {
		return nil, fmt.Errorf("connect %s database: %w", cfg.DatabaseDriver, err)
	}
	if err = database.LockMaintenance(ctx, cfg.DatabaseURL, maintenance); err != nil {
		database.Close()
		return nil, err
	}
	database.SetEncryptionKey(cfg.EncryptionKey)
	database.SetTimingFloor(cfg.TimingFloor)
	if err = database.Migrate(ctx); err != nil {
		database.Close()
		return nil, fmt.Errorf("migrate %s database: %w", cfg.DatabaseDriver, err)
	}
	if !maintenance {
		if err = database.CheckEncryptionKey(ctx); err != nil {
			database.Close()
			return nil, err
		}
		if n, sealErr := database.SealLegacyPlaintext(ctx); sealErr != nil {
			database.Close()
			return nil, sealErr
		} else if n > 0 {
			slog.Info("sealed values that were stored in plain text", "count", n)
		}
		// Debug traces of sources and of the OpenID Connect endpoints are written by the process that does the work:
		// the server, and the worker for scheduled synchronizations.
		debugtrace.Install(database)
	}
	return database, nil
}

func runLDAP() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if !roleEnabled("NATIVESSO_LDAP_ENABLED", cfg.LDAPEnabled, "ldap") {
		slog.Warn("LDAP server is disabled; set NATIVESSO_LDAP_ENABLED=true to enable it. Exiting.")
		return nil
	}
	ctx, stop := shutdownContext()
	defer stop()
	database, err := openDatabase(ctx, cfg)
	if err != nil {
		return err
	}
	defer database.Close()
	settings, err := database.LDAPSettings(ctx, cfg.DefaultLDAPSettings())
	if err != nil {
		return fmt.Errorf("load LDAP settings: %w", err)
	}
	if err = config.ValidateLDAPSettings(settings); err != nil {
		return fmt.Errorf("invalid LDAP settings: %w", err)
	}
	server := ldapserver.New(ldapserver.Config{ListenAddress: settings.ListenAddress, BaseDN: settings.BaseDN, AllowAnonymous: settings.AllowAnonymous, TLSCertFile: settings.TLSCertFile, TLSKeyFile: settings.TLSKeyFile, TLSMode: settings.TLSMode, Compat: settings.Compat, BindGroupID: settings.BindGroupID, AnonAttributes: splitCSV(settings.AnonAttributes), SearchResultLimit: settings.SearchLimit}, database)
	done := make(chan error, 1)
	go func() {
		slog.Info("LDAP server listening", "address", settings.ListenAddress, "base_dn", settings.BaseDN, "tls_mode", settings.TLSMode)
		done <- server.ListenAndServe()
	}()
	select {
	case <-ctx.Done():
		return server.Shutdown()
	case err = <-done:
		return err
	}
}

func runRADIUS() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if !roleEnabled("NATIVESSO_RADIUS_ENABLED", cfg.RADIUSEnabled, "radius") {
		slog.Warn("RADIUS server is disabled; set NATIVESSO_RADIUS_ENABLED=true to enable it. Exiting.")
		return nil
	}
	ctx, stop := shutdownContext()
	defer stop()
	database, err := openDatabase(ctx, cfg)
	if err != nil {
		return err
	}
	defer database.Close()
	settings, err := database.RADIUSSettings(ctx, cfg.DefaultRADIUSSettings())
	if err != nil {
		return fmt.Errorf("load RADIUS settings: %w", err)
	}
	if err = config.ValidateRADIUSSettings(settings); err != nil {
		return fmt.Errorf("invalid RADIUS settings: %w", err)
	}
	stored, err := database.ActiveRADIUSClients(ctx)
	if err != nil {
		return fmt.Errorf("load RADIUS clients: %w", err)
	}
	allClients, err := database.ListRADIUSClients(ctx)
	if err != nil {
		return fmt.Errorf("load RADIUS client status: %w", err)
	}
	clients := make([]radiusserver.Client, 0, len(stored)+1)
	for _, client := range stored {
		clients = append(clients, radiusserver.Client{Name: client.Name, Network: client.Network, Secret: client.Secret, AllowPAP: client.AllowPAP, AllowAccounting: client.AllowAccounting})
	}
	if len(allClients) == 0 && cfg.RADIUSSecret != "" {
		clients = append(clients, radiusserver.Client{Name: "environment fallback", Network: cfg.RADIUSAllowedNetwork, Secret: cfg.RADIUSSecret, AllowPAP: true, AllowAccounting: true})
	}
	// Clients are re-read every few seconds, so disabling or deleting one (a leaked secret, say) takes effect at once
	// instead of at the next restart. The environment fallback only exists while no client is defined.
	reload := func(ctx context.Context) ([]radiusserver.Client, error) {
		active, err := database.ActiveRADIUSClients(ctx)
		if err != nil {
			return nil, err
		}
		all, err := database.ListRADIUSClients(ctx)
		if err != nil {
			return nil, err
		}
		list := make([]radiusserver.Client, 0, len(active)+1)
		for _, client := range active {
			list = append(list, radiusserver.Client{Name: client.Name, Network: client.Network, Secret: client.Secret, AllowPAP: client.AllowPAP, AllowAccounting: client.AllowAccounting})
		}
		if len(all) == 0 && cfg.RADIUSSecret != "" {
			list = append(list, radiusserver.Client{Name: "environment fallback", Network: cfg.RADIUSAllowedNetwork, Secret: cfg.RADIUSSecret, AllowPAP: true, AllowAccounting: true})
		}
		return list, nil
	}
	server, err := radiusserver.New(radiusserver.Config{ListenAddress: settings.ListenAddress, Clients: clients, Reload: reload}, database)
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() {
		slog.Info("RADIUS server listening", "address", settings.ListenAddress, "clients", len(clients))
		done <- server.ListenAndServe()
	}()
	select {
	case <-ctx.Done():
		return server.Shutdown()
	case err = <-done:
		return err
	}
}

func splitCSV(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// loadEnvironment lets commands run from a shell see the same configuration as
// the systemd services (which load EnvironmentFile themselves). An explicit
// --env-file or NATIVESSO_ENV_FILE must be readable; the default file is used
// only when the database is not already configured, and a file that exists but
// cannot be read produces a hint instead of the generic "URL is required".
func loadEnvironment(explicit string) error {
	path := explicit
	if path == "" {
		path = os.Getenv("NATIVESSO_ENV_FILE")
	}
	if path != "" {
		if _, err := config.LoadEnvFile(path); err != nil {
			return fmt.Errorf("environment file: %w", err)
		}
		return nil
	}
	if os.Getenv("NATIVESSO_DATABASE_URL") != "" || os.Getenv("NATIVESSO_DATABASE_DRIVER") == "sqlite" {
		return nil
	}
	if _, statErr := os.Stat(config.DefaultEnvFile); statErr != nil {
		return nil
	}
	if _, err := config.LoadEnvFile(config.DefaultEnvFile); err != nil {
		return fmt.Errorf("found %s but could not read it (%v); run as the service user, e.g. sudo -u nativesso nativesso ..., or export the variables", config.DefaultEnvFile, err)
	}
	return nil
}
