package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"nativesso/internal/config"
	"nativesso/internal/httpserver"
	"nativesso/internal/ldapserver"
	"nativesso/internal/radiusserver"
	"nativesso/internal/store"
	"nativesso/internal/version"
)

func main() {
	if err := run(); err != nil {
		slog.Error("command failed", "error", err)
		os.Exit(1)
	}
}

func run() error {
	command := "server"
	if len(os.Args) > 1 {
		command = os.Args[1]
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
	case "version":
		fmt.Println(version.String())
		return nil
	default:
		return fmt.Errorf("unknown command %q; use server, worker, ldap, radius, or version", command)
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
	database, err := store.Open(ctx, cfg.DatabaseDriver, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("connect %s database: %w", cfg.DatabaseDriver, err)
	}
	defer database.Close()
	if err := database.Migrate(ctx); err != nil {
		return fmt.Errorf("migrate %s database: %w", cfg.DatabaseDriver, err)
	}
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
	ctx, stop := shutdownContext()
	defer stop()
	slog.Info("worker started", "status", "foundation only; task engine is milestone 2")
	<-ctx.Done()
	slog.Info("worker stopped")
	return nil
}

func openDatabase(ctx context.Context, cfg config.Config) (*store.Store, error) {
	database, err := store.Open(ctx, cfg.DatabaseDriver, cfg.DatabaseURL)
	if err != nil { return nil, fmt.Errorf("connect %s database: %w", cfg.DatabaseDriver, err) }
	if err = database.Migrate(ctx); err != nil { database.Close(); return nil, fmt.Errorf("migrate %s database: %w", cfg.DatabaseDriver, err) }
	return database, nil
}

func runLDAP() error {
	cfg, err := config.Load()
	if err != nil { return err }
	ctx, stop := shutdownContext(); defer stop()
	database, err := openDatabase(ctx, cfg)
	if err != nil { return err }
	defer database.Close()
	settings, err := database.LDAPSettings(ctx, cfg.DefaultLDAPSettings())
	if err != nil { return fmt.Errorf("load LDAP settings: %w", err) }
	if err = config.ValidateLDAPSettings(settings); err != nil { return fmt.Errorf("invalid LDAP settings: %w", err) }
	server := ldapserver.New(ldapserver.Config{ListenAddress: settings.ListenAddress, BaseDN: settings.BaseDN, AllowAnonymous: settings.AllowAnonymous, TLSCertFile: settings.TLSCertFile, TLSKeyFile: settings.TLSKeyFile, SearchResultLimit: settings.SearchLimit}, database)
	done := make(chan error, 1)
	go func() { slog.Info("LDAP server listening", "address", settings.ListenAddress, "base_dn", settings.BaseDN, "tls", settings.TLSCertFile != ""); done <- server.ListenAndServe() }()
	select {
	case <-ctx.Done(): return server.Shutdown()
	case err = <-done: return err
	}
}

func runRADIUS() error {
	cfg, err := config.Load()
	if err != nil { return err }
	ctx, stop := shutdownContext(); defer stop()
	database, err := openDatabase(ctx, cfg)
	if err != nil { return err }
	defer database.Close()
	settings, err := database.RADIUSSettings(ctx, cfg.DefaultRADIUSSettings())
	if err != nil { return fmt.Errorf("load RADIUS settings: %w", err) }
	if err = config.ValidateRADIUSSettings(settings); err != nil { return fmt.Errorf("invalid RADIUS settings: %w", err) }
	stored, err := database.ActiveRADIUSClients(ctx)
	if err != nil { return fmt.Errorf("load RADIUS clients: %w", err) }
	allClients, err := database.ListRADIUSClients(ctx)
	if err != nil { return fmt.Errorf("load RADIUS client status: %w", err) }
	clients := make([]radiusserver.Client, 0, len(stored)+1)
	for _, client := range stored { clients = append(clients, radiusserver.Client{Name: client.Name, Network: client.Network, Secret: client.Secret, AllowPAP: client.AllowPAP, AllowAccounting: client.AllowAccounting}) }
	if len(allClients) == 0 && cfg.RADIUSSecret != "" { clients = append(clients, radiusserver.Client{Name: "environment fallback", Network: cfg.RADIUSAllowedNetwork, Secret: cfg.RADIUSSecret, AllowPAP: true, AllowAccounting: true}) }
	server, err := radiusserver.New(radiusserver.Config{ListenAddress: settings.ListenAddress, Clients: clients}, database)
	if err != nil { return err }
	done := make(chan error, 1)
	go func() { slog.Info("RADIUS server listening", "address", settings.ListenAddress, "clients", len(clients)); done <- server.ListenAndServe() }()
	select {
	case <-ctx.Done(): return server.Shutdown()
	case err = <-done: return err
	}
}
