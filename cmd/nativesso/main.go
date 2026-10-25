package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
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
	host, _, splitErr := net.SplitHostPort(cfg.LDAPListenAddress)
	if splitErr != nil { return fmt.Errorf("invalid NATIVESSO_LDAP_LISTEN: %w", splitErr) }
	if cfg.LDAPTLSCert == "" && host != "localhost" && !net.ParseIP(host).IsLoopback() { return fmt.Errorf("LDAP on a non-loopback address requires NATIVESSO_LDAP_TLS_CERT and NATIVESSO_LDAP_TLS_KEY") }
	ctx, stop := shutdownContext(); defer stop()
	database, err := openDatabase(ctx, cfg)
	if err != nil { return err }
	defer database.Close()
	server := ldapserver.New(ldapserver.Config{ListenAddress: cfg.LDAPListenAddress, BaseDN: cfg.LDAPBaseDN, AllowAnonymous: cfg.LDAPAllowAnonymous, TLSCertFile: cfg.LDAPTLSCert, TLSKeyFile: cfg.LDAPTLSKey}, database)
	done := make(chan error, 1)
	go func() { slog.Info("LDAP server listening", "address", cfg.LDAPListenAddress, "base_dn", cfg.LDAPBaseDN, "tls", cfg.LDAPTLSCert != ""); done <- server.ListenAndServe() }()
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
	server, err := radiusserver.New(radiusserver.Config{ListenAddress: cfg.RADIUSListenAddress, Secret: cfg.RADIUSSecret, AllowedNetwork: cfg.RADIUSAllowedNetwork}, database)
	if err != nil { return err }
	done := make(chan error, 1)
	go func() { slog.Info("RADIUS server listening", "address", cfg.RADIUSListenAddress, "allowed_network", cfg.RADIUSAllowedNetwork); done <- server.ListenAndServe() }()
	select {
	case <-ctx.Done(): return server.Shutdown()
	case err = <-done: return err
	}
}
