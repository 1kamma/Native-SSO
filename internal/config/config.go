package config

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
)

type Config struct {
	ListenAddress string
	Issuer        string
	DatabaseDriver string
	DatabaseURL   string
	OIDCEnabled   bool
}

func Load() (Config, error) {
	cfg := Config{
		ListenAddress: getenv("NATIVESSO_LISTEN", "127.0.0.1:8080"),
		Issuer:        strings.TrimRight(getenv("NATIVESSO_ISSUER", "http://127.0.0.1:8080"), "/"),
		DatabaseDriver: strings.ToLower(getenv("NATIVESSO_DATABASE_DRIVER", "postgres")),
		DatabaseURL:   os.Getenv("NATIVESSO_DATABASE_URL"),
	}
	var err error
	cfg.OIDCEnabled, err = strconv.ParseBool(getenv("NATIVESSO_OIDC_ENABLED", "false"))
	if err != nil { return Config{}, fmt.Errorf("NATIVESSO_OIDC_ENABLED must be true or false") }
	parsed, err := url.Parse(cfg.Issuer)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return Config{}, fmt.Errorf("NATIVESSO_ISSUER must be an absolute URL")
	}
	if parsed.Scheme != "https" && parsed.Hostname() != "127.0.0.1" && parsed.Hostname() != "localhost" {
		return Config{}, fmt.Errorf("NATIVESSO_ISSUER must use HTTPS outside loopback")
	}
	if cfg.DatabaseDriver != "postgres" && cfg.DatabaseDriver != "sqlite" {
		return Config{}, fmt.Errorf("NATIVESSO_DATABASE_DRIVER must be postgres or sqlite")
	}
	if cfg.DatabaseDriver == "sqlite" && cfg.DatabaseURL == "" {
		cfg.DatabaseURL = "file:nativesso.db"
	}
	if cfg.DatabaseURL == "" {
		return Config{}, fmt.Errorf("NATIVESSO_DATABASE_URL is required")
	}
	return cfg, nil
}

func getenv(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
