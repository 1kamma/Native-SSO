package config

import (
	"encoding/base64"
	"testing"
	"time"

	"nativesso/internal/domain"
)

func TestRejectsPublicHTTPIssuer(t *testing.T) {
	t.Setenv("NATIVESSO_DATABASE_URL", "postgres://localhost/test")
	t.Setenv("NATIVESSO_ISSUER", "http://sso.example.com")
	if _, err := Load(); err == nil {
		t.Fatal("expected insecure public issuer to fail")
	}
}

func TestEncryptionKeyValidation(t *testing.T) {
	t.Setenv("NATIVESSO_DATABASE_DRIVER", "sqlite")
	t.Setenv("NATIVESSO_ENCRYPTION_KEY", base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")))
	cfg, err := Load()
	if err != nil || len(cfg.EncryptionKey) != 32 {
		t.Fatalf("valid key: %d %v", len(cfg.EncryptionKey), err)
	}
	t.Setenv("NATIVESSO_ENCRYPTION_KEY", "too-short")
	if _, err = Load(); err == nil {
		t.Fatal("accepted invalid encryption key")
	}
}

func TestAcceptsHTTPSIssuer(t *testing.T) {
	t.Setenv("NATIVESSO_DATABASE_URL", "postgres://localhost/test")
	t.Setenv("NATIVESSO_ISSUER", "https://sso.example.com/")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Issuer != "https://sso.example.com" {
		t.Fatalf("unexpected issuer %q", cfg.Issuer)
	}
}

func TestSQLiteGetsLocalDefaultDatabase(t *testing.T) {
	t.Setenv("NATIVESSO_DATABASE_DRIVER", "sqlite")
	t.Setenv("NATIVESSO_DATABASE_URL", "")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DatabaseURL != "file:nativesso.db" {
		t.Fatalf("unexpected SQLite URL %q", cfg.DatabaseURL)
	}
}

func TestValidateLDAPSettings(t *testing.T) {
	valid := domain.LDAPSettings{ListenAddress: "127.0.0.1:1389", BaseDN: "dc=example,dc=com", SearchLimit: 1000}
	if err := ValidateLDAPSettings(valid); err != nil {
		t.Fatal(err)
	}
	public := valid
	public.ListenAddress = "0.0.0.0:636"
	if err := ValidateLDAPSettings(public); err == nil {
		t.Fatal("accepted a public plaintext listener")
	}
	public.TLSCertFile, public.TLSKeyFile = "/cert", "/key"
	if err := ValidateLDAPSettings(public); err != nil {
		t.Fatal(err)
	}
	public.TLSMode = "starttls"
	if err := ValidateLDAPSettings(public); err != nil {
		t.Fatal(err)
	}
	public.TLSCertFile, public.TLSKeyFile = "", ""
	if err := ValidateLDAPSettings(public); err == nil {
		t.Fatal("accepted StartTLS without a certificate")
	}
}

func TestValidateRADIUSSettings(t *testing.T) {
	if err := ValidateRADIUSSettings(domain.RADIUSSettings{ListenAddress: "0.0.0.0:1812"}); err != nil {
		t.Fatal(err)
	}
	if err := ValidateRADIUSSettings(domain.RADIUSSettings{ListenAddress: "1812"}); err == nil {
		t.Fatal("accepted an invalid listener")
	}
}

func TestLDAPAndRADIUSServersAreOffByDefault(t *testing.T) {
	t.Setenv("NATIVESSO_ISSUER", "https://sso.example.com")
	t.Setenv("NATIVESSO_DATABASE_URL", "file:x.db")
	t.Setenv("NATIVESSO_LDAP_ENABLED", "")
	t.Setenv("NATIVESSO_RADIUS_ENABLED", "")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LDAPEnabled || cfg.RADIUSEnabled {
		t.Fatalf("enabled by default: %+v", cfg)
	}
	t.Setenv("NATIVESSO_LDAP_ENABLED", "true")
	t.Setenv("NATIVESSO_RADIUS_ENABLED", "true")
	if cfg, err = Load(); err != nil || !cfg.LDAPEnabled || !cfg.RADIUSEnabled {
		t.Fatalf("not enabled: %+v %v", cfg, err)
	}
	t.Setenv("NATIVESSO_LDAP_ENABLED", "maybe")
	if _, err = Load(); err == nil {
		t.Fatal("invalid value accepted")
	}
}

// C-6: a PostgreSQL connection to another host must be encrypted.
func TestValidateDatabaseTLS(t *testing.T) {
	ok := []string{
		"postgres://u:p@localhost/db", "postgres://u:p@127.0.0.1:5432/db?sslmode=disable", "postgres://u:p@[::1]/db",
		"postgres://u:p@/db?host=/var/run/postgresql", "host=/var/run/postgresql dbname=x",
		"postgres://u:p@db.example.com/db?sslmode=verify-full",
		"host=db.example.com dbname=x sslmode=verify-ca",
	}
	for _, dsn := range ok {
		if err := ValidateDatabaseTLS(dsn, ""); err != nil {
			t.Errorf("%q refused: %v", dsn, err)
		}
	}
	bad := []string{
		"postgres://u:p@db.example.com/db", "postgres://u:p@db.example.com/db?sslmode=disable", "postgres://u:p@10.0.0.5/db?sslmode=prefer",
		"host=db.example.com dbname=x", "host=db.example.com sslmode=allow", "host = db.example.com sslmode = disable", "host='db.example.com' sslmode = require", "postgres://u:p@db.example.com/db?sslmode=require",
	}
	for _, dsn := range bad {
		if err := ValidateDatabaseTLS(dsn, ""); err == nil {
			t.Errorf("%q accepted", dsn)
		}
	}
	if err := ValidateDatabaseTLS("postgres://u:p@db.example.com/db", "true"); err != nil {
		t.Errorf("the explicit override was ignored: %v", err)
	}
}

func TestTimingFloorSetting(t *testing.T) {
	t.Setenv("NATIVESSO_ISSUER", "https://sso.example.com")
	t.Setenv("NATIVESSO_DATABASE_URL", "postgres://localhost/test")
	t.Setenv("NATIVESSO_TIMING_FLOOR_MS", "")
	cfg, err := Load()
	if err != nil || cfg.TimingFloor != 500*time.Millisecond {
		t.Fatalf("default: %v %v", cfg.TimingFloor, err)
	}
	t.Setenv("NATIVESSO_TIMING_FLOOR_MS", "0")
	if cfg, err = Load(); err != nil || cfg.TimingFloor != 0 {
		t.Errorf("off: %v %v", cfg.TimingFloor, err)
	}
	for _, bad := range []string{"-1", "5001", "fast"} {
		t.Setenv("NATIVESSO_TIMING_FLOOR_MS", bad)
		if _, err = Load(); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
