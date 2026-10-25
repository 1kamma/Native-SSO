package config

import "testing"

func TestRejectsPublicHTTPIssuer(t *testing.T) {
	t.Setenv("NATIVESSO_DATABASE_URL", "postgres://test")
	t.Setenv("NATIVESSO_ISSUER", "http://sso.example.com")
	if _, err := Load(); err == nil {
		t.Fatal("expected insecure public issuer to fail")
	}
}

func TestAcceptsHTTPSIssuer(t *testing.T) {
	t.Setenv("NATIVESSO_DATABASE_URL", "postgres://test")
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
	if err != nil { t.Fatal(err) }
	if cfg.DatabaseURL != "file:nativesso.db" { t.Fatalf("unexpected SQLite URL %q", cfg.DatabaseURL) }
}
