package config

import (
	"encoding/base64"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

type Config struct {
	RequireAdminMFA bool
	ListenAddress   string
	Issuer          string
	DatabaseDriver  string
	DatabaseURL     string
	OIDCEnabled     bool
	SAMLEnabled     bool
	SCIMEnabled     bool
	// LDAPEnabled and RADIUSEnabled allow the built-in directory and RADIUS
	// servers (`nativesso ldap`, `nativesso radius`) to start. Both are off by
	// default: they are network listeners most installations do not need.
	LDAPEnabled   bool
	RADIUSEnabled bool
	// TimingFloor is the least time a password check and a password-reset request take. Whether an account exists, is
	// local or is backed by a directory otherwise shows in how long the answer takes. 0 turns it off.
	TimingFloor          time.Duration
	LDAPListenAddress    string
	LDAPBaseDN           string
	LDAPAllowAnonymous   bool
	LDAPTLSCert          string
	LDAPTLSKey           string
	LDAPTLSMode          string
	LDAPSearchLimit      int
	RADIUSListenAddress  string
	RADIUSSecret         string
	RADIUSAllowedNetwork string
	EncryptionKey        []byte
	// TrustedProxies are the peers whose forwarding headers (client IP, client certificate) are believed.
	TrustedProxies                                                        []netip.Prefix
	SMTPHost, SMTPPort, SMTPUsername, SMTPPassword, SMTPFrom, SMTPTLSMode string
}

func Load() (Config, error) {
	cfg := Config{
		RequireAdminMFA:      true,
		ListenAddress:        getenv("NATIVESSO_LISTEN", "127.0.0.1:8080"),
		Issuer:               strings.TrimRight(getenv("NATIVESSO_ISSUER", "http://127.0.0.1:8080"), "/"),
		DatabaseDriver:       strings.ToLower(getenv("NATIVESSO_DATABASE_DRIVER", "postgres")),
		DatabaseURL:          os.Getenv("NATIVESSO_DATABASE_URL"),
		LDAPListenAddress:    getenv("NATIVESSO_LDAP_LISTEN", "127.0.0.1:1389"),
		LDAPBaseDN:           strings.TrimSpace(getenv("NATIVESSO_LDAP_BASE_DN", "dc=nativesso,dc=local")),
		LDAPTLSCert:          os.Getenv("NATIVESSO_LDAP_TLS_CERT"),
		LDAPTLSKey:           os.Getenv("NATIVESSO_LDAP_TLS_KEY"),
		RADIUSListenAddress:  getenv("NATIVESSO_RADIUS_LISTEN", "127.0.0.1:1812"),
		RADIUSSecret:         os.Getenv("NATIVESSO_RADIUS_SECRET"),
		RADIUSAllowedNetwork: getenv("NATIVESSO_RADIUS_ALLOWED_NETWORK", "127.0.0.0/8"),
	}
	defaultLDAPTLSMode := "plain"
	if cfg.LDAPTLSCert != "" {
		defaultLDAPTLSMode = "ldaps"
	}
	cfg.LDAPTLSMode = strings.ToLower(strings.TrimSpace(getenv("NATIVESSO_LDAP_TLS_MODE", defaultLDAPTLSMode)))
	var err error
	if cfg.TrustedProxies, err = ParseTrustedProxies(getenv("NATIVESSO_TRUSTED_PROXIES", "127.0.0.0/8,::1")); err != nil {
		return Config{}, err
	}
	cfg.LDAPSearchLimit, err = strconv.Atoi(getenv("NATIVESSO_LDAP_SEARCH_LIMIT", "1000"))
	if err != nil || cfg.LDAPSearchLimit < 1 || cfg.LDAPSearchLimit > 10000 {
		return Config{}, fmt.Errorf("NATIVESSO_LDAP_SEARCH_LIMIT must be between 1 and 10000")
	}
	cfg.OIDCEnabled, err = strconv.ParseBool(getenv("NATIVESSO_OIDC_ENABLED", "false"))
	if err != nil {
		return Config{}, fmt.Errorf("NATIVESSO_OIDC_ENABLED must be true or false")
	}
	cfg.SAMLEnabled, err = strconv.ParseBool(getenv("NATIVESSO_SAML_ENABLED", "false"))
	if err != nil {
		return Config{}, fmt.Errorf("NATIVESSO_SAML_ENABLED must be true or false")
	}
	cfg.SCIMEnabled, err = strconv.ParseBool(getenv("NATIVESSO_SCIM_ENABLED", "false"))
	if err != nil {
		return Config{}, fmt.Errorf("NATIVESSO_SCIM_ENABLED must be true or false")
	}
	floorMS, err := strconv.Atoi(getenv("NATIVESSO_TIMING_FLOOR_MS", "500"))
	if err != nil || floorMS < 0 || floorMS > 5000 {
		return Config{}, fmt.Errorf("NATIVESSO_TIMING_FLOOR_MS must be between 0 and 5000")
	}
	cfg.TimingFloor = time.Duration(floorMS) * time.Millisecond
	cfg.LDAPEnabled, err = strconv.ParseBool(getenv("NATIVESSO_LDAP_ENABLED", "false"))
	if err != nil {
		return Config{}, fmt.Errorf("NATIVESSO_LDAP_ENABLED must be true or false")
	}
	cfg.RADIUSEnabled, err = strconv.ParseBool(getenv("NATIVESSO_RADIUS_ENABLED", "false"))
	if err != nil {
		return Config{}, fmt.Errorf("NATIVESSO_RADIUS_ENABLED must be true or false")
	}
	cfg.LDAPAllowAnonymous, err = strconv.ParseBool(getenv("NATIVESSO_LDAP_ALLOW_ANONYMOUS", "false"))
	if err != nil {
		return Config{}, fmt.Errorf("NATIVESSO_LDAP_ALLOW_ANONYMOUS must be true or false")
	}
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
	if cfg.DatabaseDriver == "postgres" && cfg.DatabaseURL != "" {
		if err = ValidateDatabaseTLS(cfg.DatabaseURL, os.Getenv("NATIVESSO_DATABASE_ALLOW_INSECURE")); err != nil {
			return Config{}, err
		}
	}
	if cfg.DatabaseURL == "" {
		return Config{}, fmt.Errorf("NATIVESSO_DATABASE_URL is required (commands run from a shell read %s automatically if it is readable; otherwise pass --env-file PATH or export the variables)", DefaultEnvFile)
	}
	if encoded := strings.TrimSpace(os.Getenv("NATIVESSO_ENCRYPTION_KEY")); encoded != "" {
		var decoded []byte
		for _, encoding := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
			decoded, err = encoding.DecodeString(encoded)
			if err == nil {
				break
			}
		}
		if err != nil || len(decoded) != 32 {
			return Config{}, fmt.Errorf("NATIVESSO_ENCRYPTION_KEY must be a base64-encoded 32-byte key")
		}
		cfg.EncryptionKey = decoded
	}
	cfg.SMTPHost, cfg.SMTPPort = strings.TrimSpace(os.Getenv("NATIVESSO_SMTP_HOST")), getenv("NATIVESSO_SMTP_PORT", "587")
	cfg.SMTPUsername, cfg.SMTPPassword = os.Getenv("NATIVESSO_SMTP_USERNAME"), os.Getenv("NATIVESSO_SMTP_PASSWORD")
	cfg.SMTPFrom, cfg.SMTPTLSMode = strings.TrimSpace(os.Getenv("NATIVESSO_SMTP_FROM")), strings.ToLower(getenv("NATIVESSO_SMTP_TLS", "starttls"))
	if cfg.SMTPHost != "" {
		if port, perr := strconv.Atoi(cfg.SMTPPort); perr != nil || port < 1 || port > 65535 {
			return Config{}, fmt.Errorf("NATIVESSO_SMTP_PORT must be a valid port")
		}
		if cfg.SMTPFrom == "" {
			return Config{}, fmt.Errorf("NATIVESSO_SMTP_FROM is required when NATIVESSO_SMTP_HOST is set")
		}
		if cfg.SMTPTLSMode != "starttls" && cfg.SMTPTLSMode != "tls" && cfg.SMTPTLSMode != "none" {
			return Config{}, fmt.Errorf("NATIVESSO_SMTP_TLS must be starttls, tls or none")
		}
		if (cfg.SMTPUsername == "") != (cfg.SMTPPassword == "") {
			return Config{}, fmt.Errorf("NATIVESSO_SMTP_USERNAME and NATIVESSO_SMTP_PASSWORD must be set together")
		}
	}
	if cfg.LDAPBaseDN == "" || !strings.Contains(cfg.LDAPBaseDN, "=") {
		return Config{}, fmt.Errorf("NATIVESSO_LDAP_BASE_DN must be a distinguished name")
	}
	if (cfg.LDAPTLSCert == "") != (cfg.LDAPTLSKey == "") {
		return Config{}, fmt.Errorf("NATIVESSO_LDAP_TLS_CERT and NATIVESSO_LDAP_TLS_KEY must be configured together")
	}
	return cfg, nil
}

func getenv(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

// ParseTrustedProxies reads a comma-separated list of IP addresses and CIDR ranges.
func ParseTrustedProxies(list string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, item := range strings.Split(list, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(item); err == nil {
			out = append(out, prefix.Masked())
			continue
		}
		addr, err := netip.ParseAddr(item)
		if err != nil {
			return nil, fmt.Errorf("NATIVESSO_TRUSTED_PROXIES: %q is not an IP address or CIDR range", item)
		}
		out = append(out, netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()))
	}
	return out, nil
}

// ValidateDatabaseTLS refuses a PostgreSQL connection to another host that is not encrypted. The driver's default
// (sslmode=prefer) falls back to plain text without verifying anything, and the database carries password hashes and
// encrypted secrets. A connection to this machine (loopback or a Unix socket) is left alone, and so is one the
// operator explicitly accepts with NATIVESSO_DATABASE_ALLOW_INSECURE=true.
func ValidateDatabaseTLS(dsn, allowInsecure string) error {
	if v := strings.ToLower(strings.TrimSpace(allowInsecure)); v == "true" || v == "1" || v == "yes" {
		slog.Warn("NATIVESSO_DATABASE_ALLOW_INSECURE is set: the PostgreSQL connection is not required to use verified TLS; a network attacker can read and change all data")
		return nil
	}
	// Prefer the driver's own parser: it accepts spaces around "=", quoting and the PG* environment, which a
	// hand-rolled split does not (CR-19).
	if pc, err := pgconn.ParseConfig(dsn); err == nil {
		entries := append([]*pgconn.FallbackConfig{{Host: pc.Host, TLSConfig: pc.TLSConfig}}, pc.Fallbacks...)
		for _, e := range entries {
			if isLocalHost(e.Host) {
				continue
			}
			if e.TLSConfig == nil || (e.TLSConfig.InsecureSkipVerify && e.TLSConfig.VerifyPeerCertificate == nil) {
				return errInsecureDatabase
			}
		}
		return nil
	}
	hosts, mode := postgresHostsAndMode(dsn)
	remote := false
	for _, h := range hosts {
		if !isLocalHost(h) {
			remote = true
		}
	}
	if !remote {
		return nil
	}
	switch strings.ToLower(mode) {
	case "verify-ca", "verify-full":
		return nil
	}
	// sslmode=require encrypts but does not authenticate the server (no certificate or host check).
	return errInsecureDatabase
}

func isLocalHost(h string) bool {
	h = strings.TrimSpace(h)
	if h == "" || strings.HasPrefix(h, "/") || h == "localhost" {
		return true
	}
	ip := net.ParseIP(strings.Trim(h, "[]"))
	return ip != nil && ip.IsLoopback()
}

var errInsecureDatabase = fmt.Errorf("the PostgreSQL connection to another host is not encrypted and verified: add sslmode=verify-full (or verify-ca) to NATIVESSO_DATABASE_URL, or set NATIVESSO_DATABASE_ALLOW_INSECURE=true to accept plain text on a network you trust")

// postgresHostsAndMode reads the host list and sslmode from a postgres:// URL or a key=value connection string.
func postgresHostsAndMode(dsn string) ([]string, string) {
	dsn = strings.TrimSpace(dsn)
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil {
			return []string{"unparsable"}, ""
		}
		var hosts []string
		for _, h := range strings.Split(u.Host, ",") {
			host, _, splitErr := net.SplitHostPort(h)
			if splitErr != nil {
				host = h
			}
			hosts = append(hosts, host)
		}
		if h := u.Query().Get("host"); h != "" {
			hosts = strings.Split(h, ",")
		}
		return hosts, u.Query().Get("sslmode")
	}
	var hosts []string
	mode := ""
	for _, field := range strings.Fields(dsn) {
		key, value, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		switch key {
		case "host":
			hosts = strings.Split(strings.Trim(value, "'"), ",")
		case "sslmode":
			mode = strings.Trim(value, "'")
		}
	}
	return hosts, mode
}
