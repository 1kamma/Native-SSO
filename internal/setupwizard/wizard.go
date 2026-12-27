package setupwizard

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"flag"
	"fmt"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"nativesso/internal/config"
	"nativesso/internal/domain"
	"nativesso/internal/store"
)

//go:embed templates/*.html
var assets embed.FS

var serviceNamePattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,30}$`)

type form struct {
	Issuer          string
	ListenAddress   string
	DatabaseDriver  string
	DatabaseURL     string
	OIDCEnabled     bool
	EncryptionKey   string
	WorkerEnabled   bool
	LDAPEnabled     bool
	LDAPListen      string
	LDAPBaseDN      string
	LDAPAnonymous   bool
	LDAPTLSMode     string
	LDAPTLSCert     string
	LDAPTLSKey      string
	LDAPSearchLimit string
	RADIUSEnabled   bool
	RADIUSListen    string
	RADIUSNetwork   string
	RADIUSSecret    string
	InstallServices bool
	StartServices   bool
	InstallBinary   bool
	BinaryPath      string
	EnvironmentPath string
	ServiceUser     string
	Overwrite       bool
}

type page struct {
	Token    string
	Form     form
	Error    string
	Success  bool
	Services []string
	AdminURL string
}

type wizard struct {
	token           string
	environmentPath string
	executable      string
	templates       *template.Template
	mu              sync.Mutex
	completed       *applyResult
}

func Run(args []string) error {
	flags := flag.NewFlagSet("setup", flag.ContinueOnError)
	listen := flags.String("listen", "127.0.0.1:9090", "setup-page listen address")
	environment := flags.String("config", "/etc/nativesso/nativesso.env", "environment file to write")
	if err := flags.Parse(args); err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil {
		return fmt.Errorf("invalid setup listen address: %w", err)
	}
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("setup listener must use loopback; use an SSH tunnel for remote administration")
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	executable, _ = filepath.Abs(executable)
	token, err := randomSecret(32)
	if err != nil {
		return err
	}
	w := &wizard{token: token, environmentPath: *environment, executable: executable, templates: template.Must(template.ParseFS(assets, "templates/*.html"))}
	server := &http.Server{Addr: *listen, Handler: securityHeaders(http.HandlerFunc(w.serve)), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServe() }()
	setupURL := "http://" + *listen + "/?token=" + url.QueryEscape(token)
	// The URL carries the one-time token: print it to the terminal only, never to the log or journal (CR-11).
	slog.Info("NativeSSO setup page ready", "listen", *listen)
	fmt.Fprintln(os.Stderr, "Open this one-time setup URL:")
	fmt.Fprintln(os.Stderr, setupURL)
	select {
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return server.Shutdown(shutdown)
	case err = <-done:
		if err == http.ErrServerClosed {
			return nil
		}
		return err
	}
}

func (w *wizard) serve(response http.ResponseWriter, request *http.Request) {
	if request.URL.Path != "/" {
		http.NotFound(response, request)
		return
	}
	if request.Method != http.MethodGet && request.Method != http.MethodPost {
		http.Error(response, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token := request.URL.Query().Get("token")
	if request.Method == http.MethodPost {
		request.Body = http.MaxBytesReader(response, request.Body, 1<<20)
		if err := request.ParseForm(); err != nil {
			http.Error(response, "invalid form", http.StatusBadRequest)
			return
		}
		token = request.FormValue("token")
	}
	if !constantEqual(token, w.token) {
		http.Error(response, "invalid setup token", http.StatusForbidden)
		return
	}
	w.mu.Lock()
	if w.completed != nil {
		result := *w.completed
		w.mu.Unlock()
		w.render(response, page{Token: token, Success: true, Services: result.services, AdminURL: result.adminURL})
		return
	}
	if request.Method == http.MethodGet {
		w.mu.Unlock()
		w.render(response, page{Token: token, Form: w.defaults()})
		return
	}
	values := parseForm(request)
	result, err := w.apply(request.Context(), values)
	if err != nil {
		w.mu.Unlock()
		w.render(response, page{Token: token, Form: values, Error: err.Error()})
		return
	}
	w.completed = &result
	w.mu.Unlock()
	w.render(response, page{Token: token, Form: values, Success: true, Services: result.services, AdminURL: result.adminURL})
}

func (w *wizard) defaults() form {
	return form{Issuer: "https://sso.example.com", ListenAddress: "127.0.0.1:8080", DatabaseDriver: "sqlite", DatabaseURL: "file:/var/lib/nativesso/nativesso.db", WorkerEnabled: true, LDAPListen: "127.0.0.1:1389", LDAPBaseDN: "dc=nativesso,dc=local", LDAPTLSMode: "plain", LDAPSearchLimit: "1000", RADIUSListen: "127.0.0.1:1812", RADIUSNetwork: "127.0.0.0/8", InstallServices: os.Geteuid() == 0, StartServices: os.Geteuid() == 0, InstallBinary: os.Geteuid() == 0, BinaryPath: "/usr/local/bin/nativesso", EnvironmentPath: w.environmentPath, ServiceUser: "nativesso"}
}

func parseForm(request *http.Request) form {
	checked := func(name string) bool { return request.FormValue(name) == "true" }
	return form{Issuer: strings.TrimSpace(request.FormValue("issuer")), ListenAddress: strings.TrimSpace(request.FormValue("listen_address")), DatabaseDriver: strings.ToLower(strings.TrimSpace(request.FormValue("database_driver"))), DatabaseURL: strings.TrimSpace(request.FormValue("database_url")), OIDCEnabled: checked("oidc_enabled"), EncryptionKey: strings.TrimSpace(request.FormValue("encryption_key")), WorkerEnabled: checked("worker_enabled"), LDAPEnabled: checked("ldap_enabled"), LDAPListen: strings.TrimSpace(request.FormValue("ldap_listen")), LDAPBaseDN: strings.ToLower(strings.TrimSpace(request.FormValue("ldap_base_dn"))), LDAPAnonymous: checked("ldap_anonymous"), LDAPTLSMode: strings.ToLower(strings.TrimSpace(request.FormValue("ldap_tls_mode"))), LDAPTLSCert: strings.TrimSpace(request.FormValue("ldap_tls_cert")), LDAPTLSKey: strings.TrimSpace(request.FormValue("ldap_tls_key")), LDAPSearchLimit: strings.TrimSpace(request.FormValue("ldap_search_limit")), RADIUSEnabled: checked("radius_enabled"), RADIUSListen: strings.TrimSpace(request.FormValue("radius_listen")), RADIUSNetwork: strings.TrimSpace(request.FormValue("radius_network")), RADIUSSecret: strings.TrimSpace(request.FormValue("radius_secret")), InstallServices: checked("install_services"), StartServices: checked("start_services"), InstallBinary: checked("install_binary"), BinaryPath: strings.TrimSpace(request.FormValue("binary_path")), EnvironmentPath: strings.TrimSpace(request.FormValue("environment_path")), ServiceUser: strings.TrimSpace(request.FormValue("service_user")), Overwrite: checked("overwrite")}
}

type applyResult struct {
	services []string
	adminURL string
}

func (w *wizard) apply(parent context.Context, values form) (applyResult, error) {
	cfg, ldapSettings, radiusSettings, err := validate(values)
	if err != nil {
		return applyResult{}, err
	}
	if values.EncryptionKey == "" {
		values.EncryptionKey, err = randomBase64(32)
		if err != nil {
			return applyResult{}, err
		}
		cfg.EncryptionKey, _ = base64.StdEncoding.DecodeString(values.EncryptionKey)
	}
	if values.RADIUSEnabled && values.RADIUSSecret == "" {
		values.RADIUSSecret, err = randomBase64(32)
		if err != nil {
			return applyResult{}, err
		}
	}
	if !values.Overwrite {
		if _, statErr := os.Stat(values.EnvironmentPath); statErr == nil {
			return applyResult{}, fmt.Errorf("environment file already exists; select overwrite to replace it")
		}
	}
	if cfg.DatabaseDriver == "sqlite" {
		if err = prepareSQLiteDirectory(cfg.DatabaseURL); err != nil {
			return applyResult{}, err
		}
	}
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	database, err := store.Open(ctx, cfg.DatabaseDriver, cfg.DatabaseURL)
	if err != nil {
		return applyResult{}, fmt.Errorf("database connection failed: %w", err)
	}
	if err = database.LockMaintenance(ctx, cfg.DatabaseURL, true); err != nil {
		database.Close()
		return applyResult{}, err
	}
	database.SetEncryptionKey(cfg.EncryptionKey)
	if err = database.Migrate(ctx); err != nil {
		database.Close()
		return applyResult{}, fmt.Errorf("database migration failed: %w", err)
	}
	database.Close()
	services := []string{"server"}
	if values.WorkerEnabled {
		services = append(services, "worker")
	}
	if values.LDAPEnabled {
		services = append(services, "ldap")
	}
	if values.RADIUSEnabled {
		services = append(services, "radius")
	}
	if values.InstallServices {
		if os.Geteuid() != 0 {
			return applyResult{}, fmt.Errorf("systemd installation requires running setup as root")
		}
		if err = ensureServiceUser(values.ServiceUser); err != nil {
			return applyResult{}, err
		}
		if values.InstallBinary {
			if err = copyExecutable(w.executable, values.BinaryPath, values.Overwrite); err != nil {
				return applyResult{}, err
			}
		} else {
			values.BinaryPath = w.executable
		}
	}
	content := environmentFile(values, cfg, ldapSettings, radiusSettings)
	if err = writeProtectedFile(values.EnvironmentPath, []byte(content), 0600, values.Overwrite); err != nil {
		return applyResult{}, err
	}
	if values.InstallServices {
		if err = installUnits(values, services); err != nil {
			return applyResult{}, err
		}
		if err = shareWithServiceGroup(values.EnvironmentPath, values.ServiceUser); err != nil {
			return applyResult{}, fmt.Errorf("let the service group read %s: %w", values.EnvironmentPath, err)
		}
		if cfg.DatabaseDriver == "sqlite" {
			if err = chownSQLite(cfg.DatabaseURL, values.ServiceUser); err != nil {
				return applyResult{}, fmt.Errorf("set SQLite ownership: %w", err)
			}
		}
		if err = configureServices(services, values.StartServices); err != nil {
			return applyResult{}, err
		}
	}
	return applyResult{services: services, adminURL: strings.TrimRight(values.Issuer, "/") + "/login"}, nil
}

func validate(values form) (config.Config, domain.LDAPSettings, domain.RADIUSSettings, error) {
	for label, value := range map[string]string{"issuer": values.Issuer, "listen address": values.ListenAddress, "database URL": values.DatabaseURL, "encryption key": values.EncryptionKey, "LDAP listen address": values.LDAPListen, "LDAP base DN": values.LDAPBaseDN, "LDAP certificate path": values.LDAPTLSCert, "LDAP key path": values.LDAPTLSKey, "RADIUS listen address": values.RADIUSListen, "RADIUS network": values.RADIUSNetwork, "RADIUS secret": values.RADIUSSecret} {
		if containsControl(value) {
			return config.Config{}, domain.LDAPSettings{}, domain.RADIUSSettings{}, fmt.Errorf("%s contains control characters", label)
		}
	}
	parsed, err := url.Parse(values.Issuer)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return config.Config{}, domain.LDAPSettings{}, domain.RADIUSSettings{}, fmt.Errorf("issuer must be an absolute URL")
	}
	if parsed.Scheme != "https" && parsed.Hostname() != "localhost" && parsed.Hostname() != "127.0.0.1" {
		return config.Config{}, domain.LDAPSettings{}, domain.RADIUSSettings{}, fmt.Errorf("issuer must use HTTPS outside loopback")
	}
	if _, _, err = net.SplitHostPort(values.ListenAddress); err != nil {
		return config.Config{}, domain.LDAPSettings{}, domain.RADIUSSettings{}, fmt.Errorf("server listen address must contain a host and port")
	}
	if values.DatabaseDriver != "sqlite" && values.DatabaseDriver != "postgres" {
		return config.Config{}, domain.LDAPSettings{}, domain.RADIUSSettings{}, fmt.Errorf("database type must be sqlite or postgres")
	}
	if values.DatabaseURL == "" {
		return config.Config{}, domain.LDAPSettings{}, domain.RADIUSSettings{}, fmt.Errorf("database URL is required")
	}
	if values.EnvironmentPath == "" || !path.IsAbs(values.EnvironmentPath) || containsControl(values.EnvironmentPath) {
		return config.Config{}, domain.LDAPSettings{}, domain.RADIUSSettings{}, fmt.Errorf("environment path must be an absolute POSIX path without control characters")
	}
	if values.InstallServices {
		for label, value := range map[string]string{"environment path": values.EnvironmentPath, "installed binary path": values.BinaryPath} {
			if problem := unitPathProblem(value); problem != "" {
				return config.Config{}, domain.LDAPSettings{}, domain.RADIUSSettings{}, fmt.Errorf("%s %s: it is written into the systemd unit as it is", label, problem)
			}
		}
	}
	if values.InstallServices && (!path.IsAbs(values.BinaryPath) || containsControl(values.BinaryPath) || strings.ContainsAny(values.BinaryPath, " \t")) {
		return config.Config{}, domain.LDAPSettings{}, domain.RADIUSSettings{}, fmt.Errorf("installed binary path must be an absolute POSIX path and contain no whitespace")
	}
	if values.InstallServices && !serviceNamePattern.MatchString(values.ServiceUser) {
		return config.Config{}, domain.LDAPSettings{}, domain.RADIUSSettings{}, fmt.Errorf("service user contains unsupported characters")
	}
	var key []byte
	if values.EncryptionKey != "" {
		for _, decoder := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
			key, err = decoder.DecodeString(values.EncryptionKey)
			if err == nil {
				break
			}
		}
		if err != nil || len(key) != 32 {
			return config.Config{}, domain.LDAPSettings{}, domain.RADIUSSettings{}, fmt.Errorf("encryption key must be base64 encoded and decode to 32 bytes")
		}
	}
	if values.LDAPListen == "" {
		values.LDAPListen = "127.0.0.1:1389"
	}
	if values.LDAPBaseDN == "" {
		values.LDAPBaseDN = "dc=nativesso,dc=local"
	}
	if values.LDAPTLSMode == "" {
		values.LDAPTLSMode = "plain"
	}
	if values.LDAPSearchLimit == "" {
		values.LDAPSearchLimit = "1000"
	}
	limit, err := strconv.Atoi(values.LDAPSearchLimit)
	if err != nil {
		return config.Config{}, domain.LDAPSettings{}, domain.RADIUSSettings{}, fmt.Errorf("LDAP search limit must be a number")
	}
	ldapSettings := domain.LDAPSettings{ListenAddress: values.LDAPListen, BaseDN: values.LDAPBaseDN, AllowAnonymous: values.LDAPAnonymous, TLSCertFile: values.LDAPTLSCert, TLSKeyFile: values.LDAPTLSKey, TLSMode: values.LDAPTLSMode, SearchLimit: limit}
	if values.LDAPEnabled {
		if err = config.ValidateLDAPSettings(ldapSettings); err != nil {
			return config.Config{}, domain.LDAPSettings{}, domain.RADIUSSettings{}, fmt.Errorf("LDAP settings: %w", err)
		}
		if ldapSettings.TLSMode != "plain" {
			for label, path := range map[string]string{"certificate": ldapSettings.TLSCertFile, "private key": ldapSettings.TLSKeyFile} {
				info, statErr := os.Stat(path)
				if statErr != nil || !info.Mode().IsRegular() {
					return config.Config{}, domain.LDAPSettings{}, domain.RADIUSSettings{}, fmt.Errorf("LDAP TLS %s is not a readable regular file: %s", label, path)
				}
			}
		}
	}
	radiusSettings := domain.RADIUSSettings{ListenAddress: values.RADIUSListen}
	if values.RADIUSEnabled {
		if err = config.ValidateRADIUSSettings(radiusSettings); err != nil {
			return config.Config{}, domain.LDAPSettings{}, domain.RADIUSSettings{}, fmt.Errorf("RADIUS settings: %w", err)
		}
		if _, _, err = net.ParseCIDR(values.RADIUSNetwork); err != nil {
			return config.Config{}, domain.LDAPSettings{}, domain.RADIUSSettings{}, fmt.Errorf("RADIUS allowed network must be CIDR notation")
		}
	}
	cfg := config.Config{ListenAddress: values.ListenAddress, Issuer: strings.TrimRight(values.Issuer, "/"), DatabaseDriver: values.DatabaseDriver, DatabaseURL: values.DatabaseURL, OIDCEnabled: values.OIDCEnabled, EncryptionKey: key}
	return cfg, ldapSettings, radiusSettings, nil
}

func (w *wizard) render(response http.ResponseWriter, data page) {
	response.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := w.templates.ExecuteTemplate(response, "setup_wizard.html", data); err != nil {
		slog.Error("render setup wizard", "error", err)
	}
}
func constantEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
func randomSecret(size int) (string, error) {
	raw := make([]byte, size)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}
func randomBase64(size int) (string, error) {
	raw := make([]byte, size)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}
func containsControl(value string) bool { return strings.ContainsAny(value, "\r\n\x00") }
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}
