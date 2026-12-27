package setupwizard

import (
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func validForm() form {
	return form{Issuer: "https://sso.example.com", ListenAddress: "127.0.0.1:8080", DatabaseDriver: "sqlite", DatabaseURL: "file:/var/lib/nativesso/nativesso.db", LDAPListen: "127.0.0.1:1389", LDAPBaseDN: "dc=nativesso,dc=local", LDAPTLSMode: "plain", LDAPSearchLimit: "1000", RADIUSListen: "127.0.0.1:1812", RADIUSNetwork: "127.0.0.0/8", EnvironmentPath: "/etc/nativesso/nativesso.env", BinaryPath: "/usr/local/bin/nativesso", ServiceUser: "nativesso"}
}

func TestValidateSQLiteAndOptionalServices(t *testing.T) {
	values := validForm()
	cfg, ldap, radius, err := validate(values)
	if err != nil || cfg.DatabaseDriver != "sqlite" || ldap.BaseDN != "dc=nativesso,dc=local" || radius.ListenAddress != "127.0.0.1:1812" {
		t.Fatalf("validation: %#v %#v %#v %v", cfg, ldap, radius, err)
	}
	values.EnvironmentPath = "etc/nativesso/nativesso.env"
	if _, _, _, err = validate(values); err == nil {
		t.Fatal("accepted a relative environment path")
	}
	values.EnvironmentPath = "/etc/nativesso/nativesso.env"
	values.LDAPEnabled, values.LDAPListen, values.LDAPTLSMode = true, "0.0.0.0:389", "plain"
	if _, _, _, err = validate(values); err == nil {
		t.Fatal("accepted a public plaintext LDAP listener")
	}
}

func TestEnvironmentFileQuotesSecrets(t *testing.T) {
	values := validForm()
	values.EncryptionKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	values.RADIUSSecret = "secret with spaces"
	cfg, ldap, radius, err := validate(values)
	if err != nil {
		t.Fatal(err)
	}
	output := environmentFile(values, cfg, ldap, radius)
	if !strings.Contains(output, `NATIVESSO_RADIUS_SECRET="secret with spaces"`) || !strings.Contains(output, `NATIVESSO_DATABASE_DRIVER="sqlite"`) {
		t.Fatalf("unexpected environment file:\n%s", output)
	}
}

func TestSystemdUnitUsesSelectedPaths(t *testing.T) {
	values := validForm()
	unit := systemdUnit("server", values)
	for _, expected := range []string{"User=nativesso", "\nEnvironmentFile=/etc/nativesso/nativesso.env\n", "ExecStart=/usr/local/bin/nativesso server", "NoNewPrivileges=yes"} {
		if !strings.Contains(unit, expected) {
			t.Fatalf("unit missing %q:\n%s", expected, unit)
		}
	}
}

func TestSetupPageRequiresToken(t *testing.T) {
	w := &wizard{token: "secret-token", environmentPath: "/tmp/nativesso.env", executable: "/tmp/nativesso", templates: templateForTest(t)}
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	w.serve(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("unexpected status %d", response.Code)
	}
	response = httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodGet, "/?token=secret-token", nil)
	w.serve(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "NativeSSO setup") {
		t.Fatalf("unexpected setup page %d", response.Code)
	}
}

func TestSetupPageAcceptsURLEncodedForm(t *testing.T) {
	w := &wizard{token: "secret-token", environmentPath: "/tmp/nativesso.env", executable: "/tmp/nativesso", templates: templateForTest(t)}
	values := url.Values{
		"token":            {"secret-token"},
		"issuer":           {"not-an-absolute-url"},
		"listen_address":   {"127.0.0.1:8080"},
		"database_driver":  {"sqlite"},
		"database_url":     {"file:/tmp/nativesso.db"},
		"environment_path": {"/tmp/nativesso.env"},
		"binary_path":      {"/tmp/nativesso"},
		"service_user":     {"nativesso"},
	}
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	w.serve(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("URL-encoded form returned status %d: %s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), "issuer must be an absolute URL") {
		t.Fatalf("form was not parsed: %s", response.Body.String())
	}
}

func templateForTest(t *testing.T) *template.Template {
	t.Helper()
	parsed, err := template.ParseFS(assets, "templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

// systemd ignores a quoted EnvironmentFile= path ("path is not absolute"), so the service starts with no settings.
func TestSystemdUnitEnvironmentFileIsNotQuoted(t *testing.T) {
	unit := systemdUnit("server", validForm())
	for _, line := range strings.Split(unit, "\n") {
		if strings.HasPrefix(line, "EnvironmentFile=") && strings.ContainsAny(line, `"'`) {
			t.Errorf("quoted path: %s", line)
		}
	}
}

func TestInstalledUnitPathsMustBeWrittableAsTheyAre(t *testing.T) {
	for _, bad := range []string{"/etc/native sso/nativesso.env", "/etc/nativesso/n\"x.env", "/etc/%h/nativesso.env", "/etc/$X/nativesso.env", "/etc/a\\b.env"} {
		values := validForm()
		values.InstallServices = true
		values.EnvironmentPath = bad
		if _, _, _, err := validate(values); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, bad := range []string{"/opt/ns%h/nativesso", "/opt/$X/nativesso", "/opt/n\"s/nativesso", "/opt/a\\b/nativesso"} {
		values := validForm()
		values.InstallServices = true
		values.BinaryPath = bad
		if _, _, _, err := validate(values); err == nil {
			t.Errorf("accepted the binary path %q", bad)
		}
	}
	values := validForm()
	values.InstallServices = true
	if _, _, _, err := validate(values); err != nil {
		t.Errorf("rejected the default path: %v", err)
	}
}
