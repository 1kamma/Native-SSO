package httpserver

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"nativesso/internal/pgp"
	"nativesso/internal/testldap"
)

func armoredKey(t *testing.T, name, email string) *pgp.Generated {
	t.Helper()
	g, err := pgp.Generate(pgp.GenerateParams{Algorithm: "ed25519-legacy", Name: name, Emails: []string{email}})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestOpenPGPKeyServer(t *testing.T) {
	f := newOIDCFixture(t)
	f.login()
	lookup := func(q string) (*http.Response, string) { return f.page("/pks/lookup?" + q) }

	if resp, _ := lookup("op=get&search=ada"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("a server that was not enabled answered %d", resp.StatusCode)
	}
	if resp, _ := f.post("/admin/pki/gpg/settings", url.Values{"enabled": {"on"}, "upload_policy": {"off"}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("settings: %d", resp.StatusCode)
	}

	// generate through the admin form: the private key is shown once, the public key is published
	resp, body := f.post("/admin/pki/gpg/generate", url.Values{"algorithm": {"ed25519"}, "name": {"Ada Lovelace"}, "emails": {"ada@example.org\nada@example.net"}, "valid_days": {"30"}, "passphrase": {"s3cret"}, "passphrase2": {"s3cret"}, "publish": {"on"}})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "PRIVATE KEY BLOCK") || !strings.Contains(body, "BEGIN PGP PUBLIC KEY BLOCK") || !strings.Contains(body, "published on this server") {
		t.Fatalf("generate: %d\n%s", resp.StatusCode, body)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Error("a page with a private key must not be cacheable")
	}
	if resp, body = f.post("/admin/pki/gpg/generate", url.Values{"algorithm": {"ed25519"}, "name": {"x"}, "passphrase": {"a"}, "passphrase2": {"b"}}); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "passphrases differ") {
		t.Errorf("mismatched passphrases: %d", resp.StatusCode)
	}

	// HKP lookups
	resp, body = lookup("op=get&search=ada%40example.net")
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/pgp-keys") || !strings.Contains(body, "BEGIN PGP PUBLIC KEY BLOCK") || strings.Contains(body, "PRIVATE") {
		t.Fatalf("get by email: %d %s", resp.StatusCode, body)
	}
	infos, err := pgp.Parse(body)
	if err != nil || len(infos) != 1 {
		t.Fatalf("served key unreadable: %v", err)
	}
	fp := infos[0].Fingerprint
	for _, search := range []string{"0x" + fp, "0x" + infos[0].KeyID, "0x" + infos[0].KeyID[8:]} {
		if resp, _ = lookup("op=get&search=" + search); resp.StatusCode != http.StatusOK {
			t.Errorf("get %s: %d", search, resp.StatusCode)
		}
	}
	resp, body = lookup("op=index&options=mr&search=lovelace")
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(body, "info:1:1\npub:"+fp+":27:256:") || !strings.Contains(body, "uid:Ada%20Lovelace") {
		t.Errorf("machine-readable index: %q", body)
	}
	if _, body = lookup("op=vindex&search=lovelace"); !strings.Contains(body, "Ada Lovelace") {
		t.Errorf("html index: %s", body)
	}
	if resp, _ = lookup("op=get&search=nobody"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown key: %d", resp.StatusCode)
	}
	if resp, _ = lookup("op=stats&search=x"); resp.StatusCode != http.StatusNotImplemented {
		t.Errorf("unsupported op: %d", resp.StatusCode)
	}
	if resp, _ = lookup("op=get"); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("missing search: %d", resp.StatusCode)
	}
	if resp, _ = lookup("op=get&search=%25"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("a wildcard must not match everything: %d", resp.StatusCode)
	}

	// uploads follow the policy
	other := armoredKey(t, "Bob", "bob@example.org")
	upload := func(text string) int {
		resp, _ := f.postForm("/pks/add", url.Values{"keytext": {text}}, false)
		return resp.StatusCode
	}
	if upload(other.Public) != http.StatusForbidden {
		t.Error("uploads were accepted although the policy is off")
	}
	f.post("/admin/pki/gpg/settings", url.Values{"enabled": {"on"}, "upload_policy": {"anyone"}})
	if upload(other.Public) != http.StatusOK {
		t.Error("upload refused although allowed")
	}
	if resp, body = lookup("op=get&search=bob%40example.org"); resp.StatusCode != http.StatusOK || !strings.Contains(body, "PUBLIC KEY BLOCK") {
		t.Error("uploaded key not served")
	}
	if upload(other.Private) != http.StatusBadRequest {
		t.Error("a private key was accepted")
	}
	if upload("not a key") != http.StatusBadRequest {
		t.Error("garbage was accepted")
	}
	// a stripped copy cannot replace a fuller one, a revocation can
	carol := armoredKey(t, "Carol", "carol@example.org")
	upload(carol.Public)
	if upload(carol.RevocationCert) != http.StatusOK {
		t.Error("revocation refused")
	}
	if _, body = lookup("op=index&options=mr&search=carol"); !strings.Contains(body, ":r\n") {
		t.Errorf("revoked flag missing: %q", body)
	}
	upload(carol.Public)
	if _, body = lookup("op=index&options=mr&search=carol"); !strings.Contains(body, ":r\n") {
		t.Error("a revoked key came back to life")
	}

	// other key servers: proxy as fallback, redirect before looking here
	remote := armoredKey(t, "Remote Rita", "rita@remote.example")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/pks/lookup" || !strings.Contains(r.URL.Query().Get("search"), "rita") {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("op") == "get" {
			w.Write([]byte(remote.Public))
			return
		}
		w.Write([]byte("info:1:1\npub:" + remote.Info.Fingerprint + ":22:256:1:\nuid:Remote%20Rita:1::\n<script>alert(1)</script>\n"))
	}))
	defer upstream.Close()
	if resp, body = f.post("/admin/pki/gpg/upstream", url.Values{"url": {"http://example.org"}, "match": {"*"}, "mode": {"proxy"}}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a plain http upstream was accepted: %d", resp.StatusCode)
	}
	if resp, _ = f.post("/admin/pki/gpg/upstream", url.Values{"url": {upstream.URL}, "match": {"*"}, "mode": {"proxy"}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("add upstream: %d", resp.StatusCode)
	}
	resp, body = lookup("op=get&search=rita")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "PUBLIC KEY BLOCK") {
		t.Errorf("proxied get: %d %q", resp.StatusCode, body)
	}
	if _, body = lookup("op=index&options=mr&search=rita"); !strings.Contains(body, "Remote%20Rita") || strings.Contains(body, "script") {
		t.Errorf("proxied index must be rebuilt from key lines only: %q", body)
	}
	if _, body = lookup("op=vindex&search=rita"); !strings.Contains(body, "Remote Rita") || strings.Contains(body, "<script>") {
		t.Errorf("proxied html index: %q", body)
	}
	if resp, _ = lookup("op=get&search=zzz"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("proxy miss: %d", resp.StatusCode)
	}
	f.post("/admin/pki/gpg/upstream", url.Values{"url": {upstream.URL}, "match": {"@corp.example"}, "mode": {"redirect"}})
	resp, _ = lookup("op=get&search=x%40mail.corp.example")
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(resp.Header.Get("Location"), upstream.URL+"/pks/lookup?op=get&search=x%40mail.corp.example") {
		t.Errorf("redirect: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp, _ = lookup("op=get&search=ada%40example.net"); resp.StatusCode != http.StatusOK {
		t.Errorf("a domain rule must not capture other queries: %d", resp.StatusCode)
	}

	// admin page, download, removal
	if resp, body = f.page("/admin/pki/gpg"); resp.StatusCode != http.StatusOK || !strings.Contains(body, "Ada Lovelace") || !strings.Contains(body, fp) {
		t.Errorf("admin page: %d", resp.StatusCode)
	}
	if resp, body = f.page("/admin/pki/gpg/key/" + fp + ".asc"); resp.StatusCode != http.StatusOK || !strings.Contains(body, "PUBLIC KEY BLOCK") {
		t.Errorf("download: %d", resp.StatusCode)
	}
	if resp, _ = f.post("/admin/pki/gpg/delete", url.Values{"fingerprint": {fp}}); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("delete: %d", resp.StatusCode)
	}
	if resp, _ = lookup("op=get&search=0x" + fp); resp.StatusCode != http.StatusNotFound {
		t.Errorf("deleted key still served: %d", resp.StatusCode)
	}
}

func TestOpenPGPAdminNeedsPermission(t *testing.T) {
	f := newOIDCFixture(t)
	f.login()
	ctx := t.Context()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	f.db.CreateUser(ctx, admin.ID, "pat", "pat@example.com", "pat", "pat original password", "")
	pat := f.asUser("pat", "pat original password")
	for _, p := range []string{"/admin/pki/gpg", "/admin/pki/gpg/ldap"} {
		if resp, _ := pat.page(p); resp.StatusCode == http.StatusOK {
			t.Errorf("%s open to an ordinary user", p)
		}
	}
	_, pg := pat.page("/account/security")
	if resp, _ := pat.postForm("/admin/pki/gpg/settings", url.Values{"csrf": {pat.hidden(pg, "csrf")}, "enabled": {"on"}}, false); resp.StatusCode != http.StatusForbidden {
		t.Errorf("settings changed by an ordinary user: %d", resp.StatusCode)
	}
}

func TestOpenPGPPublishToLDAPWithTemporaryCredentials(t *testing.T) {
	f := newOIDCFixture(t)
	f.login()
	ctx := t.Context()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	g := armoredKey(t, "Ada Lovelace", "ada@example.org")
	if _, err := f.db.ImportGPGKeys(ctx, admin.ID, g.Public, "imported", ""); err != nil {
		t.Fatal(err)
	}

	dir, ca := testldap.StartTLSDirectory(t)
	dir.Add("cn=temp,dc=example,dc=com", map[string][]string{"userPassword": {"one-time-pw"}}, true)
	dir.Add("", map[string][]string{"objectClass": {"top"}, "subschemaSubentry": {"cn=subschema"}}, false)
	dir.Add("cn=subschema", map[string][]string{"objectClass": {"subschema"}, "attributeTypes": {}, "objectClasses": {}}, true)
	form := url.Values{"ca_pem": {ca}, "url": {dir.URL}, "bind_dn": {"cn=temp,dc=example,dc=com"}, "password": {"one-time-pw"}, "schema_style": {"subschema"}, "mode": {"container"}, "container_dn": {"ou=pgp,dc=example,dc=com"}, "oid_base": {""}}
	do := func(action string, extra url.Values) (*http.Response, string) {
		v := url.Values{"action": {action}}
		for k, vals := range form {
			v[k] = vals
		}
		for k, vals := range extra {
			v[k] = vals
		}
		return f.post("/admin/pki/gpg/ldap", v)
	}

	resp, body := do("publish", url.Values{"fp": {g.Info.Fingerprint}})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "schema is not installed") {
		t.Fatalf("publish before schema: %d", resp.StatusCode)
	}
	if resp, body = do("test", nil); resp.StatusCode != http.StatusOK || !strings.Contains(body, "Connected and signed in") || !strings.Contains(body, "nssoPgpKeyInfo") {
		t.Fatalf("test: %d", resp.StatusCode)
	}
	if resp, body = do("install", nil); resp.StatusCode != http.StatusOK || !strings.Contains(body, "Installed 6 attribute types") || !strings.Contains(body, "<b>installed</b>") {
		t.Fatalf("install: %d\n%s", resp.StatusCode, body)
	}
	if resp, body = do("publish", nil); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "select at least one key") {
		t.Errorf("no key selected: %d", resp.StatusCode)
	}
	resp, body = do("publish", url.Values{"fp": {g.Info.Fingerprint}})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Published 1 of 1") || !dir.Has("nssoPgpFingerprint="+g.Info.Fingerprint+",ou=pgp,dc=example,dc=com") {
		t.Fatalf("publish: %d\n%s", resp.StatusCode, body)
	}
	if strings.Contains(body, "one-time-pw") {
		t.Error("the temporary password was echoed back")
	}
	if resp, body = do("publish", url.Values{"fp": {g.Info.Fingerprint}, "password": {"wrong"}}); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "bind") || strings.Contains(body, "wrong") {
		t.Errorf("wrong password: %d", resp.StatusCode)
	}
	events, _ := f.db.ListAuditEvents(ctx, 50)
	for _, e := range events {
		if strings.Contains(fmt.Sprint(e), "one-time-pw") {
			t.Error("the password reached the audit log")
		}
	}
}

// CR-9: one client is limited on its own allowance, so it cannot use up the shared upload quota for everyone.
func TestKeyUploadsAreLimitedPerClient(t *testing.T) {
	f := newOIDCFixture(t)
	f.login()
	f.post("/admin/pki/gpg/settings", url.Values{"enabled": {"on"}, "upload_policy": {"anyone"}})
	key := armoredKey(t, "Dave", "dave@example.org")
	for i := 0; i < 40; i++ {
		resp, body := f.postForm("/pks/add", url.Values{"keytext": {key.Public}}, false)
		if resp.StatusCode == http.StatusTooManyRequests {
			if !strings.Contains(body, "your address") {
				t.Errorf("limited by the shared quota instead of the client's own allowance: %q", body)
			}
			return
		}
	}
	t.Error("a single client was never limited")
}
