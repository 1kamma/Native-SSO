package update

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func writeBinary(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSignVerifyApplyAndRollback(t *testing.T) {
	dir := t.TempDir()
	pub, priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	newBin := writeBinary(t, dir, "new", "binary v2")
	manifest, sig, err := Sign(newBin, "2.0.0", runtime.GOOS, runtime.GOARCH, priv)
	if err != nil {
		t.Fatal(err)
	}
	m, err := Verify(newBin, manifest, sig, pub)
	if err != nil || m.Version != "2.0.0" {
		t.Fatalf("verify: %#v %v", m, err)
	}

	// wrong key, tampered manifest, tampered binary, wrong platform
	otherPub, _, _ := GenerateKey()
	if _, err = Verify(newBin, manifest, sig, otherPub); err == nil {
		t.Error("accepted a signature from another key")
	}
	var tampered Manifest
	json.Unmarshal(manifest, &tampered)
	tampered.Version = "9.9.9"
	tb, _ := json.Marshal(tampered)
	if _, err = Verify(newBin, tb, sig, pub); err == nil {
		t.Error("accepted a modified manifest")
	}
	evil := writeBinary(t, dir, "evil", "binary v2 with a backdoor")
	if _, err = Verify(evil, manifest, sig, pub); err == nil || !strings.Contains(err.Error(), "tampered") {
		t.Errorf("accepted a different binary: %v", err)
	}
	otherPlatform, osig, _ := Sign(newBin, "2.0.0", "plan9", "mips", priv)
	if _, err = Verify(newBin, otherPlatform, osig, pub); err == nil || !strings.Contains(err.Error(), "plan9") {
		t.Errorf("accepted a foreign platform: %v", err)
	}
	if _, _, err = Sign(newBin, "not-a-version", runtime.GOOS, runtime.GOARCH, priv); err == nil {
		t.Error("signed a malformed version")
	}
	if _, err = Verify(newBin, manifest, sig, "garbage"); err == nil {
		t.Error("accepted a malformed key")
	}

	// apply keeps the previous binary and swaps atomically
	target := writeBinary(t, dir, "nativesso", "binary v1")
	if Apply(target, m, "1.0.0", target, false) == nil {
		t.Fatal("accepted different bytes after verification")
	}
	if err = Apply(newBin, m, "1.0.0", target, false); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(target); string(got) != "binary v2" {
		t.Errorf("target holds %q", got)
	}
	if got, _ := os.ReadFile(target + ".previous"); string(got) != "binary v1" {
		t.Errorf("previous holds %q", got)
	}
	if st, _ := os.Stat(target); st.Mode().Perm()&0o100 == 0 {
		t.Error("installed binary is not executable")
	}
	if _, err = os.Stat(filepath.Join(dir, ".nativesso-update.tmp")); err == nil {
		t.Error("temp file left behind")
	}

	if Rollback(target, pub, true) == nil {
		t.Fatal("unsigned rollback")
	}
	prev := target + ".previous"
	pm, ps, err := Sign(prev, "1.0.0", runtime.GOOS, runtime.GOARCH, priv)
	if err != nil {
		t.Fatal(err)
	}
	writeBinary(t, dir, "nativesso.previous.manifest.json", string(pm))
	writeBinary(t, dir, "nativesso.previous.manifest.sig", string(ps))
	if pm2 := string(pm); !strings.Contains(pm2, "expires_at") {
		if Rollback(target, pub, false) == nil {
			t.Error("rollback accepted an unbound manifest")
		}
	}
	if err = Rollback(target, pub, true); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(target); string(got) != "binary v1" {
		t.Errorf("rollback restored %q", got)
	}
	if err = Rollback(filepath.Join(dir, "never-installed"), pub, true); err == nil {
		t.Error("rollback without a previous binary succeeded")
	}

	// downgrade protection
	oldBin := writeBinary(t, dir, "old", "binary v0.5")
	om, osig2, _ := Sign(oldBin, "0.5.0", runtime.GOOS, runtime.GOARCH, priv)
	mm, err := Verify(oldBin, om, osig2, pub)
	if err != nil {
		t.Fatal(err)
	}
	if err = Apply(oldBin, mm, "1.0.0", target, false); err == nil {
		t.Error("downgrade installed without --allow-downgrade")
	}
	if err = Apply(oldBin, mm, "1.0.0", target, true); err != nil {
		t.Errorf("explicit downgrade: %v", err)
	}
	if compare("1.10.0", "1.9.0") <= 0 || compare("v2.0.0", "2.0.0") != 0 {
		t.Error("version comparison")
	}
}

// C-15: manifests are bound to a product, a channel and a time limit, and a release build trusts only its own key.
func TestManifestBindingAndTrustAnchor(t *testing.T) {
	dir := t.TempDir()
	pub, priv, _ := GenerateKey()
	bin := writeBinary(t, dir, "bin", "release binary")
	sign := func(opts SignOptions) ([]byte, []byte) {
		m, s, err := SignWith(bin, "1.2.3", runtime.GOOS, runtime.GOARCH, priv, opts)
		if err != nil {
			t.Fatal(err)
		}
		return m, s
	}
	m, s := sign(SignOptions{})
	got, err := Verify(bin, m, s, pub)
	if err != nil || !got.Bound() || got.Product != "nativesso" || got.Channel != "stable" || got.ExpiresAt == "" {
		t.Fatalf("a freshly signed manifest: %+v %v", got, err)
	}
	// another channel
	m, s = sign(SignOptions{Channel: "beta"})
	if _, err = Verify(bin, m, s, pub); err == nil || !strings.Contains(err.Error(), "channel") {
		t.Errorf("a beta manifest was accepted by a stable build: %v", err)
	}
	// expired
	m, s = sign(SignOptions{Valid: time.Hour, Now: time.Now().Add(-48 * time.Hour)})
	if _, err = Verify(bin, m, s, pub); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("an expired manifest was accepted: %v", err)
	}
	// another product, signed with the same key
	var foreign Manifest
	m, _ = sign(SignOptions{})
	json.Unmarshal(m, &foreign)
	foreign.Product = "something-else"
	fm, _ := json.Marshal(foreign)
	privKey, _ := decodeKey(priv, ed25519.PrivateKeySize)
	fs := []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(privKey, fm)))
	if _, err = Verify(bin, fm, fs, pub); err == nil || !strings.Contains(err.Error(), "not \"nativesso\"") {
		t.Errorf("another product's manifest was accepted: %v", err)
	}
	// a manifest from before binding is accepted by Verify but reports that it is unbound
	legacy := Manifest{Version: "1.2.3", OS: runtime.GOOS, Arch: runtime.GOARCH, SHA256: got.SHA256, Size: got.Size}
	lm, _ := json.Marshal(legacy)
	ls := []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(privKey, lm)))
	if lg, err := Verify(bin, lm, ls, pub); err != nil || lg.Bound() {
		t.Errorf("a legacy manifest: %+v %v", lg, err)
	}

	// the trust anchor
	old := TrustedKeyFingerprint
	t.Cleanup(func() { TrustedKeyFingerprint = old })
	TrustedKeyFingerprint = ""
	if anchored, err := CheckTrustAnchor(pub); anchored || err != nil {
		t.Errorf("a build without a fingerprint: %v %v", anchored, err)
	}
	fingerprint, _ := Fingerprint(pub)
	TrustedKeyFingerprint = strings.ToUpper(fingerprint)
	if anchored, err := CheckTrustAnchor(pub); !anchored || err != nil {
		t.Errorf("the built-in key was refused: %v %v", anchored, err)
	}
	otherPub, _, _ := GenerateKey()
	if _, err := CheckTrustAnchor(otherPub); err == nil {
		t.Error("another key was accepted by a build with a fingerprint")
	}
}
