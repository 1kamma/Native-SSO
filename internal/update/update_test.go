package update

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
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

	pubFile := writeBinary(t, dir, "public", pub)
	if Rollback(target, pubFile) == nil {
		t.Fatal("unsigned rollback")
	}
	prev := target + ".previous"
	pm, ps, err := Sign(prev, "1.0.0", runtime.GOOS, runtime.GOARCH, priv)
	if err != nil {
		t.Fatal(err)
	}
	writeBinary(t, dir, "nativesso.previous.manifest.json", string(pm))
	writeBinary(t, dir, "nativesso.previous.manifest.sig", string(ps))
	if err = Rollback(target, pubFile); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(target); string(got) != "binary v1" {
		t.Errorf("rollback restored %q", got)
	}
	if err = Rollback(filepath.Join(dir, "never-installed"), pubFile); err == nil {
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
