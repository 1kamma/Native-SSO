// Package update verifies and installs release binaries without network
// access: a bundle is a binary, a manifest naming its version, platform and
// SHA-256, and an Ed25519 signature over the manifest.
package update

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

// Manifest describes one release binary.
type Manifest struct {
	Version string `json:"version"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
}

// GenerateKey returns a new signing key pair, both base64 encoded.
func GenerateKey() (public, private string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil { return "", "", err }
	return base64.StdEncoding.EncodeToString(pub), base64.StdEncoding.EncodeToString(priv), nil
}

func decodeKey(encoded string, size int) ([]byte, error) {
	encoded = strings.TrimSpace(encoded)
	if block, _ := pem.Decode([]byte(encoded)); block != nil { encoded = string(block.Bytes); if len(block.Bytes) == size { return block.Bytes, nil } }
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw) != size { return nil, fmt.Errorf("key must be %d bytes, base64 encoded", size) }
	return raw, nil
}

// Sign creates the manifest and signature for a binary.
func Sign(binaryPath, version, goos, goarch, privateKey string) (manifest, signature []byte, err error) {
	priv, err := decodeKey(privateKey, ed25519.PrivateKeySize)
	if err != nil { return nil, nil, fmt.Errorf("private key: %w", err) }
	f, err := os.Open(binaryPath)
	if err != nil { return nil, nil, err }
	defer f.Close()
	h := sha256.New()
	size, err := io.Copy(h, f)
	if err != nil { return nil, nil, err }
	if !versionPattern.MatchString(version) { return nil, nil, fmt.Errorf("version must look like 1.2.3") }
	manifest, err = json.MarshalIndent(Manifest{Version: version, OS: goos, Arch: goarch, SHA256: hex.EncodeToString(h.Sum(nil)), Size: size}, "", "  ")
	if err != nil { return nil, nil, err }
	return manifest, []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, manifest))), nil
}

var versionPattern = regexp.MustCompile(`^v?\d+\.\d+\.\d+$`)

// compare returns -1, 0 or 1 for two versions of the form [v]X.Y.Z.
func compare(a, b string) int {
	parse := func(v string) [3]int {
		var out [3]int
		for i, part := range strings.Split(strings.TrimPrefix(v, "v"), ".") { if i < 3 { out[i], _ = strconv.Atoi(part) } }
		return out
	}
	x, y := parse(a), parse(b)
	for i := 0; i < 3; i++ { if x[i] != y[i] { if x[i] < y[i] { return -1 }; return 1 } }
	return 0
}

// Verify checks the manifest signature, the platform and the binary's digest,
// and returns the manifest. Nothing is installed.
func Verify(binaryPath string, manifestBytes, signature []byte, publicKey string) (Manifest, error) {
	pub, err := decodeKey(publicKey, ed25519.PublicKeySize)
	if err != nil { return Manifest{}, fmt.Errorf("public key: %w", err) }
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(signature)))
	if err != nil || !ed25519.Verify(pub, manifestBytes, sig) { return Manifest{}, fmt.Errorf("the manifest signature is not valid for this public key") }
	var m Manifest
	if err = json.Unmarshal(manifestBytes, &m); err != nil { return Manifest{}, fmt.Errorf("invalid manifest: %w", err) }
	if m.OS != runtime.GOOS || m.Arch != runtime.GOARCH { return Manifest{}, fmt.Errorf("the bundle is for %s/%s, this machine is %s/%s", m.OS, m.Arch, runtime.GOOS, runtime.GOARCH) }
	f, err := os.Open(binaryPath)
	if err != nil { return Manifest{}, err }
	defer f.Close()
	h := sha256.New()
	size, err := io.Copy(h, f)
	if err != nil { return Manifest{}, err }
	if size != m.Size || hex.EncodeToString(h.Sum(nil)) != m.SHA256 { return Manifest{}, fmt.Errorf("the binary does not match the signed manifest (corrupted or tampered)") }
	return m, nil
}

// Apply installs a verified binary at target. The binary is copied once into a
// private temporary file in the target's directory while its digest is
// computed, and only that copy (not the path that was verified earlier) is
// checked against the signed manifest and installed, so the file cannot be
// swapped between verification and installation. The current binary is kept as
// target+".previous" (with its digest in target+".previous.sha256") for Rollback.
// Downgrades, and any install over a build whose version cannot be compared,
// need allowDowngrade. The caller must restart the services afterwards.
func Apply(binaryPath string, m Manifest, currentVersion, target string, allowDowngrade bool) error {
	if !allowDowngrade {
		if currentVersion != "" && !versionPattern.MatchString(currentVersion) {
			return fmt.Errorf("the running build %q has no comparable version, so a downgrade cannot be ruled out; use --allow-downgrade to install anyway", currentVersion)
		}
		if currentVersion != "" && compare(m.Version, currentVersion) < 0 {
			return fmt.Errorf("%s is older than the running %s; use --allow-downgrade to install it anyway", m.Version, currentVersion)
		}
	}
	src, err := os.Open(binaryPath)
	if err != nil { return err }
	defer src.Close()
	dst, err := os.CreateTemp(filepath.Dir(target), ".nativesso-update-*")
	if err != nil { return err }
	tmp := dst.Name()
	h := sha256.New()
	size, err := io.Copy(io.MultiWriter(dst, h), src)
	if err == nil && (size != m.Size || hex.EncodeToString(h.Sum(nil)) != m.SHA256) { err = fmt.Errorf("the binary does not match the signed manifest (changed after verification)") }
	if err == nil { err = dst.Chmod(0o755) }
	if err == nil { err = dst.Sync() }
	if cerr := dst.Close(); err == nil { err = cerr }
	if err != nil { os.Remove(tmp); return err }
	if _, statErr := os.Stat(target); statErr == nil {
		if err = keepPrevious(target); err != nil { os.Remove(tmp); return fmt.Errorf("could not keep the previous binary: %w", err) }
	}
	if err = os.Rename(tmp, target); err != nil { os.Remove(tmp); return err }
	return nil
}

// keepPrevious saves the current binary beside target and records its digest.
func keepPrevious(target string) error {
	digest, err := copyFile(target, target+".previous")
	if err != nil { return err }
	return writeFileAtomic(target+".previous.sha256", []byte(digest+"\n"), 0o644)
}

// Rollback restores the binary saved by the last Apply, after checking it still
// has the digest recorded then.
func Rollback(target string) error {
	prev := target + ".previous"
	if _, err := os.Stat(prev); err != nil { return fmt.Errorf("there is no previous binary at %s", prev) }
	want, err := os.ReadFile(prev + ".sha256")
	if err != nil { return fmt.Errorf("the previous binary has no recorded digest, so it cannot be trusted: %w", err) }
	tmp := target + ".rollback.tmp"
	_ = os.Remove(tmp)
	digest, err := copyFile(prev, tmp)
	if err != nil { return err }
	if digest != strings.TrimSpace(string(want)) { os.Remove(tmp); return fmt.Errorf("the previous binary was modified since it was saved") }
	if err := os.Chmod(tmp, 0o755); err != nil { os.Remove(tmp); return err }
	return os.Rename(tmp, target)
}

// writeFileAtomic writes through a new file and renames it, never following a link at path.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".nativesso-tmp-*")
	if err != nil { return err }
	name := f.Name()
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil { err = cerr }
	if err == nil { err = os.Chmod(name, mode) }
	if err == nil { err = os.Rename(name, path) }
	if err != nil { os.Remove(name) }
	return err
}

// copyFile copies from to a new file at to (replacing any file or link there) and returns the SHA-256 of the data.
func copyFile(from, to string) (string, error) {
	src, err := os.Open(from)
	if err != nil { return "", err }
	defer src.Close()
	dst, err := os.CreateTemp(filepath.Dir(to), ".nativesso-copy-*")
	if err != nil { return "", err }
	name := dst.Name()
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(dst, h), src)
	if cerr := dst.Close(); err == nil { err = cerr }
	if err == nil { err = os.Chmod(name, 0o755) }
	if err == nil { err = os.Rename(name, to) }
	if err != nil { os.Remove(name); return "", err }
	return hex.EncodeToString(h.Sum(nil)), nil
}
