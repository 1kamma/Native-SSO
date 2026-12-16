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

// Apply installs a verified binary at target. The current binary is kept as
// target+".previous" for Rollback, and the swap is an atomic rename. Downgrades
// need allowDowngrade. The caller must restart the services afterwards.
func Apply(binaryPath string, m Manifest, currentVersion, target string, allowDowngrade bool) error {
	if currentVersion != "" && versionPattern.MatchString(currentVersion) && compare(m.Version, currentVersion) < 0 && !allowDowngrade {
		return fmt.Errorf("%s is older than the running %s; use --allow-downgrade to install it anyway", m.Version, currentVersion)
	}
	src, err := os.Open(binaryPath)
	if err != nil { return err }
	defer src.Close()
	tmp := filepath.Join(filepath.Dir(target), ".nativesso-update.tmp")
	dst, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil { return err }
	if _, err = io.Copy(dst, src); err != nil { dst.Close(); os.Remove(tmp); return err }
	if err = dst.Sync(); err != nil { dst.Close(); os.Remove(tmp); return err }
	if err = dst.Close(); err != nil { os.Remove(tmp); return err }
	if _, statErr := os.Stat(target); statErr == nil {
		if err = copyFile(target, target+".previous"); err != nil { os.Remove(tmp); return fmt.Errorf("could not keep the previous binary: %w", err) }
	}
	if err = os.Rename(tmp, target); err != nil { os.Remove(tmp); return err }
	return nil
}

// Rollback restores the binary saved by the last Apply.
func Rollback(target string) error {
	prev := target + ".previous"
	if _, err := os.Stat(prev); err != nil { return fmt.Errorf("there is no previous binary at %s", prev) }
	tmp := target + ".rollback.tmp"
	if err := copyFile(prev, tmp); err != nil { return err }
	if err := os.Chmod(tmp, 0o755); err != nil { os.Remove(tmp); return err }
	return os.Rename(tmp, target)
}

func copyFile(from, to string) error {
	src, err := os.Open(from)
	if err != nil { return err }
	defer src.Close()
	dst, err := os.OpenFile(to, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil { return err }
	if _, err = io.Copy(dst, src); err != nil { dst.Close(); return err }
	return dst.Close()
}
