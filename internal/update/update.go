// Package update verifies and installs release binaries without network
// access: a bundle is a binary, a manifest naming its version, platform and
// SHA-256, and an Ed25519 signature over the manifest.
package update

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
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
	"time"
)

// Product is what every manifest names, so a bundle signed for another product with the same key is not accepted.
const Product = "nativesso"

// TrustedKeyFingerprint and Channel are set at build time (-ldflags "-X nativesso/internal/update.TrustedKeyFingerprint=..."):
// the SHA-256 (hex) of the release public key this build trusts, and the release channel it follows. With a fingerprint
// built in, an update is verified only against that key, whatever --pubkey or NATIVESSO_UPDATE_PUBKEY_FILE names. A build
// without one (development) trusts the key it is given and says so.
var (
	TrustedKeyFingerprint = ""
	Channel               = "stable"
)

// Manifest describes one release binary. Product, Channel and ExpiresAt bind it to this product, to a release channel
// and to a time limit; manifests signed before they existed have none of them (see Bound).
type Manifest struct {
	Product   string `json:"product,omitempty"`
	Channel   string `json:"channel,omitempty"`
	Version   string `json:"version"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

// Bound reports whether the manifest names a product, a channel and an expiry. A manifest without them could be a copy
// of an old one (or one for another channel) that is still correctly signed.
func (m Manifest) Bound() bool { return m.Product != "" && m.Channel != "" && m.ExpiresAt != "" }

// Fingerprint returns the SHA-256 (hex) of a public key, for comparing with TrustedKeyFingerprint or out of band.
func Fingerprint(publicKey string) (string, error) {
	pub, err := decodeKey(publicKey, ed25519.PublicKeySize)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:]), nil
}

// CheckTrustAnchor refuses a public key that is not the one built into this binary. It reports anchored=false (and no
// error) for a build without a fingerprint.
func CheckTrustAnchor(publicKey string) (anchored bool, err error) {
	if TrustedKeyFingerprint == "" {
		return false, nil
	}
	got, err := Fingerprint(publicKey)
	if err != nil {
		return true, err
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(strings.ToLower(strings.TrimSpace(TrustedKeyFingerprint)))) != 1 {
		return true, fmt.Errorf("this public key (%s) is not the release key built into this binary", got)
	}
	return true, nil
}

// GenerateKey returns a new signing key pair, both base64 encoded.
func GenerateKey() (public, private string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(pub), base64.StdEncoding.EncodeToString(priv), nil
}

func decodeKey(encoded string, size int) ([]byte, error) {
	encoded = strings.TrimSpace(encoded)
	if block, _ := pem.Decode([]byte(encoded)); block != nil {
		encoded = string(block.Bytes)
		if len(block.Bytes) == size {
			return block.Bytes, nil
		}
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw) != size {
		return nil, fmt.Errorf("key must be %d bytes, base64 encoded", size)
	}
	return raw, nil
}

// SignOptions bind a manifest to a channel and a lifetime.
type SignOptions struct {
	Channel string        // default "stable"
	Valid   time.Duration // how long the manifest may be applied; default 90 days
	Now     time.Time     // for tests
}

// Sign creates the manifest and signature for a binary, bound to the stable channel for 90 days.
func Sign(binaryPath, version, goos, goarch, privateKey string) (manifest, signature []byte, err error) {
	return SignWith(binaryPath, version, goos, goarch, privateKey, SignOptions{})
}

// SignWith is Sign with an explicit channel and lifetime.
func SignWith(binaryPath, version, goos, goarch, privateKey string, opts SignOptions) (manifest, signature []byte, err error) {
	if opts.Channel == "" {
		opts.Channel = "stable"
	}
	if opts.Valid == 0 {
		opts.Valid = 90 * 24 * time.Hour
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	priv, err := decodeKey(privateKey, ed25519.PrivateKeySize)
	if err != nil {
		return nil, nil, fmt.Errorf("private key: %w", err)
	}
	f, err := os.Open(binaryPath)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	h := sha256.New()
	size, err := io.Copy(h, f)
	if err != nil {
		return nil, nil, err
	}
	if !versionPattern.MatchString(version) {
		return nil, nil, fmt.Errorf("version must look like 1.2.3")
	}
	manifest, err = json.MarshalIndent(Manifest{Product: Product, Channel: opts.Channel, Version: version, OS: goos, Arch: goarch, SHA256: hex.EncodeToString(h.Sum(nil)), Size: size, ExpiresAt: opts.Now.UTC().Add(opts.Valid).Format(time.RFC3339)}, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	return manifest, []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, manifest))), nil
}

var versionPattern = regexp.MustCompile(`^v?(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)

// compare returns -1, 0 or 1 for two versions of the form [v]X.Y.Z.
func compare(a, b string) int {
	parse := func(v string) [3]int {
		var out [3]int
		for i, part := range strings.Split(strings.TrimPrefix(v, "v"), ".") {
			if i < 3 {
				out[i], _ = strconv.Atoi(part)
			}
		}
		return out
	}
	x, y := parse(a), parse(b)
	for i := 0; i < 3; i++ {
		if x[i] != y[i] {
			if x[i] < y[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// Verify checks the manifest signature, the platform and the binary's digest,
// and returns the manifest. Nothing is installed.
func Verify(binaryPath string, manifestBytes, signature []byte, publicKey string) (Manifest, error) {
	pub, err := decodeKey(publicKey, ed25519.PublicKeySize)
	if err != nil {
		return Manifest{}, fmt.Errorf("public key: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(signature)))
	if err != nil || !ed25519.Verify(pub, manifestBytes, sig) {
		return Manifest{}, fmt.Errorf("the manifest signature is not valid for this public key")
	}
	var m Manifest
	if err = json.Unmarshal(manifestBytes, &m); err != nil {
		return Manifest{}, fmt.Errorf("invalid manifest: %w", err)
	}
	if !versionPattern.MatchString(m.Version) || m.Size <= 0 {
		return Manifest{}, fmt.Errorf("invalid release version or size")
	}
	if m.Product != "" && m.Product != Product {
		return Manifest{}, fmt.Errorf("the manifest is for %q, not %q", m.Product, Product)
	}
	if m.Channel != "" && m.Channel != Channel {
		return Manifest{}, fmt.Errorf("the manifest is for the %q channel; this build follows %q", m.Channel, Channel)
	}
	if m.ExpiresAt != "" {
		expires, perr := time.Parse(time.RFC3339, m.ExpiresAt)
		if perr != nil {
			return Manifest{}, fmt.Errorf("invalid manifest expiry")
		}
		if time.Now().After(expires) {
			return Manifest{}, fmt.Errorf("the manifest expired on %s: ask for a newly signed one", m.ExpiresAt)
		}
	}
	if m.OS != runtime.GOOS || m.Arch != runtime.GOARCH {
		return Manifest{}, fmt.Errorf("the bundle is for %s/%s, this machine is %s/%s", m.OS, m.Arch, runtime.GOOS, runtime.GOARCH)
	}
	f, err := os.Open(binaryPath)
	if err != nil {
		return Manifest{}, err
	}
	defer f.Close()
	h := sha256.New()
	size, err := io.Copy(h, f)
	if err != nil {
		return Manifest{}, err
	}
	if size != m.Size || hex.EncodeToString(h.Sum(nil)) != m.SHA256 {
		return Manifest{}, fmt.Errorf("the binary does not match the signed manifest (corrupted or tampered)")
	}
	return m, nil
}

// Apply installs a verified binary at target. The current binary is kept as
// target+".previous" for Rollback, and the swap is an atomic rename. Downgrades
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
	if !versionPattern.MatchString(m.Version) || m.Size <= 0 {
		return fmt.Errorf("invalid release version or size")
	}
	dir, err := os.Open(filepath.Dir(target))
	if err != nil {
		return err
	}
	defer dir.Close()
	if err = lockExclusive(dir); err != nil {
		return fmt.Errorf("update lock: %w", err)
	}
	tmp, err := stage(binaryPath, dir.Name(), &m)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if info, e := os.Lstat(target); e == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("target must be a regular file")
		}
		if binaryPath != target+".previous" {
			previous, e := stage(target, dir.Name(), nil)
			if e != nil {
				return e
			}
			defer os.Remove(previous)
			if e = os.Rename(previous, target+".previous"); e != nil {
				return e
			}
			if e = dir.Sync(); e != nil {
				return e
			}
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	if err = os.Rename(tmp, target); err != nil {
		return err
	}
	return dir.Sync()
}

// Rollback requires the previous release's original signed metadata.
//
// pub is the public key the caller already checked against the trust anchor (so the key file is read once). Unless
// allowUnbound is set, the manifest must name its product, channel and expiry (see Bound), as for an update.
func Rollback(target, pub string, allowUnbound bool) error {
	prev := target + ".previous"
	manifest, err := os.ReadFile(prev + ".manifest.json")
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(prev + ".manifest.sig")
	if err != nil {
		return err
	}
	m, err := Verify(prev, manifest, sig, pub)
	if err != nil {
		return err
	}
	if !m.Bound() && !allowUnbound {
		return fmt.Errorf("the previous release's manifest names no product, channel and expiry, so it could be an old one that is still correctly signed (pass --allow-unbound-manifest to accept it)")
	}
	return Apply(prev, m, "", target, true)
}

func stage(source, dir string, m *Manifest) (string, error) {
	src, err := os.Open(source)
	if err != nil {
		return "", err
	}
	defer src.Close()
	dst, err := os.CreateTemp(dir, ".nativesso-update-*")
	if err != nil {
		return "", err
	}
	keep := false
	defer func() {
		if !keep {
			dst.Close()
			os.Remove(dst.Name())
		}
	}()
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, hash), src)
	if err != nil {
		return "", err
	}
	if m != nil && (m.Size != n || m.SHA256 != hex.EncodeToString(hash.Sum(nil))) {
		return "", fmt.Errorf("staged bytes differ from the signed release")
	}
	if err = dst.Chmod(0755); err != nil {
		return "", err
	}
	if err = dst.Sync(); err != nil {
		return "", err
	}
	if err = dst.Close(); err != nil {
		return "", err
	}
	keep = true
	return dst.Name(), nil
}
