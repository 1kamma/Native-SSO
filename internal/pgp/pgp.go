// Package pgp generates, parses and serializes OpenPGP keys for the key server. It wraps the
// ProtonMail fork of golang.org/x/crypto/openpgp, which, unlike the frozen upstream package,
// supports the modern algorithms (EdDSA, X25519, Ed448, the Brainpool curves).
package pgp

import (
	"bytes"
	"crypto"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// Algorithm is a selectable key type: the algorithm of the primary (certifying and signing) key. A matching
// encryption subkey is generated with it.
type Algorithm struct {
	ID, Label, Note string
	config          func() *packet.Config
}

func cfg(algo packet.PublicKeyAlgorithm, curve packet.Curve, bits int, v6 bool) func() *packet.Config {
	return func() *packet.Config {
		return &packet.Config{DefaultHash: crypto.SHA512, Algorithm: algo, Curve: curve, RSABits: bits, V6Keys: v6, DefaultCipher: packet.CipherAES256,
			RejectCurves: map[packet.Curve]bool{}}
	}
}

// Algorithms lists every key type that can be generated, most recommended first.
func Algorithms() []Algorithm {
	return []Algorithm{
		{"ed25519", "Ed25519 + X25519 (RFC 9580, version 6 key)", "Modern default. Needs GnuPG 2.5 or Sequoia/OpenPGP.js; older GnuPG cannot read it.", cfg(packet.PubKeyAlgoEd25519, "", 0, true)},
		{"ed25519-legacy", "EdDSA Ed25519 + ECDH Curve25519 (version 4 key)", "The GnuPG 2.1+ default; widely compatible.", cfg(packet.PubKeyAlgoEdDSA, packet.Curve25519, 0, false)},
		{"ed448", "Ed448 + X448 (RFC 9580, version 6 key)", "Higher security level; limited client support.", cfg(packet.PubKeyAlgoEd448, "", 0, true)},
		{"rsa4096", "RSA 4096", "Most compatible; slow to generate.", cfg(packet.PubKeyAlgoRSA, "", 4096, false)},
		{"rsa3072", "RSA 3072", "", cfg(packet.PubKeyAlgoRSA, "", 3072, false)},
		{"rsa2048", "RSA 2048", "Minimum acceptable today.", cfg(packet.PubKeyAlgoRSA, "", 2048, false)},
		{"nistp256", "ECDSA + ECDH NIST P-256", "", cfg(packet.PubKeyAlgoECDSA, packet.CurveNistP256, 0, false)},
		{"nistp384", "ECDSA + ECDH NIST P-384", "", cfg(packet.PubKeyAlgoECDSA, packet.CurveNistP384, 0, false)},
		{"nistp521", "ECDSA + ECDH NIST P-521", "", cfg(packet.PubKeyAlgoECDSA, packet.CurveNistP521, 0, false)},
		{"brainpoolp256", "ECDSA + ECDH Brainpool P-256", "", cfg(packet.PubKeyAlgoECDSA, packet.CurveBrainpoolP256, 0, false)},
		{"brainpoolp384", "ECDSA + ECDH Brainpool P-384", "", cfg(packet.PubKeyAlgoECDSA, packet.CurveBrainpoolP384, 0, false)},
		{"brainpoolp512", "ECDSA + ECDH Brainpool P-512", "", cfg(packet.PubKeyAlgoECDSA, packet.CurveBrainpoolP512, 0, false)},
		{"secp256k1", "ECDSA + ECDH secp256k1", "Rarely supported; many clients reject it.", cfg(packet.PubKeyAlgoECDSA, packet.CurveSecP256k1, 0, false)},
	}
}

// GenerateParams describes a key to create.
type GenerateParams struct {
	Algorithm     string
	Name, Comment string
	Emails        []string // the first is the primary identity; every email adds an identity
	ValidDays     int      // 0 = never expires
	Passphrase    string   // protects the exported private key when not empty
}

// Generated is a fresh key pair.
type Generated struct {
	Info                            KeyInfo
	Public, Private, RevocationCert string // armored
}

// Info describes one certificate (a primary key with its identities and subkeys).
type KeyInfo struct {
	Fingerprint, KeyID, Algo string
	Bits                     int
	UIDs                     []string
	Created                  time.Time
	Expires                  *time.Time
	Revoked                  bool
	Subkeys                  int
	Signatures               int    // self and third-party signatures, used to tell a richer copy from a stripped one
	Armor                    string // public key block
}

func find(id string) (Algorithm, error) {
	for _, a := range Algorithms() {
		if a.ID == id {
			return a, nil
		}
	}
	return Algorithm{}, fmt.Errorf("unknown key algorithm %q", id)
}

// Generate creates a key pair. Nothing is stored: the caller hands the private key to its owner once.
func Generate(p GenerateParams) (*Generated, error) {
	algo, err := find(p.Algorithm)
	if err != nil {
		return nil, err
	}
	name, comment := strings.TrimSpace(p.Name), strings.TrimSpace(p.Comment)
	var emails []string
	for _, e := range p.Emails {
		if e = strings.TrimSpace(e); e != "" {
			emails = append(emails, e)
		}
	}
	if name == "" && len(emails) == 0 {
		return nil, fmt.Errorf("give a name or an email address")
	}
	if p.ValidDays < 0 || p.ValidDays > 36500 {
		return nil, fmt.Errorf("validity must be 0 (never) to 36500 days")
	}
	for _, s := range append([]string{name, comment}, emails...) {
		if strings.ContainsAny(s, "()<>\x00\r\n") {
			return nil, fmt.Errorf("name, comment and email must not contain ()<> or line breaks")
		}
	}
	config := algo.config()
	if p.ValidDays > 0 {
		config.KeyLifetimeSecs = uint32(p.ValidDays) * 86400
	}
	first := ""
	if len(emails) > 0 {
		first = emails[0]
	}
	entity, err := openpgp.NewEntity(name, comment, first, config)
	if err != nil {
		return nil, fmt.Errorf("generating %s key: %w", algo.ID, err)
	}
	for _, e := range emails {
		if e != first {
			if err = entity.AddUserId(name, comment, e, config); err != nil {
				return nil, err
			}
		}
	}
	out := &Generated{}
	if out.Public, err = armorPublic(entity); err != nil {
		return nil, err
	}
	// A revocation certificate is the key with a revocation signature; made before the passphrase is applied.
	revoke, _ := openpgp.ReadArmoredKeyRing(strings.NewReader(out.Public))
	if len(revoke) == 1 {
		revoke[0].PrivateKey = entity.PrivateKey
		if err = entity.RevokeKey(packet.NoReason, "Key revocation certificate generated with the key", config); err == nil {
			out.RevocationCert, _ = armorPublic(entity)
		}
		entity.Revocations = nil
	}
	if p.Passphrase != "" {
		if err = entity.EncryptPrivateKeys([]byte(p.Passphrase), config); err != nil {
			return nil, err
		}
	}
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, openpgp.PrivateKeyType, map[string]string{"Comment": "Keep this secret"})
	if err != nil {
		return nil, err
	}
	if err = entity.SerializePrivateWithoutSigning(w, config); err != nil {
		return nil, err
	}
	if err = w.Close(); err != nil {
		return nil, err
	}
	out.Private = buf.String()
	infos, err := Parse(out.Public)
	if err != nil || len(infos) != 1 {
		return nil, fmt.Errorf("generated key could not be read back: %v", err)
	}
	out.Info = infos[0]
	return out, nil
}

func armorPublic(e *openpgp.Entity) (string, error) {
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, openpgp.PublicKeyType, nil)
	if err != nil {
		return "", err
	}
	if err = e.Serialize(w); err != nil {
		return "", err
	}
	if err = w.Close(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// MaxArmoredSize bounds what Parse accepts.
const MaxArmoredSize = 1 << 20

// Parse reads armored (or binary) public keys. Only identities with a valid self-signature are kept, and
// private key material is refused, so a private key pasted by mistake is never stored.
func Parse(text string) ([]KeyInfo, error) {
	if len(text) > MaxArmoredSize {
		return nil, fmt.Errorf("key data is larger than %d bytes", MaxArmoredSize)
	}
	if strings.Contains(text, "PRIVATE KEY BLOCK") {
		return nil, fmt.Errorf("this is a private key; never upload private keys. Paste the PUBLIC KEY BLOCK")
	}
	var ring openpgp.EntityList
	var err error
	if strings.Contains(text, "-----BEGIN PGP") {
		ring, err = openpgp.ReadArmoredKeyRing(strings.NewReader(text))
	} else {
		ring, err = openpgp.ReadKeyRing(strings.NewReader(text))
	}
	if err != nil {
		return nil, fmt.Errorf("not a valid OpenPGP public key: %w", err)
	}
	if len(ring) == 0 {
		return nil, fmt.Errorf("no key found")
	}
	out := make([]KeyInfo, 0, len(ring))
	for _, e := range ring {
		if e.PrivateKey != nil && !e.PrivateKey.Dummy() && e.PrivateKey.PrivateKey != nil {
			return nil, fmt.Errorf("this contains a private key; never upload private keys")
		}
		info, err := describe(e)
		if err != nil {
			return nil, err
		}
		out = append(out, info)
	}
	return out, nil
}

// stripThirdParty drops certifications made by other keys. They cannot be verified here (the certifier's key is not
// at hand), and an attacker can attach thousands of them to someone else's key to bloat it (the SKS flooding attack).
// Self-signatures, subkey bindings and the key's own revocations are kept.
func stripThirdParty(e *openpgp.Entity) {
	own := func(sig *packet.Signature) bool {
		if sig == nil {
			return false
		}
		if sig.IssuerKeyId != nil {
			return *sig.IssuerKeyId == e.PrimaryKey.KeyId
		}
		return len(sig.IssuerFingerprint) > 0 && bytes.Equal(sig.IssuerFingerprint, e.PrimaryKey.Fingerprint)
	}
	keep := func(sigs []*packet.Signature) []*packet.Signature {
		var out []*packet.Signature
		for _, sig := range sigs {
			if own(sig) {
				out = append(out, sig)
			}
		}
		return out
	}
	for _, id := range e.Identities {
		id.Signatures = keep(id.Signatures)
	}
	e.Signatures = keep(e.Signatures)
	e.Revocations = keep(e.Revocations)
}

func describe(e *openpgp.Entity) (KeyInfo, error) {
	stripThirdParty(e)
	pk := e.PrimaryKey
	info := KeyInfo{Fingerprint: strings.ToUpper(fmt.Sprintf("%x", pk.Fingerprint)), KeyID: pk.KeyIdString(), Created: pk.CreationTime, Revoked: e.Revoked(time.Now()), Subkeys: len(e.Subkeys), Algo: algoName(pk)}
	if bits, err := pk.BitLength(); err == nil {
		info.Bits = int(bits)
	}
	// For elliptic curves the packet length includes the point encoding; report the curve's size instead.
	if c, err := pk.Curve(); err == nil {
		if size, ok := map[packet.Curve]int{packet.Curve25519: 256, packet.CurveNistP256: 256, packet.CurveNistP384: 384, packet.CurveNistP521: 521,
			packet.CurveSecP256k1: 256, packet.CurveBrainpoolP256: 256, packet.CurveBrainpoolP384: 384, packet.CurveBrainpoolP512: 512}[c]; ok {
			info.Bits = size
		}
	}
	names := make([]string, 0, len(e.Identities))
	for name, id := range e.Identities {
		names = append(names, name)
		info.Signatures += len(id.Signatures)
	}
	for i := 1; i < len(names); i++ {
		for j := i; j > 0 && names[j] < names[j-1]; j-- {
			names[j], names[j-1] = names[j-1], names[j]
		}
	}
	info.UIDs = names
	info.Signatures += len(e.Signatures) + len(e.Revocations)
	for _, s := range e.Subkeys {
		info.Signatures += 1 + len(s.Revocations)
	}
	lifetime := func(sig *packet.Signature) bool {
		if sig == nil || sig.KeyLifetimeSecs == nil || *sig.KeyLifetimeSecs == 0 {
			return false
		}
		t := pk.CreationTime.Add(time.Duration(*sig.KeyLifetimeSecs) * time.Second)
		info.Expires = &t
		return true
	}
	// Version 6 keys carry the lifetime in a direct-key signature, version 4 keys in the primary identity's.
	if !lifetime(e.SelfSignature) {
		if id := e.PrimaryIdentity(); id != nil {
			lifetime(id.SelfSignature)
		}
	}
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, openpgp.PublicKeyType, nil)
	if err != nil {
		return info, err
	}
	if err = e.Serialize(w); err != nil {
		return info, err
	}
	if err = w.Close(); err != nil {
		return info, err
	}
	info.Armor = buf.String()
	return info, nil
}

func algoName(pk *packet.PublicKey) string {
	switch pk.PubKeyAlgo {
	case packet.PubKeyAlgoRSA, packet.PubKeyAlgoRSAEncryptOnly, packet.PubKeyAlgoRSASignOnly:
		return "RSA"
	case packet.PubKeyAlgoDSA:
		return "DSA"
	case packet.PubKeyAlgoElGamal:
		return "ElGamal"
	case packet.PubKeyAlgoEd25519:
		return "Ed25519"
	case packet.PubKeyAlgoEd448:
		return "Ed448"
	case packet.PubKeyAlgoX25519:
		return "X25519"
	case packet.PubKeyAlgoX448:
		return "X448"
	}
	name := map[packet.PublicKeyAlgorithm]string{packet.PubKeyAlgoECDSA: "ECDSA", packet.PubKeyAlgoEdDSA: "EdDSA", packet.PubKeyAlgoECDH: "ECDH"}[pk.PubKeyAlgo]
	if name == "" {
		name = fmt.Sprintf("algorithm %d", pk.PubKeyAlgo)
	}
	if c, err := pk.Curve(); err == nil && c != "" {
		name += " " + string(c)
	}
	return name
}

// WriteArmor re-armors keys for download.
func WriteArmor(w io.Writer, keys ...KeyInfo) error {
	for _, k := range keys {
		if _, err := io.WriteString(w, k.Armor); err != nil {
			return err
		}
	}
	return nil
}
