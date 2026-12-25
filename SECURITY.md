# Security policy

This early milestone must not be used for production SSO. Its OIDC provider is
disabled by default and must be explicitly enabled with
`NATIVESSO_OIDC_ENABLED=true`. Authorization code, S256 PKCE, consent, refresh
rotation, UserInfo, discovery, JWKS and signing (RS256 by default; ECDSA and Ed25519 selectable) are implemented, but the
provider has not passed the OpenID conformance suite or an independent security
review.

The LDAP role refuses a non-loopback plaintext listener and requires StartTLS or
LDAPS with a certificate and key. RADIUS PAP depends on the shared secret and network controls;
use a long independent secret, restrict the client CIDR, and protect the network
path. RADIUS EAP and MS-CHAPv2 are not implemented.

Passkeys require user verification and validate the WebAuthn origin, relying
party ID, challenge, credential ownership, signature and signature counter.
Configure the final HTTPS issuer before enrollment. This implementation has not
yet completed cross-browser interoperability testing or an independent security
review.

Do not report security defects in a public issue. Report them privately to the
maintainers: on the Gitea host, open an issue marked confidential (or message a
repository owner directly); on GitHub, use a private security advisory.

## Supply chain

Release binaries are built from the tagged tree with pinned actions and checked
with `govulncheck`. Every release ships `.sha256` files and, when the release key
is configured, signed update manifests that `nativesso update apply` verifies
against the release key fingerprint built into the binary. Sigstore
build-provenance attestations are produced only when the release runs on GitHub;
a Gitea release has none, so verify the checksums and the signed manifests
instead. Dependabot runs on GitHub only; on Gitea, run `go list -m -u all` and
`govulncheck ./...` regularly (or add Renovate).
