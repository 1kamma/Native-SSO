# Security policy

This early milestone must not be used for production SSO. Its OIDC provider is
disabled by default and must be explicitly enabled with
`NATIVESSO_OIDC_ENABLED=true`. Authorization code, S256 PKCE, consent, refresh
rotation, UserInfo, discovery, JWKS and RS256 signing are implemented, but the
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

Do not report security defects in a public issue. Configure a private security
advisory in the destination GitHub repository before accepting deployments.
