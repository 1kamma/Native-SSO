# Security policy

This early milestone must not be used for production SSO. Its OIDC provider is
disabled by default and must be explicitly enabled with
`NATIVESSO_OIDC_ENABLED=true`. Authorization code, S256 PKCE, consent, refresh
rotation, UserInfo, discovery, JWKS and RS256 signing are implemented, but the
provider has not passed the OpenID conformance suite or an independent security
review.

The LDAP role refuses a non-loopback listener unless an LDAPS certificate and
key are configured. RADIUS PAP depends on the shared secret and network controls;
use a long independent secret, restrict the client CIDR, and protect the network
path. RADIUS EAP and MS-CHAPv2 are not implemented.

Do not report security defects in a public issue. Configure a private security
advisory in the destination GitHub repository before accepting deployments.
