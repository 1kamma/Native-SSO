# Security policy

This early milestone must not be used for production SSO. Its OIDC provider is
disabled by default and must be explicitly enabled with
`NATIVESSO_OIDC_ENABLED=true`. Authorization code, S256 PKCE, consent, refresh
rotation, UserInfo, discovery, JWKS and RS256 signing are implemented, but the
provider has not passed the OpenID conformance suite or an independent security
review.

Do not report security defects in a public issue. Configure a private security
advisory in the destination GitHub repository before accepting deployments.
