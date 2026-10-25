# Security policy

The foundation milestone is not an identity provider and must not be used for
production authentication. Its OIDC discovery endpoint deliberately returns
HTTP 501 until the complete provider and conformance tests are implemented.

Do not report security defects in a public issue. Configure a private security
advisory in the destination GitHub repository before accepting deployments.
