# Security model and limitations

## Security properties that are implemented
* **Passwords:** Argon2id; minimum length 12; constant-time-style dummy verification for unknown users.
* **Sessions:** random tokens stored hashed; CSRF tokens on every state-changing form; `HttpOnly`,
  `Secure` (HTTPS) cookies; strict security headers and CSP.
* **MFA:** TOTP secrets encrypted with AES-GCM bound to the user; replay protection; single-use recovery
  codes; passkeys with origin/RP-ID binding and counter checks; policies can require MFA per context.
* **OIDC:** S256 PKCE required by default (a confidential client can be set to PKCE-optional; public clients never), exact redirect matching, single-use codes, rotating refresh tokens,
  revocation, errors redirected only after the redirect URI is verified.
* **Account takeover resistance:** external identities (social, SAML, SCIM, RADIUS, LDAP) are never attached
  to existing local accounts by name or email; recovery excludes externally managed accounts; password
  reset/disable revoke sessions and tokens at once; administrators cannot be changed over SCIM.
* **Login abuse:** throttling per username/address, new-location notices; failed second-factor codes are counted per user (10 per 15 minutes); password checks by LDAP, RADIUS and account re-verification share a per-username failure budget; unauthenticated, state-creating endpoints (recovery, sign-in starts, token, CRL/OCSP, HKP, SAML) are rate limited per client address.
* **Federation validation:** OIDC ID tokens (RS256/ES256 only), SAML responses (signature on the signed
  element only, audience, recipient, time window, `InResponseTo`, one use).
* **Outbound requests** to admin-configured URLs (identity providers, SCIM, webhooks, signing services) refuse redirects, link-local/metadata, loopback, private (RFC 1918), shared (100.64/10) and unique-local addresses, and IPv6 addresses that embed one of those (NAT64, 6to4). LDAP and RADIUS sources, SMTP and the key server directory use a dialer that refuses only link-local/metadata, unspecified and multicast addresses (an internal directory is the normal case) and honour `NATIVESSO_HTTP_EGRESS_CIDRS`. Set `NATIVESSO_ALLOW_PRIVATE_EGRESS=true` if those services live on an internal network, or list the permitted destinations in `NATIVESSO_HTTP_EGRESS_CIDRS` (comma-separated prefixes; then only those are reachable, link-local and metadata addresses never).
* **RBAC:** least privilege with per-object scopes; PKI duties separated (a requester can never approve). Granting administrator rights (to a user or to a group) needs an administrator; `users.write`, `groups.write` and SCIM tokens cannot be used to escalate, and the last flagged administrator cannot be demoted.
* **Auditing:** all administrative and authentication events.
* The encryption key is mandatory across roles. Use the offline conversion before upgrading.

## Things administrators must know
* Protected fields include connector credentials and private signing keys. Keep database access and backups private.
* New applications require assignment or an explicit decision to open access. Review legacy applications separately.
* **LDAP write-back** acts with the source's bind account. Its directory permissions set the real limit
  of what NativeSSO can change there: delegate only password reset and the profile attributes, only on
  the users NativeSSO manages, never on privileged directory accounts. Per-source protected DNs and groups (plus the built-in Active Directory check) additionally make
  write-back refuse listed accounts. The same applies to the optional
  group-membership write-back and to creating users and groups in the directory, which also let anyone with
  `users.write` / `groups.write` add entries there; leave them off unless the bind account is confined.
* A group designated as administrators grants full control to whoever can add members to it: directory or SCIM sources that feed such a group are part of your trusted base.
* **Behind a reverse proxy**, source-address based controls (throttling, new-location) use headers only from trusted proxy addresses.
* Automatic social and SAML provisioning requires explicit email domains. Confirm the provider controls those attributes.
* The `file` CA key backend stores the key in a file on disk, sealed with the encryption key (mode 0600); the `software` backend keeps it in the database, also sealed.
* Backups contain secrets; the encryption key must be backed up separately.

## Not implemented (by design or not yet)

| Area | Missing |
| --- | --- |
| OIDC | Official conformance run; request objects; implicit/hybrid; dynamic registration; remembered consent; `email_verified` per user (an administrator accepts or denies the address, the user confirms it through an emailed link, or a trusted source vouches for it at sign-up; any change clears it) |
| SAML provider | Encrypted assertions; IdP-initiated variants beyond the basic flow; fan-out logout to other providers |
| SAML source | IdP-initiated login; signed requests; encrypted assertions; logout |
| SCIM | Bulk, sort, ETags, compound filters, push (source is pull-only) |
| LDAP | Write operations on the LDAP *server*; Kerberos/GSSAPI; incremental change tracking for the LDAP *source*; renaming or deleting directory entries, and moving them between containers (write-back covers profile, password, group membership and creating users and groups) |
| RADIUS | CHAP, MS-CHAPv2 and EAP (impossible without reversible passwords); proxy routing |
| Outpost | Per-path policies; several hostnames per app; credential injection; single logout |
| PKI | Native PKCS#11; ACME/SCEP/EST enrollment; X.509 name-constraint extensions (profiles do have name rules); certificate templates beyond profiles |
| Platform | Visual flow/stage designer; Terraform provider; device posture; enterprise connectors; database failover tooling; logos in branding; real multi-tenant data isolation |
| Verification | Third-party interoperability (Azure AD/Okta, commercial SPs, network devices, proxies) |

## Reporting vulnerabilities
See `SECURITY.md` in the repository root.
