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
* **First start:** `/setup` demands a one-time token that is written to the log (or taken from `NATIVESSO_SETUP_TOKEN`), so the first visitor cannot claim a new server.
* **Federation validation:** OIDC ID tokens (RS256/ES256 only), SAML responses (signature on the signed
  element only, audience, recipient, time window, `InResponseTo`, one use).
* **Outbound requests** to admin-configured URLs (identity providers, SCIM, webhooks, signing services) refuse redirects, link-local/metadata, private (RFC 1918), shared (100.64/10) and unique-local addresses; set `NATIVESSO_ALLOW_PRIVATE_EGRESS=true` if those services live on an internal network. The reverse-proxy outpost may reach private upstreams but never link-local addresses.
* **RBAC:** least privilege with per-object scopes; PKI duties separated (a requester can never approve). Granting administrator rights (to a user or to a group) needs an administrator; `users.write`, `groups.write` and SCIM tokens cannot be used to escalate, and the last flagged administrator cannot be demoted.
* **Auditing:** all administrative and authentication events.
* **Secrets at rest:** MFA secrets and software CA keys are encrypted; most connector secrets are **not**.

## Things administrators must know
* Connector secrets (LDAP bind password, RADIUS shared secrets, webhook secrets, SCIM/social client
  secrets, OIDC/SAML private signing keys) are stored in the database **in clear text**. Protect the
  database and every backup.
* **Application access is open by default.** Every application admits all active users until you limit it to
  assigned users and groups in the *Access* section of the application's page. Administrators are not exempt from assignments.
* **LDAP write-back** acts with the source's bind account. Its directory permissions set the real limit
  of what NativeSSO can change there: delegate only password reset and the profile attributes, only on
  the users NativeSSO manages, never on privileged directory accounts. The same applies to the optional
  group-membership write-back and to creating users and groups in the directory, which also let anyone with
  `users.write` / `groups.write` add entries there; leave them off unless the bind account is confined.
* A group designated as administrators grants full control to whoever can add members to it: directory or SCIM sources that feed such a group are part of your trusted base.
* **Behind a reverse proxy**, source-address based controls (throttling, new-location, rate limits) see the proxy's address unless the proxy forwards the client address (`X-Forwarded-For`) **and** its address is listed in `NATIVESSO_TRUSTED_PROXIES`. The sample proxy configurations in `deploy/proxy/` do this; if you write your own, do the same, or every client shares one throttle.
* **Social/SAML account creation without a domain restriction** trusts the provider to name only people you
  want. Restrict by verified email domain.
* The `file` CA key backend stores a PEM key on disk (mode 0600); the `software` backend needs the encryption key.
* Backups contain secrets; the encryption key must be backed up separately.

## Not implemented (by design or not yet)

| Area | Missing |
| --- | --- |
| OIDC | Official conformance run; request objects; implicit/hybrid; dynamic registration; remembered consent; `email_verified` always false |
| SAML provider | Encrypted assertions; IdP-initiated variants beyond the basic flow; fan-out logout to other providers |
| SAML source | IdP-initiated login; signed requests; encrypted assertions; logout |
| SCIM | Bulk, sort, ETags, compound filters, push (source is pull-only) |
| LDAP | Write operations on the LDAP *server*; Kerberos/GSSAPI; incremental change tracking for the LDAP *source*; renaming or deleting directory entries, and moving them between containers (write-back covers profile, password, group membership and creating users and groups) |
| RADIUS | CHAP, MS-CHAPv2 and EAP (impossible without reversible passwords); proxy routing |
| Outpost | Per-path policies; several hostnames per app; credential injection; single logout |
| PKI | Native PKCS#11; ACME/SCEP/EST enrollment; name constraints; certificate templates beyond profiles |
| Platform | Visual flow/stage designer; Terraform provider; device posture; enterprise connectors; database failover tooling; logos in branding; real multi-tenant data isolation |
| Verification | Third-party interoperability (Azure AD/Okta, commercial SPs, network devices, proxies) |

## Reporting vulnerabilities
See `SECURITY.md` in the repository root.
