# Roadmap

> Historical milestone plan. For schema 54 behavior, rollout requirements and release gates see [the hardening guide](HARDENING.md). The production hold in [SECURITY.md](../SECURITY.md) remains in effect.


## Milestone 0 — foundation (included)

- One static AMD64 or ARM64 binary
- Server and worker role commands
- Strict configuration validation and health endpoints
- Hardened systemd unit templates
- CI tests and tagged GitHub Release workflow
- Initial PostgreSQL and SQLite identity schemas
- Token-protected loopback setup page for database initialization, secret and
  environment generation, binary installation and hardened systemd services

## Milestone 1 — usable core SSO (in progress)

- Database migrations and durable jobs
- Users, cycle-safe nested groups, service accounts and inherited RBAC are
  implemented; token revocation and finer resource constraints remain
- Password authentication with Argon2id
- OIDC authorization-code flow, mandatory S256 PKCE, refresh rotation,
  discovery and JWKS are implemented behind an experimental enable switch
- OIDC application registration and consent are implemented; configurable
  claims mappings remain
- Browser sessions, logout and an audit-event interface are implemented;
  account recovery remains
- Bootstrap CLI and embedded administrator interface
- OpenID conformance tests and upgrade/rollback tests

## Milestone 2 — directories and MFA

- LDAP/LDAPS sources now verify system/custom CA trust, perform paged user/group
  inspection, synchronize users, direct memberships and cycle-safe nested groups,
  authenticate by exact-entry bind, and run scheduled full reconciliations with
  durable multi-worker leases; incremental change tracking remains
- TOTP with encrypted secrets, replay protection and single-use recovery codes
  is implemented
- WebAuthn passkey enrollment and username-first passwordless login are
  implemented with origin/RP-ID binding, ES256, Ed25519 and RS256 credentials,
  durable challenges and signature-counter replay protection
- Authentication policy evaluation and step-up rules are implemented for
  login, OIDC authorization and administration contexts, with all-user,
  administrator or permission-bearing subjects and configurable MFA age
- Email delivery, scheduled tasks and event notifications are implemented
  (SMTP outbox with retry, leased worker tasks, email and signed-webhook rules)

## Milestone 3 — protocol breadth (in progress)

- SAML 2.0 identity provider (Web Browser SSO, signed assertions, single logout)
  and SAML source (SP-initiated) are implemented; encryption and IdP-initiated login remain
- SCIM 2.0 provider and pull-based source are implemented (users and groups;
  bulk, compound filters and incremental sync remain)
- Native LDAP/LDAPS server role now provides a read-only virtual directory,
  password bind, nested groups, core filters, direct LDAPS and an RFC 4511
  StartTLS upgrade; SASL, paging and configurable mappings remain
- LDAP server administration now configures the listener, base DN, anonymous
  search policy, TLS file paths and search limit with RBAC and audit logging;
  schema/attribute mappings and richer access policies remain
- Forward-auth and reverse-proxy outpost are implemented (group-gated, per-app
  sessions); per-path policies and credential injection remain
- Native RADIUS server role now provides PAP authentication, authenticated
  responses, per-client CIDR/secret selection and basic accounting
  acknowledgement; CHAP/MS-CHAPv2/EAP, policies and role/group mappings remain
- RADIUS administration now manages the listener, CIDR clients, per-client
  secrets, PAP/accounting permissions, status and audited authentication
  events; reply attributes and detailed session inspection remain
- Social OIDC sources and account linking are implemented (generic OpenID Connect
  providers, explicit linking, optional account creation); OAuth-only providers remain
- External RADIUS sources now support PAP authentication, response-authenticator
  verification, connection testing, editing and optional JIT users; proxy
  routing, Access-Challenge and EAP remain

## Milestone 4 — parity and operations

- Visual flows/stages, declarative blueprints and Terraform provider
- Multi-tenant branding and custom domains
- High availability, key rotation, backup/restore and air-gapped updates
- Device posture, risk policies and enterprise connectors

## Milestone 5 — database portability and MySQL

- PostgreSQL and SQLite storage implementations are introduced before this milestone
- SQLite online backup, integrity checks and operational tooling
- MySQL 8-compatible migrations, locking and durable job claiming
- Database selection through configuration and build tags
- Upgrade, rollback and behavioral parity tests against every database
- Import/export tooling to move an installation between database engines

## Milestone 6 — PKI and trust management (core implemented; PKCS#11, external signers, ACME/SCEP/EST remain)

- Root, intermediate and issuing CA hierarchy with explicit chains of trust
- Certificate profiles for server, client, S/MIME, code-signing and custom uses
- Configurable subject, SAN, key usage, extended key usage and validity policy
- OID registry for private enterprise arcs and named extension definitions
- UI for creating OIDs, choosing ASN.1 value types, marking extensions critical,
  and attaching extension templates to certificate profiles
- Certificate request approval, issuance, renewal, revocation, CRLs and OCSP
- Trust-bundle publication and certificate-chain inspection
- File, encrypted software, PKCS#11 and external signer key backends
- Complete audit history and role separation for PKI administrators

Feature parity is measured by protocol behavior and migration tests rather than
matching authentik's internal data model or UI.
