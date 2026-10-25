# Roadmap

## Milestone 0 — foundation (included)

- One static AMD64 or ARM64 binary
- Server and worker role commands
- Strict configuration validation and health endpoints
- Hardened systemd unit templates
- CI tests and tagged GitHub Release workflow
- Initial PostgreSQL identity schema

## Milestone 1 — usable core SSO

- PostgreSQL migrations and durable jobs
- Users, nested groups, service accounts and RBAC
- Password authentication with Argon2id
- OIDC authorization-code flow, PKCE, refresh rotation, discovery and JWKS
- OIDC applications, claims mappings and consent
- Browser sessions, logout, recovery and audit events
- Bootstrap CLI and embedded administrator interface
- OpenID conformance tests and upgrade/rollback tests

## Milestone 2 — directories and MFA

- LDAP/LDAPS source with paged recursive synchronization
- TOTP, recovery codes and WebAuthn/passkeys
- Authentication policy evaluation and step-up rules
- Email, scheduled tasks and event notifications

## Milestone 3 — protocol breadth

- SAML 2.0 identity provider and source
- SCIM 2.0 provider and source
- LDAP provider/outpost
- Forward-auth and reverse-proxy outpost
- RADIUS outpost
- Social OIDC sources and account linking

## Milestone 4 — parity and operations

- Visual flows/stages, declarative blueprints and Terraform provider
- Multi-tenant branding and custom domains
- High availability, key rotation, backup/restore and air-gapped updates
- Device posture, risk policies and enterprise connectors

## Milestone 5 — portable databases

- Storage abstraction with PostgreSQL, SQLite and MySQL implementations
- PostgreSQL for high-availability and production clusters
- SQLite for one-node and evaluation deployments with online backup support
- MySQL 8-compatible migrations, locking and durable job claiming
- Database selection through configuration and build tags
- Upgrade, rollback and behavioral parity tests against every database
- Import/export tooling to move an installation between database engines

## Milestone 6 — PKI and trust management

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
