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

Feature parity is measured by protocol behavior and migration tests rather than
matching authentik's internal data model or UI.
