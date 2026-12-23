# NativeSSO documentation (English)

**Evaluation only. Read the [offline upgrade procedure](../HARDENING.md) before starting this version.**

NativeSSO is a self-hosted single sign-on and identity platform shipped as **one static Go
binary** (AMD64 or ARM64) that runs under systemd with PostgreSQL or SQLite. No containers,
Python or extracted runtime are needed.

עברית: [../he/README.md](../he/README.md)

## Read in this order

| Document | Audience | Content |
| --- | --- | --- |
| [README.md](README.md) (this file) | everyone | What the product does, architecture, quick start, status |
| [administration.md](administration.md) | administrators | Every feature, where to find it, how to use it |
| [reverse-proxy.md](reverse-proxy.md) | administrators, network engineers | Protecting applications with the outpost; verified configurations for nginx, Traefik, Caddy, Apache, Envoy, plus ingress-nginx and HAProxy notes; troubleshooting |
| [operations.md](operations.md) | operators / SRE | Installation, configuration, CLI, backup, rotation, updates, HA, troubleshooting |
| [security-and-limits.md](security-and-limits.md) | security reviewers, decision makers | Security model, what is and is not implemented, known limitations |
| [REVIEW-CHECKLIST.md](REVIEW-CHECKLIST.md) | human reviewers | Step-by-step checks and an evaluation sheet before adopting the system |

Older engineering notes remain in `docs/ARCHITECTURE.md`, `docs/ROADMAP.md`, `docs/TASKS.md`,
`docs/HA.md` and `docs/CONFORMANCE.md`.

## What it does

| Area | Capabilities |
| --- | --- |
| Identity | Users, nested groups, service accounts, RBAC (global and per-application / per-group scoped), audit log |
| Authentication | Passwords (Argon2id), TOTP with recovery codes, passkeys (WebAuthn), step-up policies, password recovery by email, login throttling, new-location notices |
| Protocols (provider) | OpenID Connect (code flow + PKCE, refresh rotation, revocation), SAML 2.0 IdP (SSO, single logout, signed assertions), SCIM 2.0 provider, LDAP/LDAPS server, RADIUS server (PAP, MFA challenge) |
| Federation (consumer) | Social/OIDC sources, SAML sources, SCIM source, LDAP source (sync + bind), RADIUS source (incl. Access-Challenge) |
| Application protection | Forward-auth and reverse-proxy outpost for apps that have no SSO |
| Automation | Scheduled tasks, email and webhook notifications, blueprints (configuration as code) |
| Operations | Backup/restore, key rotation, signed air-gapped updates, per-domain branding, readiness probe |
| PKI | Private CA hierarchy, profiles, OID registry, approval workflow, CRL, OCSP, trust bundle, external signer |

## Architecture in one picture

```
 browsers, apps, network devices
            |
   +--------+---------+---------------+--------------+
   |  server role     |  ldap role    |  radius role |   one binary, different commands
   |  web UI + APIs   |  LDAP/LDAPS   |  UDP RADIUS  |
   +--------+---------+-------+-------+------+-------+
            |                 |              |
            +----------- database ------------+      PostgreSQL (multi-node) or SQLite (single node)
                              |
                       worker role  (email, webhooks, scheduled tasks, directory sync)
```

All state lives in the database. Several `server` and `worker` processes can share one
PostgreSQL database; work is claimed with leases.

## Quick start (development)

```bash
go test ./...
export NATIVESSO_DATABASE_DRIVER=sqlite
export NATIVESSO_DATABASE_URL=file:nativesso.db
# Fresh development database only. Save this key securely before restarting.
export NATIVESSO_ENCRYPTION_KEY="$(openssl rand -base64 32)"
go run ./cmd/nativesso admin create --username admin
go run ./cmd/nativesso server
```

For a real server use the guided setup page (`nativesso setup`), described in
[operations.md](operations.md).

## Maturity and honesty

* The test suite (unit + end-to-end) passes on SQLite and on PostgreSQL 16.
* The OpenID Foundation conformance suite has **not** been run; OIDC is disabled unless
  `NATIVESSO_OIDC_ENABLED=true` and should be treated as unproven against third-party clients.
* Several features have only been tested against NativeSSO itself, not against vendor products
  (Azure AD/Okta for SCIM, real SPs for SAML, real nginx/Traefik/Caddy for the outpost, real
  network devices for RADIUS). The [checklist](REVIEW-CHECKLIST.md) tells reviewers where to
  verify this in their own environment.
* Full list of gaps: [security-and-limits.md](security-and-limits.md).
