# Tasks derived from ROADMAP.md

> Historical milestone plan. For schema 54 behavior, rollout requirements and release gates see [the hardening guide](HARDENING.md). The production hold in [SECURITY.md](../SECURITY.md) remains in effect.


Status is taken from the roadmap text only; verify against code before starting each task.

## Done

- M0: all items (single binary, roles, config validation, systemd units, CI/release, schemas, setup page)
- M1: migrations/jobs, users, nested groups, service accounts, RBAC, Argon2id passwords, OIDC core (experimental switch), app registration and consent, sessions/logout/audit interface
- M2: LDAP/LDAPS source (sync, bind auth, scheduled reconciliation), TOTP + recovery codes, WebAuthn passkeys, auth policy / step-up
- M3 (partial): LDAP server role + admin, RADIUS server role + admin, external RADIUS source (PAP)

## Milestone 1 — finish

- [x] Token revocation for OIDC access/refresh tokens (RFC 7009); service-account token revocation still open
- [x] Finer resource constraints in RBAC (per-application and per-group scoped grants; users, service accounts and LDAP/RADIUS still global-only)
- [x] Configurable OIDC claims mappings (per-application, plus `groups` scope)
- [x] Account recovery: email reset link (`/login/forgot`), single-use 30-minute token; hidden when SMTP is unset; no recovery for directory/RADIUS-linked users
- [ ] Bootstrap CLI and embedded administrator UI. Audited: NOT complete. Missing:
  - [x] Headless `nativesso admin create|reset-password|enable|disable`
  - [x] Users: disable/enable and admin password reset (editing profile still open)
  - [x] Applications: edit name/redirect URIs, rotate secret, delete (scoped to applications.write on that app)
  - [x] Groups: remove member / child; roles: delete, unassign; service accounts: disable / rotate token
  - [ ] Still open: edit user profile (name, email); the "embedded admin UI" has no browser-level test
- [ ] OpenID conformance test suite. In-repo end-to-end flow tests done (`internal/httpserver/oidc_e2e_test.go`); the official OpenID Foundation suite is not yet run. Known gaps to close first:
  - [x] Validation errors after a valid redirect_uri redirect with `error`, `state` and `iss`
  - [x] ID token has `auth_time` (code flow) and `at_hash`; `prompt` (none/login) and `max_age` handled
  - [ ] Still open: `email_verified` is always false; `claims`/`request` parameters unsupported; refreshed ID tokens omit `auth_time`; consent is never remembered, so `prompt=none` always ends in `consent_required`
- [x] Upgrade/rollback tests (SQLite upgrade from every schema version, additive-only guard, dialect parity; PostgreSQL not exercised)
- [ ] Remove the "experimental" gate on OIDC once conformance passes

## Milestone 2 — finish

- [ ] LDAP incremental change tracking (e.g. USN / modifyTimestamp / syncrepl)
- [x] Email delivery: SMTP (STARTTLS/TLS), durable outbox with retry, worker delivery, `admin test-email`. Templates and per-event emails still open
- [x] Scheduled tasks framework: leased worker tasks, `/admin/tasks`, cleanup and audit retention
- [x] Event notifications: email and signed-webhook rules over audit events, durable queues

## Milestone 3 — finish

- [x] SAML 2.0 identity provider (Web Browser SSO, signed assertions, metadata; verified with goxmldsig and xmlsec1). Single logout and request-signature verification done. Open: encryption, custom attribute mappings, fan-out logout, MFA policy evaluation
- [x] SAML 2.0 source (SP-initiated login, strict response validation, linking/JIT; no IdP-initiated, encryption or SLO)
- [x] SCIM 2.0 provider (`/scim/v2` Users/Groups, filters, PATCH dialects, service-account tokens)
- [x] SCIM 2.0 source (pull sync via the `scim-sync` task; no push, no incremental sync)
- [x] Forward-auth and reverse-proxy outpost (`/admin/proxy`; nginx/Traefik/Caddy; group check per request). Open: per-path policies, multi-host apps, credential injection
- [x] Social OIDC sources and account linking (generic OIDC with discovery; RS256/ES256; explicit linking, optional JIT creation with domain rules)
- [x] LDAP server: paged results, SASL PLAIN, substring filters, AD-style attributes and nested memberOf (still open: richer access policies)
- [x] RADIUS server: Access-Challenge MFA, per-client group policy, group-mapped reply attributes. CHAP/MS-CHAPv2/EAP not possible with Argon2id-only storage
- [x] RADIUS admin: reply attributes and session inspection
- [x] External RADIUS source Access-Challenge on web login. Open: proxy routing, EAP

## Milestone 4 — parity and operations (not started)

- [ ] Visual flows/stages
- [x] Declarative blueprints (`nativesso blueprint`)
- [ ] Terraform provider
- [x] Branding per custom domain (appearance only; no data isolation)
- [x] High availability groundwork (shared-DB statelessness, readiness probe; no failover tooling)
- [x] Key rotation (OIDC signing key, encryption key; SAML certificate not yet)
- [x] Backup/restore (SQLite online backup, PostgreSQL via pg_dump)
- [x] Air-gapped updates (signed bundles, rollback)
- [ ] Device posture, risk policies, enterprise connectors

## Milestone 5 — database portability and MySQL (not started)

- [ ] SQLite online backup, integrity checks, ops tooling
- [ ] MySQL 8 migrations, locking, durable job claiming
- [ ] DB selection via config and build tags
- [ ] Cross-database upgrade/rollback/parity tests
- [ ] Import/export between database engines

## Milestone 6 — PKI and trust management (not started)

- [x] CA hierarchy (root/intermediate/issuing)
- [x] Certificate profiles and subject/SAN/EKU/validity policy
- [x] OID registry and extension templates, plus UI
- [x] Request approval, issuance, renewal (as a new request), revocation, CRL, OCSP
- [x] Trust-bundle publication and chain inspection
- [x] Key backends: file, encrypted software, external signing service. Open: native PKCS#11 (cgo)
- [x] Audit history and PKI role separation

## Suggested order

1. Close M1 (revocation, claims mappings, account recovery, conformance, upgrade tests), since it gates calling the core usable.
2. Email + notifications (M2); account recovery depends on email.
3. SAML IdP and SCIM (most requested protocol breadth), then social OIDC sources and forward-auth.
4. LDAP/RADIUS follow-ups, then M4–M6.

## Status after the latest round

Done in this round: LDAP paging/SASL PLAIN/substring/AD attributes; RADIUS MFA
challenge, client group policy, reply attributes, sessions; SAML single logout and
signed-request verification; backup/restore; OIDC signing-key and encryption-key
rotation; per-host branding; readiness probe; login throttling and new-location
notices; blueprints; signed air-gapped updates; private PKI core.

Not done (deliberately or for lack of a sound design):

- Milestone 3: external RADIUS source proxy routing/Access-Challenge/EAP;
  RADIUS CHAP/MS-CHAPv2/EAP (impossible with Argon2id-only storage); 
- Milestone 4: visual flows/stages; Terraform provider; device posture; enterprise
  connectors; PostgreSQL failover tooling. (SAML certificate rotation is now done.)
- Milestone 6: PKCS#11 and external-signer key backends; ACME/SCEP/EST enrollment;

- Not yet run: the official OpenID conformance suite (so OIDC is still "experimental"),
  and any test against a real PostgreSQL (all migrations after v13 are SQLite-tested only).

### Update (latest round)

Also done: PostgreSQL verified (the whole store, HTTP and blueprint suites and an
upgrade-from-every-version test run against PostgreSQL 16 when
`NATIVESSO_TEST_POSTGRES_URL` is set; CI already provides it); SAML source; SAML signing
certificate rotation; external-signer CA keys; PKI expiry monitoring; LDAP bind-group and
anonymous-attribute policy; OIDC `request`/`request_uri` errors and `auth_time` on refresh;
`docs/HA.md`; `docs/CONFORMANCE.md`.

Still not done: the official OpenID conformance run; external RADIUS source proxy routing and EAP; visual flows/stages; Terraform provider; device posture;
enterprise connectors; native PKCS#11 (cgo); ACME/SCEP/EST; PostgreSQL failover tooling
(documented, not provided); `pg_dump`/`pg_restore` backup paths (untested).
