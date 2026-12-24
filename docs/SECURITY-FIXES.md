# Security audit fixes (branch `security/audit-fixes`)

Fixes made after the December 2026 audit (`reports/nativesso/SECURITY-AUDIT-REPORT.md`).

## Fixed
| Finding | Change |
|---|---|
| **Placeholder password (new, Critical)** | Accounts created by social/SAML sign-in, SCIM and directory sync held the Argon2 hash of the public string `not-a-real-user-password`; anyone knowing the username could sign in locally. They now store an unusable hash, the timing dummy is random, and startup closes existing accounts with the old hash. |
| GO-2026-6817 / GO-2026-5932 | `etree` 1.7.1, `x/crypto` 0.62.0 |
| F-01/F-02/F-08 throttling | Second-factor failures counted per user; LDAP/RADIUS/re-verification password failures share a per-user budget |
| F-04 JIT email | Unverified provider emails are not stored; an address already in use is never given to a second account |
| F-05 `/setup` | The page no longer creates an administrator; an operator runs `nativesso admin create` on the server |
| F-07 proxy samples | nginx/HAProxy samples forward the client address |
| F-09 SAML duplicate params | Repeated `SAMLRequest/RelayState/SigAlg/Signature` rejected |
| F-10 ACS wildcard | Dot-segments, encoded slashes/dots, backslashes and `//` rejected |
| F-11 SAML SP | Audience, Recipient and InResponseTo required inside the signed element |
| F-12 SLO | Unsigned LogoutRequests no longer end a session |
| F-14 | SHA-1 signatures/digests rejected; RSA public keys under 2048 bits rejected |
| F-18 | `/oauth2/userinfo` re-checks application access |
| F-22/F-23 | Host-keyed caches bounded; per-IP rate limits |
| F-24 | Proxy mode clears read/write deadlines; upstream header timeout |
| F-25 | `X-Forwarded-Host` honoured only from trusted proxies |
| F-27 | Egress filter blocks private/CGNAT/ULA/multicast (opt-out env) |
| F-29 | SQLite files chmod 0600; systemd `StateDirectoryMode=0700`, `UMask=0077` |
| F-30 | Updater hashes the installed copy, refuses unknown versions without `--allow-downgrade`, rollback verifies a recorded digest, no fixed temp names |
| F-32 | HSTS (HTTPS issuers), Permissions-Policy, COOP; version removed from health endpoints |
| F-33 | CRL cached 5 min and numbered atomically |
| F-36 | LDAP connection caps, pre-bind size/idle limits, filter depth limit, incremental buffer; RADIUS in-flight cap, Message-Authenticator on responses, log-flood limit |
| L-08 | Passkey counter regression to 0 rejected |
| L-16 | `pg_dump`/`pg_restore` get the password via `PGPASSWORD`; backups created with umask 077 |
| L-17 | systemd units hardened, ambient capabilities only for LDAP |
| CI | `go mod verify`, `-race`, govulncheck, provenance attestation, Dependabot |
| Argon2 | Hash concurrency capped; 1024-byte password limit |

## Not done (needs design or product decisions)
* **F-03/F-06 encryption of signing keys and connector secrets, key rotation of CA keys**: another change set already in progress in the working tree covers this; not duplicated here.
* F-13 SAML debug redaction; F-15 SCIM source protections; F-16 refresh-token reuse detection / token-family revocation; F-17 logout-driven token revocation, RP-initiated/back-channel logout; F-19 client-auth lockout; F-20 `azp/sid` claims; F-26 outpost sessions tied to the IdP session; F-31 `__Host-` cookie prefixes.
* F-28 re-entry of connector secrets when the destination changes; LDAP/RADIUS/SMTP connectors still bypass the egress filter.
* F-34 PKI profile SAN allow-lists / name constraints; F-35 HKP upload e-mail verification.
* LDAP: binds bypass MFA by design; RADIUS: Message-Authenticator is not *required* on requests.
* Pinning GitHub Actions by commit SHA (Dependabot is enabled instead).

---

# Audit of 2026-12-23 (branch `security/audit-2026-12-23`)

Fixes for the report of that date, one commit per theme (the commit messages carry the detail and the finding IDs).

## Fixed
| Finding | Change |
|---|---|
| H-1, H-2, M-1, L-1, L-2, I-1, I-2 | LDAP server: safe BER integers and panic recovery; filter parsed once and capped; anonymous binds keep pre-bind limits; /64 connection caps; bound sessions re-checked per search |
| A-1 | Placeholder-password cleanup now covers accounts with no link row (once, schema 56) |
| Z-1, Z-2, Z-4 to Z-8 | One privilege ceiling in the store (`store/privilege.go`): nobody grants or affects more than they hold; signing keys administrator-only; SCIM provider limited to users it provisioned; forbidden LDAP create attributes |
| A-2, A-3, A-4, A-12 | Proof required to add a factor or linked identity; a password never stands in for a second factor; API-token minting under the admin MFA policy; security-change emails |
| S-1 | SAML redirect signature: encoded or repeated parameter names refused; handlers read the verified values |
| M-2, A-6, A-10 | Real client address for LDAP/RADIUS failures, separate service budget, known networks not lockable, shared bounded limiter, IPv6 /64 |
| C-1, Z-3, M-3, M-4 | Secrets follow their destination; admin-group membership held back unless an administrator syncs; renames and emails cannot collide |
| A-7 / F-31 | `__Host-` cookies over HTTPS, signed anonymous CSRF tokens |
| Z-10 / F-26, A-8, A-9, A-11, A-14, A-16, A-15 | Application sessions bound to the sign-in; sign-out-others ends tokens; no account oracle on passkey begin; reset links die with email changes; activity needs CSRF; step-up rotates the session |
| Z-11 / F-15 | SCIM source sync safeguards |
| L-3 to L-9 | RADIUS client reload, replay cache, log limits; no imported credentials; bounded imports; protected directory accounts; canonical usernames |
| S-2, S-3, S-4, S-6 to S-10, Z-12 | SAML request freshness and replay; GET cannot sign out; scope-limited ID tokens; mappings need users.read; ACS wildcard `;`/`%25`; reused code revokes tokens; userinfo fails closed; audit retention floor |
| Z-13 to Z-18, C-3 (part), C-4 | Loopback and NAT64/6to4 refused by the egress filter; connectors use a guarded dialer; key server uploads cannot replace curated keys; file-backend key directory; `sources.sync` is a real permission; no OCSP signing on end-entity profiles; OCSP prechecks before touching keys |
| C-5, C-6, C-7, C-8, C-9, C-10, C-11, C-13, C-16, C-17 | SQLite `file:///` permissions; PostgreSQL must be encrypted off-host; webhook URLs sealed and redacted; proxy samples clear forged headers; env file loads only `NATIVESSO_*` and refuses writable files; govulncheck pinned; all email bodies sealed; SAML debug log redacts signatures and keeps 4 hours; stale config and unit fixed; Windows/macOS builds compile |
| C-2 | Release workflow: npm checks in their own job, clean tree and no build cache before `go build`, pinned scanner job |

## Not done
* **S-5** per-client scope allow-list and **S-11** per-source switch for trusting an identity provider's email: both need new settings and administration screens.
* **C-3** (rest): per-profile name allow-lists and binding profiles to CAs.
* **C-12** key IDs and per-purpose subkeys for sealed secrets; **C-14** file-backend CA keys remain plain PEM (now confined to `NATIVESSO_PKI_KEY_DIR`); **C-15** the updater still has no built-in trust anchor.
* **A-13** the global cap on pending discoverable-passkey challenges (now bounded per /64 by the rate limiter); **A-17** the sign-in and recovery timing differences.
* **L-2** (rest): PROXY protocol support for a TCP proxy in front of the LDAP server.
* PostgreSQL unique indexes on `lower(username)` and `lower(groups.name)` (the migration script cannot skip existing duplicates); the code-level checks are in place.
* Hardening suggestions of the report that are features, not fixes (LDAP app passwords, per-entry directory visibility, stateless passkey challenges, online key rotation, off-server audit log).
