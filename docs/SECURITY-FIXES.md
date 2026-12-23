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
