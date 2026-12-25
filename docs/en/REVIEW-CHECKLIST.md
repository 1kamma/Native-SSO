# Human review and evaluation checklist

Use this before adopting NativeSSO, after each upgrade, and before enabling a new protocol.
Automated tests pass in the repository, but **they only test NativeSSO against itself**. Items marked
**[INTEROP]** have never been verified against third-party products and must be checked by a person.

How to use: work in a **staging** copy with PostgreSQL. Tick each box, write the evidence (screenshot,
log line, ticket) in the Notes column, mark failures **FAIL** and open an issue. Do not skip the
negative checks (things that must be refused).

Reviewer: ____________  Date: ____________  Version (`nativesso version`): ____________
Database: ☐ PostgreSQL ☐ SQLite   Environment: ☐ staging ☐ production-like

---------------------------------------------------------------------

## A. Pre-flight

| ☐ | Check | Expected | Notes |
| --- | --- | --- | --- |
| ☐ | `go test ./...` (or CI) is green; with `NATIVESSO_TEST_POSTGRES_URL` set it is also green | all packages `ok` | |
| ☐ | Binary checksum/signature matches the release | identical | |
| ☐ | HTTPS in front of the server; `NATIVESSO_ISSUER` is the public HTTPS URL | `GET /health/ready` = 200 over HTTPS | |
| ☐ | `NATIVESSO_ENCRYPTION_KEY` set (32 bytes) and stored **separately** from backups | MFA enrolment works | |
| ☐ | Only the protocols you need are enabled | other endpoints return 404 | |
| ☐ | A restore from backup into a scratch instance succeeds (see F2) | login works afterwards | |

## B. Identity and access

| ☐ | Check | Steps | Expected | Notes |
| --- | --- | --- | --- | --- |
| ☐ | First administrator | Run `admin create` locally and enroll MFA | Admin can step up and web bootstrap remains disabled | |
| ☐ | User lifecycle | Create user; disable; enable; reset password | Disabled user's open session ends at once; old password stops working after reset | |
| ☐ | Last-admin protection | Try to disable yourself / the last admin | Refused | |
| ☐ | Nested groups | Create A ⊃ B ⊃ C, add user to C | User is effectively a member of A (see claims/proxy/LDAP) | |
| ☐ | Cycle rejected | Nest A inside C | Refused | |
| ☐ | Scoped RBAC | Role with `applications.write@application:X` for user U | U sees/edits only X; cannot create applications; cannot see Y | |
| ☐ | Role removal | Unassign / delete role | Access disappears on next request | |
| ☐ | Service account | Create, use token on `/api/v1/whoami`, rotate, disable | Old token rejected after rotate; disabled token rejected | |
| ☐ | Grant administrator to a user | As the first admin click *Make administrator* on a normal user; sign in as that user | They can open `/admin/roles`; audit shows `user.admin_granted` | |
| ☐ | Remove administrator | Click *Remove administrator* on that user | Access disappears on the next request; audit `user.admin_revoked` | |
| ☐ | Last-administrator rule | Try to demote the only flagged administrator | Refused ("last active administrator") | |
| ☐ | `users.write` is not enough | As a user with `users.write` only, try to promote yourself (also by crafting the POST) | No button shown; request refused; you stay a normal user | |
| ☐ | Administrator group | *Make members administrators* on group A; put group B inside A; add a user to B | The user is an administrator ("via group" on the users page); removing them from B removes access | |
| ☐ | Revoking the designation | Stop treating A as administrators | Members lose administrator access at once; audit `group.admin_revoked` | |
| ☐ | `groups.write` is not enough | As a `groups.write`-only user try: add yourself to A or B, nest a group into A, designate a group | All refused (403); ordinary groups remain editable | |
| ☐ | SCIM and administrators | With a SCIM token try to change an administrator (flag or group-based), edit or delete A | 403 in every case | |
| ☐ | Break-glass | Confirm at least one flagged administrator with MFA exists that does not depend on a directory/IdP | Recovery possible if the directory is down | |
| ☐ | Directory-mapped admin group | If an LDAP/SCIM source feeds an administrators group, review who can edit that source | Only trusted administrators; membership matches expectations | |
| ☐ | Landing screens | Sign in as an ordinary user, a delegated user (e.g. `groups.read` only) and an administrator | User → `/account/security`; delegated → the area they manage; administrator → `/admin`; a user opening `/admin/...` is redirected home, POSTs stay 403 | |
| ☐ | Self-management | As an ordinary user: edit the display name; change the password (wrong current password refused; all sessions end); set *Always require a second factor* with and without an enrolled factor; open the application list Also: sign in from two browsers, end the other one from the first, check Recent activity. | Email stays read-only; password change redirects to sign-in; *Always* refused without a factor and blocks removing the last factor; only assigned applications are listed | |
| ☐ | Audit trail | Perform the steps above | Each appears in `/admin/audit` with actor | |

## C. Authentication

| ☐ | Check | Steps | Expected | Notes |
| --- | --- | --- | --- | --- |
| ☐ | TOTP | Enrol, sign out/in, use a recovery code once | Code accepted; same recovery code refused the second time | |
| ☐ | Passkey | Register and sign in with a real device/browser | Works; wrong origin impossible | |
| ☐ | MFA policy | Policy "all users, admin context" | Non-MFA admin cannot use admin pages until enrolled | |
| ☐ | Password recovery (SMTP on) | Request reset for a real mailbox | Mail arrives; link works once, within 30 min; same message for unknown user | |
| ☐ | Recovery negative checks | Reuse link; use expired link; request for an LDAP/SCIM/social user | All refused / no mail | |
| ☐ | Login throttle | 6 wrong passwords for one user | 429 with Retry-After; other users unaffected; clears after 15 min | |
| ☐ | New-location notice | Sign in from a different network | Audit `auth.new_location`; mail if SMTP configured | |

## D. Providers

### D1 OpenID Connect (needs `NATIVESSO_OIDC_ENABLED=true`)
| ☐ | Check | Expected | Notes |
| --- | --- | --- | --- |
| ☐ | **[INTEROP]** Real relying party (your actual app/library) completes code flow with PKCE | Login succeeds, ID token validated by the library | |
| ☐ | Redirect URI mismatch, missing PKCE, `plain` PKCE, unknown client | All refused; no redirect to an unregistered URI | |
| ☐ | Code reuse; refresh token reuse after rotation; revoked token | Refused | |
| ☐ | Claim mappings and `groups` scope | Expected claims appear in ID token and userinfo | |
| ☐ | `prompt=login`, `max_age` | Forces re-authentication | |
| ☐ | **[INTEROP]** OpenID conformance suite (`docs/CONFORMANCE.md`) | Record result: ______ | |

### D2 SAML identity provider
| ☐ | Check | Expected | Notes |
| --- | --- | --- | --- |
| ☐ | **[INTEROP]** Import `/saml/metadata` into a real SP; SP-initiated login | SP accepts the signed assertion; attributes arrive | |
| ☐ | **[INTEROP]** Single logout from the SP | Session ends; SP receives LogoutResponse | |
| ☐ | SP with signing certificate registered; send an unsigned request | Refused | |
| ☐ | Certificate rotation: stage → SP re-imports → activate | Logins keep working; old cert stays in metadata 30 days | |

### D3 SCIM provider
| ☐ | Check | Expected | Notes |
| --- | --- | --- | --- |
| ☐ | **[INTEROP]** Azure AD / Okta (or your IdP) provisions, updates, deactivates a user and a group | Matches the IdP's provisioning log; no errors | |
| ☐ | Attempt to change an administrator over SCIM | 403 | |
| ☐ | Token without write permission | 403 on POST/PATCH | |

### D4 LDAP server
| ☐ | Check | Expected | Notes |
| --- | --- | --- | --- |
| ☐ | **[INTEROP]** Your real LDAP client/app (e.g. a VPN, Jenkins, mail server) binds and searches | Works with StartTLS/LDAPS; attribute mapping suits the client (try "AD style") | |
| ☐ | Paged search over more entries than the page size | All entries, no duplicates | |
| ☐ | Bind-group policy | Non-member bind fails like bad credentials | |
| ☐ | Anonymous search with attribute whitelist | Hidden attributes invisible, including through filters | |
| ☐ | Plain LDAP on a non-loopback address | Refused at configuration | |

### D5 RADIUS server
| ☐ | Check | Expected | Notes |
| --- | --- | --- | --- |
| ☐ | **[INTEROP]** Real device (switch/VPN/Wi-Fi controller) authenticates with PAP | Accept; reply attributes (VLAN/Filter-Id) applied | |
| ☐ | **[INTEROP]** MFA user: device shows the challenge prompt and accepts the code | Accept only with the correct code; password alone never accepted | |
| ☐ | Per-client required group | Non-member rejected | |
| ☐ | Accounting start/interim/stop | Session appears, then shows stopped with counters | |

## E. Consumers (sources)

| ☐ | Check | Expected | Notes |
| --- | --- | --- | --- |
| ☐ | **[INTEROP]** Social/OIDC source with your real provider (Google/Microsoft/Keycloak) | Sign-in works; no automatic linking to an existing local account with the same email | |
| ☐ | Email verification | Under *Email verification*: accept one address, deny another, send a link to a third (real mailbox); open the link, then press *Confirm*; try to accept your own address; change a verified user's address | Accepted and confirmed addresses reach applications as `email_verified=true` (Vaultwarden signs in); opening the link alone verifies nothing; the link works once; a denied address gets no link; your own address is refused; a changed address is *Not verified* again; every step is in the audit log | |
| ☐ | Domain restriction with an unverified email | Refused | |
| ☐ | **[INTEROP]** SAML source with your real IdP | Works; tampered/replayed/other-key responses refused | |
| ☐ | **[INTEROP]** SCIM source from your real SCIM server | Users/groups appear; clashes skipped; removed users disabled | |
| ☐ | LDAP source | Sync preview correct; sync; bind with directory password; disabled when removed | |
| ☐ | LDAP write-back off (default) | Reset the password / edit the profile of a synchronized user | Refused with "managed by LDAP source"; directory unchanged | |
| ☐ | **[INTEROP]** LDAP write-back on, with your real directory | Reset a synchronized user's password; edit email and display name; synchronize | User signs in with the new password, old one refused; directory shows the edit; sync keeps it | |
| ☐ | **[INTEROP]** Directory group write-back | Enable *Write group membership* on the source; add and remove a synchronized user in a `groupOfNames` and in a `posixGroup`; nest two groups; synchronize | The directory shows `member` / `memberUid` changes at once; the last member removed leaves the group DN as placeholder; synchronization keeps the state; with the switch off the change is refused | |
| ☐ | **[INTEROP]** Create in the directory | Enable *Allow creating users/groups* and apply a preset (or *Detect from directory*); create a user with a password and a group *in LDAP* | Entries appear in the directory with the expected object classes, uid/gid numbers and extra attributes; the user signs in at once; a duplicate name is refused | |
| ☐ | LDAP write-back bind account rights | Try to reset the password of a privileged directory account through NativeSSO | The directory refuses (the bind account has no rights there) | |
| ☐ | Application access on the application | Open an application's own page (*Applications* → *Manage* for OIDC and SAML, *Proxy applications*); assign a group | The *Access* section is there; the assigned group disappears from that application's *Assign* list and returns after *Remove* | |
| ☐ | Accepted sign-in methods | On an application tick only one social or SAML source; sign in to it with a password | Sent to the sign-in page, which offers only that source; after signing in with it the application opens. `prompt=none` gets `login_required` | |
| ☐ | Passkey-only application | Tick only *Passkey*; open the application after a password sign-in | The step-up page asks for a passkey; after it the application opens | |
| ☐ | SAML application editing | *Applications* → a SAML application → *Manage*: change the name, add a second ACS URL, switch NameID | Saved; an AuthnRequest naming either ACS URL is answered at that URL; an unregistered one is refused | |
| ☐ | SAML attributes released | Map `mail` ← email and a static attribute; sign in to the provider | The assertion carries only those attributes; removing all mappings restores `uid`, `displayName`, `email`, `groups` | |
| ☐ | SAML message log | As an administrator open *SAML identity provider* → *SAML message log*, start recording for 15 minutes, sign in to a SAML application, then send a request with an unregistered ACS URL | The received AuthnRequest, the posted Response and the refused request appear with their XML and outcome; nothing is recorded after *Stop recording*; a non-administrator gets 403 | |
| ☐ | Idle sign-out | Set the idle timeout to 1 minute; open an admin page and leave it untouched; then press *Back* | Within about a minute the page turns into the sign-in page with "signed out after 1 minute without activity", without clicking anything; *Back* does not show the admin page; moving the mouse in another tab keeps both tabs signed in | |
| ☐ | Directory attributes | On an LDAP source set *Attributes to import* to `givenName department`, synchronize, then map OIDC claim `given_name` ← *Directory attribute: first value* `givenName` and a SAML attribute ← *all values* of a multi-valued attribute | The user's page lists the values; the ID token / userinfo carries `given_name`; the SAML assertion carries every value; a local user gets neither | |
| ☐ | Application access limited | Limit an application to a group; sign in as a member, a member of a nested group, and a non-member | Members (also nested) get in; the non-member is refused (OIDC returns `access_denied`) | |
| ☐ | Access test and user page | *Test access* for both users; open each user's page | Reasons name the group; the user page lists the application as granted by the group | |
| ☐ | Removing access | Remove the assignment while an OIDC application holds a refresh token | The next refresh fails with `invalid_grant` | |
| ☐ | Sign-in requirement | Set *Two-factor*, then *Passkey*, and sign in with a password only | Step-up appears; for *Passkey* only a passkey is accepted | |
| ☐ | Delete application | Delete an application from its page (*Applications* → *Manage*) | Requires typing its name; it disappears with its access settings | |
| ☐ | Email settings | Save SMTP settings on *Email*; *Send a test message*; sign out and open *Forgot password* | The message arrives; recovery is offered; a non-administrator cannot open the page | |
| ☐ | Administrator target | As a `users.write` holder who is not an administrator, reset an administrator's password or change their email | Refused ("only administrators") | |
| ☐ | **[INTEROP]** External RADIUS source with a token server | Challenge page appears; correct answer signs in; wrong answer fails | |
| ☐ | Linking/unlinking in Account security | A created account cannot unlink its only provider | |

## F. Operations

| ☐ | Check | Steps | Expected | Notes |
| --- | --- | --- | --- | --- |
| ☐ | F1 Backup | `nativesso backup` while running; `backup-verify` | integrity ok; mode 0600 | |
| ☐ | F2 Restore drill | Restore into a scratch host with the **same** encryption key | Users, MFA, apps work; with a wrong key MFA fails cleanly | |
| ☐ | F3 Key rotation | `admin rotate-signing-key`; then encryption-key rotation | Old tokens validate for 24 h; MFA still works after switching key | |
| ☐ | F4 Update | Sign, verify, apply a newer binary; rollback | Services restart on new version; rollback restores old | |
| ☐ | F5 HA | Two servers + two workers on PostgreSQL behind a load balancer; stop one node | Users stay signed in; email/webhook still delivered | |
| ☐ | F6 Readiness | Stop the database | `/health/ready` = 503; `/health/live` = 200; recovers by itself | |
| ☐ | F7 Email/webhooks | Notification rule for `auth.*`; trigger events | Mail / signed webhook delivered; failures retried | |
| ☐ | F8 Blueprints | `blueprint apply --dry-run` then apply twice | Second apply changes nothing | |
| ☐ | F9 Scheduled tasks | *Run now* on `cleanup`; enable `pki-expiry` | Status recorded with timing | |

## G. Outpost (protecting applications)
| ☐ | Check | Expected | Notes |
| --- | --- | --- | --- |
| ☐ | **[INTEROP]** Your reverse proxy with the configuration from `docs/en/reverse-proxy.md` protects a real app (run `deploy/proxy/smoke-test.sh`). Already verified by us: nginx 1.30, Traefik 3.8, Caddy 2.11, Apache 2.4.72, Envoy 1.32 over plain HTTP; **not** verified: TLS/HTTP2 in your setup, ingress-nginx, HAProxy | Anonymous → sign-in; signed-in → app with identity headers; spoofed headers replaced | |
| ☐ | Required group; remove user from group | Access lost on the next request | |
| ☐ | Client-supplied `X-NativeSSO-User` header | Overwritten/stripped | |
| ☐ | Session cookie not forwarded to the upstream (proxy mode) | Confirmed in upstream logs | |
| ☐ | WebSockets through proxy mode (if used) | **Not tested by us**: verify | |

## H. Private PKI

| ☐ | Check | Expected | Notes |
| --- | --- | --- | --- |
| ☐ | Create root (file or external key) and an issuing CA | Chain verifies with `openssl verify` | |
| ☐ | Profile with a custom OID extension | Present in issued cert (`openssl x509 -text`) | |
| ☐ | Request → approve by a different user | Issued; own approval refused | |
| ☐ | **[INTEROP]** Install the trust bundle on a client; use the cert for TLS/S-MIME/code signing as intended | Accepted by the real consumer | |
| ☐ | Revoke; fetch CRL and OCSP (`openssl ocsp`) | Revoked status; CRL lists the serial | |
| ☐ | **[INTEROP]** Clients actually honour CRL/OCSP URLs in your environment | Verified | |
| ☐ | External signer (if used) | Key never on the NativeSSO host; swapped key refused | |
| ☐ | Expiry warnings | `pki.certificate_expiring` event before expiry | |

## H2. OpenPGP key server and branding

| ☐ | Check | Expected | Notes |
| --- | --- | --- | --- |
| ☐ | Enable the key server; generate a key of each type you use | Private key shown once with a revocation certificate; `gpg --import` accepts it | |
| ☐ | **[INTEROP]** `gpg --keyserver hkps://<host> --recv-keys <fpr>` and `--search-keys <email>` | Key received; search lists it | |
| ☐ | **[INTEROP]** Thunderbird/Sequoia/Kleopatra find a key by email | Found | |
| ☐ | Uploads set to *Administrators only*: `gpg --send-keys` | Refused (403) | |
| ☐ | Revoke a stored key and upload it again without the revocation | Stays revoked | |
| ☐ | Proxy rule to another key server; redirect rule for one email domain | Fallback answers only when nothing is local; redirect is a 302 | |
| ☐ | **[INTEROP]** Install the schema on a scratch OpenLDAP and on 389DS; publish a key; search it | Entry created; schema accepted by the real server | |
| ☐ | Temporary LDAP credentials | Not in the audit log, the page or server logs | |
| ☐ | Branding: apply each preset, a custom palette, a built-in logo, an uploaded PNG and SVG | Both themes readable; favicon changes; scripted SVG refused | |

## I. Security review

| ☐ | Check | Notes |
| --- | --- | --- |
| ☐ | Clear-text secrets in the database are acceptable to your policy, or database/backup encryption is in place | |
| ☐ | Admin accounts, including members of administrator groups, all have MFA or a policy ("administrator" subject) enforces it | |
| ☐ | Administrator groups are fed only by sources you trust | |
| ☐ | Only required ports exposed (UDP 1812/1813 and 389/636 only if used) | |
| ☐ | Reverse-proxy address issue understood for throttling | |
| ☐ | Penetration test / external review performed or scheduled | |
| ☐ | Data-protection review (personal data: usernames, emails, IPs in audit log) | |
| ☐ | Incident process: how to revoke a service account, rotate keys, restore | |

---------------------------------------------------------------------

## Evaluation sheet

Score each criterion from 1 (unacceptable) to 5 (excellent) for **your** environment. Multiply by the weight.

| Criterion | Weight | Score 1–5 | Weighted | Comments |
| --- | --- | --- | --- | --- |
| Meets required protocols (from D, E) | 5 | | | |
| Interoperability with your real systems ([INTEROP] items) | 5 | | | |
| Security posture (section I) | 5 | | | |
| Operability: backup, restore, updates, HA (section F) | 4 | | | |
| Administrator experience (UI clarity, effort) | 3 | | | |
| End-user experience (sign-in, MFA, recovery) | 3 | | | |
| Documentation quality | 2 | | | |
| Maturity / risk (conformance not run, limitations accepted) | 4 | | | |
| Total cost of ownership vs alternatives | 3 | | | |
| **Total** (max 170) | | | | |

Suggested reading: ≥ 140 adopt; 110–139 adopt for limited scope with conditions; < 110 do not adopt yet.

### Go / no-go gates (all must be ✔ for production)
☐ Restore drill passed (F2)  ☐ Every protocol you will use has its **[INTEROP]** check passed
☐ Administrators protected by MFA  ☐ Encryption key and backups stored separately
☐ Monitoring on `/health/ready` and audit/notification rules in place  ☐ Rollback procedure rehearsed (F4)
☐ Known limitations (security-and-limits.md) accepted in writing

### Sign-off

| Role | Name | Decision (adopt / conditions / reject) | Date | Signature |
| --- | --- | --- | --- | --- |
| Security reviewer | | | | |
| Operations owner | | | | |
| Business owner | | | | |

Conditions and follow-ups: ____________________________________________________________
