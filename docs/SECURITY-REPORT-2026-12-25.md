# NativeSSO security report

Date: 2026-12-25 · Commit audited: `6fac661` (master) · Previous report: 2026-12-23 (`443feba`)

## Summary

**NativeSSO's protocol core is still solid, and the fixes from the 2026-12-23 audit mostly hold. No critical or unauthenticated-takeover problem was found.** What remains falls into five themes:

1. **The privilege ceiling is applied on the web and REST paths but not everywhere** (AZ-1, LD-8, AZ-2, LD-3). A SCIM token with only `groups.write` can still put any user into any role-carrying group, which is every permission short of administrator. The same pattern shows up in source retargeting, directory group sync, removal operations, and POSIX ID assignment. If you delegate `groups.write`, `ldap.manage`, `radius.manage`, `users.write` or hand a SCIM token to a third party, treat the holders as close to administrators until these are fixed.
2. **Lockouts are racy and partly user-controlled** (AU-1, AU-2). Concurrent requests get past the password and TOTP failure counters, so a stolen password plus a burst of TOTP guesses is realistic. Separately, anyone can lock a named user's second factor, or block an address from the API, by typing an internal key as the username on `/login`.
3. **Federation gaps** (FE-1, FE-2, FE-3, FE-4, FE-5). The S-1 fix can still be bypassed with a `SAMLResponse` signature. Social login has one shared callback and no `iss` check. Group names with a comma inject groups into forward-auth headers. The SAML IdP releases unverified email addresses as NameID.
4. **Denial of service on the directory servers** (LD-4, LD-5). A wide LDAP filter still runs past its time limit, and unauthenticated RADIUS accounting packets can fill the replay cache and stop all sign-ins.
5. **Operations** (CR-1, CR-2, CR-3, CR-7, CR-20). The `migrate-env` step silently re-enables insecure database connections on every systemd start, so the C-6 fix does not protect real installs. Sub-CAs and signing keys cannot be revoked in an emergency. CI protections and `SECURITY.md` assume GitHub, but the repository is on Gitea.

`govulncheck` reports no known vulnerabilities in the dependencies, and `go mod verify` passes.

| Severity | Count (unique findings) |
| --- | --- |
| High | 2 |
| Medium | 22 |
| Low | 42 |
| Info | 27 |

The counts are after merging duplicates: the same defect was often found by two or three reviewers, and the master index says which IDs are the same finding. Groups of minor items that one reviewer listed together count as one Info item.

## Scope and method

The whole repository at `6fac661` was in scope: about 58,000 lines of Go (tests included), templates, migrations, deployment files and CI. Six reviewers, each on a separate area, read the code independently:

| Area | ID prefix | Appendix |
| --- | --- | --- |
| Directory and network servers, outbound connectors (LDAP, RADIUS, SCIM client and source, egress filter, webhook, mailer) | LD | A |
| Authentication, sessions, account security, passkeys | AU | B |
| Federation: OIDC, SAML IdP and SP, social login, outpost/proxy mode | FE | C |
| Authorization and the admin/web surface (every route) | AZ | D |
| Cryptography, storage, operations, CI, dependencies | CR | E |
| Delta since the last audit (61 commits) and re-check of the earlier fixes | RG | F |

Confidence labels: **Confirmed** means reproduced with a throwaway test, or traced end to end in the code. **Likely** means the code supports it but it was not reproduced. All throwaway tests were deleted, and no tracked file was changed.

Not covered:

- Live testing against a running deployment.
- PostgreSQL and Linux: the test suite was run on Windows with SQLite only.
- A real Active Directory or OpenLDAP server.

## Previous findings: status

The full table is in Appendix F. In short:

- **Fixed and holding:** H-1, A-1, A-2, A-3, A-4, A-13, A-14, A-15, A-17, Z-1, Z-4, Z-5, Z-7, Z-12, C-1, C-4, C-5, C-9, C-10, C-12, C-14, M-3, M-4, S-2, S-3, S-7 to S-10.
- **Bypassed:** Z-6 (SCIM provider, AZ-1).
- **Only partly fixed:** Z-2, Z-3, Z-8 (LD-3), Z-10 (AU-3), Z-11, Z-15 (AZ-10), S-1 (FE-1), S-5, S-6 (FE-8), S-11 (RG-8), A-6/A-10 (AU-2, AU-6), A-7 (FE-6), A-11 (AU-7), A-16 (AU-4), C-3 (CR-4, CR-5), C-6 (CR-1), C-15 (CR-6), H-2 (LD-4), I-1 (LD-15), Z-14 (CR-13).
- **Still open from before:** F-16 (refresh-token reuse detection), F-17 (logout revocation, `end_session_endpoint`), F-19, F-20, F-35, LDAP binds skipping MFA, PROXY protocol for LDAP, PostgreSQL `lower()` unique indexes, per-entry LDAP visibility, an off-server audit log.

## Master index

Duplicates across reviewers are shown as `primary = alias`. Each ID is described in full in the appendix of its prefix. Issues were opened in Gitea for every High, Medium and Low item, and one rollup issue per area for the Info items.

### High

| ID | Title |
| --- | --- |
| AZ-1 = LD-1 = RG-1 | SCIM `/Groups` writes skip the privilege ceiling and reach groups SCIM did not create |
| AU-1 | Concurrent requests get past the password and second-factor lockouts |

### Medium

| ID | Title |
| --- | --- |
| AU-2 | One shared attempt table lets anyone lock a user's second factor or an address's API access |
| AU-3 = RG-6 | Outpost application sessions outlive the IdP idle timeout |
| FE-1 = RG-3 | A signed `SAMLResponse` vouches for an unsigned `SAMLRequest` (S-1 bypass) |
| FE-2 | Social login mix-up attack: shared callback, no `iss` check |
| FE-3 | JIT usernames come from claims the user controls, and one clash aborts the LDAP sync |
| FE-4 | Group names with a comma inject groups into `Remote-Groups` / `X-NativeSSO-Groups` |
| FE-5 | The SAML IdP releases unverified email addresses as NameID and attribute |
| LD-2 | New users can be created with another user's email address |
| LD-3 = AZ-3 = RG-5 | Write-back provisioning accepts privileged POSIX IDs and identity attributes (Z-8 incomplete) |
| LD-4 | Wide LDAP search filters are not time-bounded (H-2 incomplete) |
| LD-5 | Unauthenticated RADIUS accounting packets fill the replay cache and block all sign-ins |
| LD-6 | Case-variant and Unicode look-alike group names match downstream LDAP filters |
| LD-7 = RG-2 | App SCIM provisioning takes over an existing remote account by userName on 409 |
| LD-8 = AZ-4 = RG-4 (+ LD-9) | Retargeting an LDAP/RADIUS source and directory group sync protect only full administrators |
| LD-10 | LDAP sign-in is bound to the current username, not the linked entry |
| AZ-2 = RG-13 | Removing members, roles, child groups or service accounts has no ceiling |
| AZ-5 | A scoped `applications.write` holder can map static identity claims and impersonate any user at that app |
| AZ-6 | API-triggered LDAP sync loses every audit row and returns 500 |
| AZ-7 | `proxy.manage` can register a proxy app on a hostname that serves the IdP |
| CR-1 | `migrate-env` runs as root on every start and re-enables insecure database connections (C-6 regression) |
| CR-2 | An intermediate (sub-)CA cannot be revoked |
| CR-3 | No emergency revocation for compromised OIDC or SAML signing keys |

### Low

| ID | Title |
| --- | --- |
| AU-4 | Any same-site request resets the idle clock (A-16 incomplete) |
| AU-5 = CR-14 | The passkey decoy credential ID can be used to forge signed anonymous CSRF tokens |
| AU-6 | The "known network" exemption removes the per-user limit for a whole /24 or /48 |
| AU-7 = RG-11 | The passkey begin response still tells accounts with passkeys apart (A-11 incomplete) |
| AU-8 | Sign-in and step-up passkey challenges are interchangeable; anonymous begin stores rows |
| AU-9 | Pending sign-in steps survive a password change |
| AU-10 | A sign-in success is recorded before the second factor |
| AU-11 | Password reset runs Argon2 before checking the token |
| AU-12 | Blocked sign-in attempts write unbounded audit rows and notifications |
| AU-13 | Unbounded recursion in the WebAuthn CBOR decoder (about 256 MB per request) |
| FE-6 = RG-7 | The SAML-source state cookie is not `__Host-`, so a sibling subdomain can plant it (A-7 incomplete) |
| FE-7 | OIDC `prompt=login` and `max_age` are dropped from the return URL and never enforced |
| FE-8 = RG-9 | The `groups` scope and the SAML default attributes release group names without `users.read` (S-6 incomplete) |
| FE-9 | A claim mapping can replace `email` while `email_verified` stays true |
| FE-10 | Proxy mode strips only `X-NativeSSO-*` and `Remote-*`; other identity headers reach the upstream |
| FE-11 | App sessions and refresh tokens are not re-checked when an app's sign-in requirement changes |
| FE-12 | Token and revoke endpoints accept `client_secret`, `code` and `refresh_token` in the URL query |
| FE-13 | A global `applications.write` holder can redirect any SP's assertions or client's codes and impersonate administrators |
| LD-11 | SCIM source fetch can exhaust memory; deleting a SCIM source disables administrators |
| LD-12 | The LDAP source loads every entry before applying its cap |
| LD-13 = CR-13 | The connector dialer lets delegates scan internal ports (Z-14 partly fixed) |
| LD-14 | The cloud-metadata deny-list is incomplete when private egress is allowed |
| LD-15 | Bound LDAP sessions are re-checked only for disablement (I-1 partly fixed) |
| LD-16 = AZ-8 | Disabling or deleting a "missing" LDAP user skips the privilege ceiling |
| LD-17 | RADIUS clients are looked up by name, case-sensitive on PostgreSQL |
| LD-18 | The write-back "privileged entry" check only understands Active Directory |
| LD-19 = RG-14 | App-SCIM preview, sync and test need only `canChange` and leak data |
| AZ-9 | `policies.manage` can turn off the administrator MFA policy |
| AZ-10 | Read access to one application lists every user and group (Z-15 partial) |
| AZ-11 = AU-16 | Personal API tokens outlive the admin MFA freshness window |
| AZ-12 | `/admin/pki/inspect` is open to any signed-in user with a 10 MB body limit |
| AZ-13 | `notifications.manage` receives the whole audit stream |
| CR-4 | The reserved-extension check is bypassed in the store path; approval then panics after signing |
| CR-5 = RG-10 | CSR subject fields other than CN are copied into certificates unchecked |
| CR-6 = RG-12 | Release builds can ship without an update trust anchor; rollback skips the binding checks |
| CR-7 | CI supply-chain controls (attestation, Dependabot, `gh release`) are GitHub-only |
| CR-8 | The nginx proxy-mode and Envoy samples pass client host and IP headers through |
| CR-9 | An OpenPGP key can be replaced by a flooded copy under the "anyone may upload" policy |
| CR-10 | File-CA key rotation writes its staging file through symlinks |
| CR-11 | The setup wizard can chown a system directory; the setup token is logged |
| CR-12 | Webhook URLs and queued email bodies written before sealing stay in plaintext |
| RG-8 | The S-11 upgrade marks every existing SAML source email-authoritative, which now yields `email_verified=true` |

### Info

| ID | Title |
| --- | --- |
| AU-14 to AU-20 (AU-16 is AZ-11) | No security email on factor removal; no admin MFA reset; discoverable-challenge replay marker margin; flash cookie; persistent session cookie; password policy |
| FE-14, FE-15, FE-16 | No acr/amr and RequestedAuthnContext ignored; SAML-source identity keyed on raw NameID; a list of smaller items |
| LD-20 to LD-26 | Egress inventory gap; unsupported filter item matches all; LDAP binds skip MFA; Proxy-State; paged limit; RADIUS client fallback; LDAP settings need restart |
| AZ-14 | SVG denylist, flash cookie, CSRF token binding, last-admin count, blueprint matching by name, and others |
| CR-15 to CR-21 | MFA secrets use the raw key; webhook signature has no timestamp; SQLite permissions best-effort; secrets to child processes and stdout; DB TLS check and spaces; stale docs (`SECURITY.md`, missing `HARDENING.md`); PKI hygiene |
| RG-15, RG-16, RG-17 | IPv6 /48 rate-limit evasion; Windows builds are not production-safe; PostgreSQL divergence unverified |

## Fix plan

1. **Now:** AZ-1 (SCIM groups), AU-1 (atomic attempt budgets, token buckets on `/login`, `/login/mfa`, `/step-up/totp`, passkey finish), AU-2 (separate internal budgets from usernames), CR-1 (migrate-env must never write `ALLOW_INSECURE`; treat `sslmode=require` as insecure).
2. **Then the rest of the ceiling:** LD-8 (with LD-9), AZ-2, LD-3 (server-side ID allocation), LD-16, AZ-9, AZ-5.
3. **Federation:** FE-1 (the verifier returns the verified message), FE-2 (per-source callback plus `iss`), FE-4 (refuse `,` in group names), FE-3, FE-5, FE-9.
4. **Availability:** LD-4, LD-5, AU-13.
5. **Operations and docs:** CR-2, CR-3, CR-6, CR-7, CR-20 (give `SECURITY.md` a working disclosure channel for Gitea, and write or remove `HARDENING.md`), update `etree` and `pgx`.
6. **Run the suite on Linux and PostgreSQL in CI.** The Windows run failed in five packages for platform reasons (Appendix F), and one test, `TestPasswordChecksTakeAtLeastTheTimingFloor`, is flaky under load.

## Dependencies

- `go mod verify`: all modules verified.
- `govulncheck`: no vulnerabilities, with the local Go 1.27.5 and with the pinned toolchain 1.26.12.
- Newer versions exist for `beevik/etree` (1.7.1 to 1.8.1), `jackc/pgx/v5` (5.11.0 to 5.14.0), `cloudflare/circl`, `modernc.org/sqlite` and `modernc.org/libc`. Update `etree` and `pgx` first, since they handle hostile input and the network.
- The bundled swagger-ui 5.36.0 has no known CVEs.

---

# Appendices: full findings by area

Each appendix is the reviewer's complete write-up. Where two appendices describe the same defect, the master index above names the primary ID.


---

## Appendix A: NativeSSO audit: directory and network servers, outbound connectors (HEAD 6fac661)

Scope: internal/ldapserver, ldapsource, radiusserver, radiussource, scimsource, scimclient, scim, safehttp, webhook, mailer; store/ldap_*, radius*, scim_*, app_scim*, protocols.go, egress_audit.go; httpserver/{ldap,radius,radius_policy,scim,scim_admin,provisioning,sources,directory}.go.

Confidence: Confirmed means traced in code or reproduced with a throwaway test (all such tests have since been deleted).

---

### High

#### LD-1: SCIM provider group operations bypass the privilege ceiling and reach groups SCIM did not create
- Severity: High
- Confidence: Confirmed (reproduced)
- Where: internal/store/scim_provider.go:389-438 (SCIMUpdateGroup), :440 (SCIMDeleteGroup), scimApplyMembers. Compare internal/store/privilege.go:310 (requireGroupChange).
- What: SCIM group PATCH, PUT and DELETE check only GroupGrantsAdmin. They do not check GroupRights against the caller's rights the way requireGroupChange does for the web and API path. They also work on any group (local, LDAP-synced), not only groups SCIM provisioned. scimApplyMembers accepts any user ID.
- Attack/impact: A SCIM service-account token that holds only `groups.write` added user mallory to a group whose role grants roles.manage, users.write and ldap.manage. Mallory then held {ldap.manage, roles.manage, users.write}. The same action through AddGroupMember was refused with "you cannot grant or change rights you do not hold yourself". The token can also rename groups, which changes group-name claims sent to apps, remove members, and delete groups together with their role grants.
- Fix: Run requireGroupChange (GroupRights must be covered by the token's rights) on every SCIM group mutation. Limit SCIM to groups it provisioned (source marker). Check for case-insensitive name clashes on rename.

### Medium

#### LD-2: Users can be created with another user's email address (SCIM, LDAP provisioning, local create)
- Severity: Medium
- Confidence: Confirmed (reproduced for SCIM). Traced for the others.
- Where: store/scim_provider.go:97-142 (SCIMCreateUser; the update path at :202 does call emailTakenByOther). store/ldap_provision.go:117-142 (CreateLDAPUser). store/store.go:583-600 (CreateUser). store/email_verified.go (SetUserEmailVerified).
- What: The create paths never check whether the email belongs to someone else. SCIMCreateUser succeeded with the admin's address. SetUserEmailVerified can then mark the duplicate as verified, again without a uniqueness check.
- Attack/impact: A SCIM token holder or a users.write delegate makes an account that carries a victim's email, marked verified. Apps downstream that key accounts on email (OIDC `email` with email_verified=true, SAML NameID=email) treat it as the victim. Lookups by email also become ambiguous.
- Fix: Apply emailTakenByOther on every create path and in SetUserEmailVerified. Add a unique index on lower(email) where email is not empty.

#### LD-3: Z-8 fix is incomplete. Write-back provisioning accepts privileged POSIX IDs and identity attributes
- Severity: Medium. High where LDAP-joined Linux hosts trust gidNumber/uidNumber.
- Confidence: Confirmed (reproduced against ldapsource.CreateUser)
- Where: httpserver/server.go:1007-1011 and directory.go:85-88 (form fields uid_number, gid_number, home_directory, login_shell); server.go:967 (optionalInt rejects negatives only); ldapsource/provision.go:360-382 and :482 (values used unchanged); provision.go:173-180 (forbiddenRequestAttributes deny-list).
- What: 
  - The create forms pass uidNumber and gidNumber straight through. The test accepted UIDNumber 1000 (an existing user's), GIDNumber 27 (sudo) and homeDirectory /root. CreateGroup accepted a posixGroup with gidNumber 27.
  - The ExtraAttrs deny-list leaves out identity attributes: uid, sAMAccountName, userPrincipalName, mail, proxyAddresses, cn. ExtraAttrs `uid=mallory\nuid=alice\nmail=ceo@example.com` produced an entry with uid [mallory alice]. After that, NativeSSO sign-in for the real alice failed with "did not return exactly one entry".
  - It also leaves out privilege attributes used by directories other than AD: nsRoleDN, ds-privilege-name, pwdPolicySubentry, authorizedService, host, altSecurityIdentities.
- Attack/impact: A delegate with directory write rights can:
  - create users who get sudo, wheel or disk group membership, or root-equivalent file ownership, on hosts using sssd/nslcd;
  - lock out or shadow other users through duplicate uid or mail values;
  - with proxyAddresses or UPN, possibly trigger an Azure AD Connect soft-match takeover of a cloud account (Likely).
- Fix: Allow-list the request attributes. Assign uidNumber and gidNumber from the server allocator only: at or above FirstID, unique, never taken from the request. Take homeDirectory and loginShell from templates.

#### LD-4: LDAP server searches with wide filters are not time-bounded (H-2 only partly fixed)
- Severity: Medium
- Confidence: Confirmed (reproduced)
- Where: ldapserver/server.go:507 (the only searchTimeout check, before matching), :524-529 (paged loop), :635-668 (sendEntries); filter.go:111-126 (match lowercases every value on every node for every entry).
- What: With 5,000 users and 200 groups of 1,000 members each (AD compat), one bound search with a 4,084-byte OR of 255 `(member=*zz*)` substring nodes took 21.0 s. That is past the 15 s searchTimeout because ctx is never checked during matching. Each node calls strings.ToLower on every value of every entry.
- Attack/impact: Any bound user can do this. Under the default bind policy that is every active user. With 32 connections per IP and several IPs, they can pin the server's CPUs and deny LDAP, and the web UI that shares the process.
- Fix: Check ctx (or a work counter) inside the match and send loops. Lowercase snapshot values once when the snapshot is built. Cap the total work per search (nodes × values) and per user.

#### LD-5: Unauthenticated packets can fill the RADIUS replay cache and block all authentication
- Severity: Medium
- Confidence: Confirmed (reproduced)
- Where: radiusserver/server.go:267-274 (seenRecently runs before authentication), :285 (validAccountingRequest), :160-168 (drops every request once the cache holds 10,000 entries).
- What: For Accounting-Request (code 4), the packet's authenticator goes into the replay cache before the shared-secret check. Message-Authenticator is optional for accounting. When the cache is full, the server drops every packet, Access-Requests included.
- Attack/impact: Sending 10,000 forged code-4 packets with random authenticators and no secret, from an address inside a configured client network, made a genuine Access-Request time out. Keeping the cache full takes about 333 packets per second. UDP source addresses can be spoofed from inside or next to the client network. The result is VPN and Wi-Fi authentication outage.
- Fix: Authenticate the packet (accounting authenticator or Message-Authenticator) before recording it. Keep a separate cache per client. When the cache is full, evict the oldest entries instead of dropping traffic.

#### LD-6: Case-variant and Unicode look-alike group names match downstream LDAP filters (escalation in LDAP-consuming apps)
- Severity: Medium
- Confidence: Confirmed (reproduced)
- Where: store/directory.go:209-233 (CreateGroup), store/store.go CreateUser (no lower() clash check); ldapserver/filter.go (strings.ToLower comparisons); ldapserver/server.go:711 (escapeDN).
- What: On SQLite, CreateGroup accepted "\u212Aube-admins" (KELVIN SIGN K) next to "kube-admins". SQLite's lower() and NOCASE are ASCII-only, so the case-variant checks miss it. On PostgreSQL, UNIQUE is case-sensitive, so even "Kube-Admins" gets in. The LDAP server's matcher uses strings.ToLower, which folds U+212A to "k". The filter `(memberOf=cn=kube-admins,ou=groups,dc=example,dc=com)` matched an entry that was only in the Kelvin group.
- Attack/impact: A groups.write delegate creates the look-alike group and joins it. Kubernetes, Grafana, VPN or sudo-ldap configurations that filter on memberOf or cn then grant the real group's rights. escapeDN also leaves '"', a leading '#', leading or trailing spaces and NUL unescaped, so a group named "#04..." is read as a hex BER value by RFC 4514 parsers.
- Fix: Enforce uniqueness on NFKC plus case-folded names for users and groups on both databases. Compare with the same fold in the LDAP matcher. Escape DNs fully per RFC 4514.

#### LD-7: App SCIM provisioning takes over an existing remote account by userName on 409
- Severity: Medium
- Confidence: Likely
- Where: scimclient/client.go:201-215 (create, then adopt on conflict), :182-197 (findUserByName); httpserver/social.go:212-225 (username for self-registration comes from preferred_username or the email local part).
- What: When the remote app returns 409, the client looks up the account by userName and adopts it. It then PUTs over the email and display name, sets active=true, and stores the link. Later deprovisioning can deactivate or delete that account. findUserByName builds its filter with Go `%q`, which is not SCIM string escaping.
- Attack/impact: A self-registering user, for example through social login, picks a username that already exists only in the app, such as "administrator" or a break-glass account. Provisioning then overwrites that account's email with the attacker's, enabling password reset in the app, or the account gets deactivated or deleted later.
- Fix: Never adopt automatically. Either fail on 409, or adopt only when externalId matches or an admin has opted in per target. Escape filter values per RFC 7644 (backslash and double quote).

#### LD-8: Retargeting an LDAP or RADIUS source is guarded only when it links administrators
- Severity: Medium
- Confidence: Confirmed (code)
- Where: store/ldap_sources.go:600-617 (UpdateLDAPSource), store/radius_sources.go:65-75 (UpdateRADIUSSource): sourceLinksAdministrator plus requireAdminActor.
- What: A delegate with ldap.manage or radius.manage can point a source at a server they control, as long as no linked user is an admin. That includes linked users who hold more rights than the delegate (roles.manage, users.write). This is inconsistent with LinkRADIUSUser, which uses requireAffectsUser. The LDAP list of fields that trigger the guard also leaves out EmailAttr, GroupFilter, GroupBaseDN, GroupMemberAttr and GroupNameAttr, so group mappings and email can be redirected without the guard firing.
- Attack/impact: The delegate retargets the source and signs in as any linked non-admin user with a password they choose. That takes over accounts with more rights than the delegate.
- Fix: Require the actor to cover the rights of every linked user (requireAffectsUser for each). Add the missing fields to the retarget list.

#### LD-9: Directory sync rebuilds role-granting groups with no privilege ceiling
- Severity: Medium
- Confidence: Confirmed (code)
- Where: store/ldap_sources.go:378-401 (LDAP group sync); store/scim_source.go:324-351 (SCIM source group sync).
- What: Sync protects only admin-granting groups. Membership of any other role-granting group is rebuilt from the directory. That happens in scheduled runs and in runs started by a delegate holding sources.sync or ldap.manage, which contradicts requireGroupChange.
- Attack/impact: Anyone who controls the upstream directory, or a delegate who first retargets it (LD-8), gets users.write, roles.manage and similar rights through mapped groups.
- Fix: Hold any group whose GroupRights the actor does not cover. For scheduled runs, hold any group with rights unless an admin approved the mapping. Audit and alert when it is held.

#### LD-10: LDAP sign-in is bound to the current username, not the linked entry
- Severity: Medium
- Confidence: Likely
- Where: store/store.go:370 (resolves to ldapsource.Authenticate), ldapsource/client.go:195-212 (userDN found by searching the username), store/ldap_sources.go:124-159 (sync relinks moved entries by username).
- What: Authentication looks up the user's DN by username each time and ignores the stored external_dn. Sync's move handling relinks an account to whatever new DN carries the same username, admins included.
- Attack/impact: If an admin's entry leaves the user filter (moved OU, renamed), someone who can create entries in the scoped part of the directory makes an entry with the same uid. OpenLDAP does not enforce uid uniqueness. That entry then authenticates as, and gets relinked to, the admin's NativeSSO account.
- Fix: Bind with the stored DN. Track a stable ID (objectGUID or entryUUID). Hold and require approval to move privileged accounts.

### Low

#### LD-11: SCIM source fetch can exhaust memory, and deleting a SCIM source disables admins
- Severity: Low
- Confidence: Confirmed (code)
- Where: scimsource/client.go:70-89, 98-160; store/scim_source.go:85-124 (DeleteSCIMSource).
- What: Pages can be 16 MiB, up to 50,000 resources are accumulated, and attribute sizes are not limited, so a hostile or compromised source can use a lot of memory. DeleteSCIMSource disables every linked user, admins included. It has no last-admin guard and no ceiling, and needs only scim.manage.
- Fix: Cap attribute lengths and total bytes. Apply the Z-11 guards (no admins, ceiling, last admin) on delete, or unlink without disabling.

#### LD-12: LDAP source loads every entry before applying the cap
- Severity: Low
- Confidence: Confirmed (code)
- Where: ldapsource/client.go:117-128 (cap applied after SearchWithPaging returns); go-asn1-ber MaxPacketLengthBytes left at the 2 GiB default.
- Fix: Use the paging callback (SearchWithPagingAsync or a manual loop) and stop at the cap. Set ber.MaxPacketLengthBytes to a few MiB.

#### LD-13: Connector dialer still lets delegates scan internal ports (Z-14 partly fixed)
- Severity: Low
- Confidence: Confirmed (code)
- Where: safehttp/safehttp.go:99-108 (ConnectorDialer allows loopback and private ranges); httpserver/sources.go:143-150, 289-295 (test and inspect actions show dial errors); mailer test.
- What: The test and inspect actions show the raw dial or TLS error, which tells open, closed and filtered ports apart on loopback and internal hosts. ldap:// is allowed to loopback, so the bind DN and password go as raw BER to any local service.
- Fix: Map errors to fixed categories. Allow loopback only for ldapi or an explicit admin setting. Rate-limit test actions.

#### LD-14: Metadata deny-list incomplete when private egress is allowed
- Severity: Low
- Confidence: Confirmed (code)
- Where: safehttp/safehttp.go:32-48 (blocked()).
- What: When private egress is allowed (connectors, the outpost transport, ALLOW_PRIVATE_EGRESS), only 169.254.0.0/16 and similar link-local ranges are refused. These are not: fd00:ec2::254 (AWS IMDS over IPv6), 100.100.100.200 (Alibaba), 168.63.129.16 (Azure WireServer, a public address that is never blocked), 192.0.0.192 (Oracle). fec0::/10 (site-local) is not blocked at all.
- Fix: Always deny an explicit metadata list, and add fec0::/10.

#### LD-15: Bound LDAP sessions are re-checked only for disablement (I-1 partly fixed)
- Severity: Low
- Confidence: Confirmed (code)
- Where: ldapserver/server.go:491.
- What: A long-lived bound connection keeps working for up to 10 minutes after the user is removed from BindGroupID or changes their password. Only active=false is re-checked.
- Fix: Re-check bind-group membership and a credential or session generation number on every operation, or at least every minute.

#### LD-16: Disabling a missing LDAP user skips the privilege ceiling (conditional bypass of Z-7)
- Severity: Low
- Confidence: Confirmed (code)
- Where: store/ldap_missing.go:232-264 (DisableMissingLDAPUser).
- What: It needs only users.write. There is no requireAffectsUser, and the admin check looks only at the is_admin flag. Users who are admins through a group, or who hold more rights than the actor, can be disabled once they show as missing. Combined with LD-8, a delegate can force them to show as missing.
- Fix: Call requireAffectsUser and use the effective-rights admin check.

#### LD-17: RADIUS clients are looked up by name, and names are case-sensitive on PostgreSQL
- Severity: Low
- Confidence: Likely
- Where: httpserver/radius_policy.go:21-28 (radiusClientID uses lower(name)); ConsumeRADIUSChallenge compares by client name.
- What: On PostgreSQL, two clients "VPN" and "vpn" can both exist. Policy lookup and challenge ownership can then resolve to the wrong client, so the wrong policy or MFA requirement applies, or a challenge issued to one client is accepted from the other.
- Fix: Key everything on the client ID. Enforce unique lower(name).

#### LD-18: The write-back "privileged entry" check is AD-specific
- Severity: Low
- Confidence: Confirmed (code)
- Where: ldapsource/client.go:433-454 (privilegedEntry).
- What: It relies on adminCount and AD group names. On OpenLDAP and 389-DS it protects almost nothing, so password resets and attribute changes can reach directory admin entries. Side effect: userDN is shared with Authenticate, so AD admins (adminCount=1) cannot sign in through NativeSSO.
- Fix: Add a configurable list of protected DNs and groups. Separate the write-back check from authentication.

#### LD-19: App-SCIM preview, sync and test need only canChange, and leak data
- Severity: Low
- Confidence: Confirmed (code)
- Where: httpserver/provisioning.go:127-139.
- What: The preview lists up to 10 usernames without requiring users.read. Errors include 200 bytes of "detail" chosen by the remote server, which can inject content into the admin UI (escaped, but able to mislead). The audit records r.RemoteAddr instead of the resolved client IP.
- Fix: Require users.read for preview. Show a fixed error category. Use the client-IP helper.

### Info

- LD-20: store/egress_audit.go does not list app_scim_targets, so the egress inventory misses provisioning endpoints.
- LD-21: In the LDAP server, filters with unsupported items like `(!unsupported)` evaluate to match-all. The safer choice is Undefined (no match).
- LD-22: LDAP simple binds and SASL PLAIN still skip MFA. This is a known design choice.
- LD-23: RADIUS replies do not echo Proxy-State (RFC 2865 §5.33), which breaks proxies. It is not exploitable.
- LD-24: Paged search lets a client read past SearchResultLimit across pages. That is standard LDAP behaviour, but it means the limit does not limit enumeration.
- LD-25: When every RADIUS client is deleted, the client from the environment comes back into force, with a default network of 127.0.0.0/8.
- LD-26: LDAP server settings changed in the UI take effect only after a restart. Admins may think a tightened setting already applies.

---

### Previous fixes verified as holding
- H-1: BER decodeInteger is capped at 4 bytes and signed. A negative messageID drops the connection. handleConnection has recover().
- L-1: sizeLimit <= 0 is treated as the server limit.
- M-1: anonymous binds keep the pre-bind limits.
- L-2: IPv6 is grouped by /64. Pre-bind connections live 60 s and get 20 operations.
- H-2 (partly): the filter is parsed once, with limits of 256 nodes, 8 KiB and depth 16. The snapshot is cached for 5 s. See LD-4 for what remains.
- I-2: no vendorVersion is exposed.
- StartTLS refuses pipelined data and refuses after bind.
- SASL PLAIN is refused over cleartext except on loopback. authzid cannot impersonate another user.
- M-2: the real client address is used, and the bind limiter is in memory.
- RADIUS: Message-Authenticator is required on Access-Request and added to replies. Clients reload every 10 s (L-3). A replay cache exists (L-4, but see LD-5). Logging has a global limit (L-5).
- L-6: secret attributes (including ;binary options) are not imported.
- L-9: imports per user are bounded.
- C-1/F-28: changing the URL, StartTLS, bind DN or CA of an LDAP source requires re-entering the secret. The same holds for a RADIUS server change and an app-SCIM base URL change. Templates never render secrets.
- M-3/M-4: LDAP sync checks for rename and email clashes.
- Z-11: SCIM source guards (no re-enable, admins not disabled, 50% hold, role-granting groups kept).
- Z-2: LinkRADIUSUser uses requireAffectsUser.
- Z-5: SCIM user updates are limited to users SCIM provisioned, and the ceiling applies.
- C-7: webhook URLs are sealed and errors redacted.
- safehttp: the IP is checked at dial time (safe against DNS rebinding), redirects are not followed, proxy settings from the environment are ignored, NAT64 and 6to4 are handled, and HTTP clients cannot reach loopback.
- scimclient: the URL is stripped from transport errors, bodies are capped at 1 MiB, TLS is verified, and the token is sealed with AAD.
- mailer: headers are checked for CRLF, the body is quoted-printable, PlainAuth requires TLS, and STARTTLS is mandatory.
- radiussource: the response authenticator is validated and Message-Authenticator is required.
- ldapsource: TLS 1.2 or later with verification. Plain ldap:// is allowed only to loopback. Filters and DNs are escaped with EscapeFilter and EscapeDN. Empty passwords are refused. InsecureSkipVerify is refused. ldapi uses an EXTERNAL bind through ConnectorDialer.
- RADIUS challenge state is 192 bits, stored hashed, single use and bound to the client.
- Inbound SCIM: request bodies are capped at 1 MiB and filters must match a strict regex.

### Areas examined and found clean (apart from the findings above)
- ldapserver BER parsing: lengths, nesting, integer decoding, and the paged-results control cookie.
- ldapserver ACL: anonymous binds and pre-bind limits, bind-group enforcement, connection caps.
- RADIUS packet parsing: attribute lengths, EAP-Message rejected, Message-Authenticator HMAC compared in constant time.
- The webhook signing and delivery path.
- mailer header and address encoding.
- The scim package: request parsing, filter regex and PATCH path handling.
- The LDAP scheduler's leases (ClaimDueLDAPSource and FinishLDAPSourceSync use conditional updates, with no double-run race found).
- The LDAP missing-user mass-disable guard (ldapGuardTrips).
- Authorization on the admin endpoints in httpserver/{ldap,radius,radius_policy,scim_admin,sources,directory}.go. Each checks a right, apart from the ceiling gaps noted above.

Throwaway tests: four zz_audit_ldap_test.go files were created to reproduce LD-1, LD-3, LD-4, LD-5 and LD-6, and have been deleted. `git status` shows only other auditors' untracked files: internal/httpserver/zz_audit_authn_test.go, internal/passkey/zz_audit_authn_test.go and internal/store/zz_audit_authn_test.go.

---

## Appendix B: NativeSSO audit: authentication, sessions and account security (HEAD 6fac661)

Scope: internal/httpserver (server, account, recovery, passkeys, login_challenge, idle, cookies, signin_methods, session_settings, attempts, clientinfo, policies/step-up, access, apiaccess, social/saml link), internal/store (users, usersessions, mfa, passkeys, recovery, risk, user_api_tokens, session_settings, store.go Authenticate/sessions, username, proxy session binding), internal/password, internal/mfa, internal/passkey, internal/ratelimit, internal/clientaddr, static/passkeys.js, static/ui.js, and the sign-in templates.

Method: the code was read in full, and five findings were reproduced with throwaway tests (zz_audit_authn_test.go in store, passkey and httpserver). The tests were deleted afterwards and `git status --porcelain` is empty.

---

#### AU-1 · High · Confirmed by test — Concurrent requests get past the password and second-factor lockouts
**Where:** `internal/store/risk.go:117-138` (LoginBlocked, then RecordLoginFailure later), `internal/httpserver/server.go:793-810`; `internal/store/mfa.go:128-145` (secondFactorBlocked COUNT, then verify, then INSERT); `internal/httpserver/attempts.go:11-24, 43-53`; same pattern in `store.go:296-313` (serviceLoginBlocked / recordServiceFailure).
**What:** every budget is check-then-act. The count is read, the credential is checked (Argon2 plus the 500 ms timing floor for passwords), and only then is the failure written. Requests that run at the same time all see the old count. `/login`, `/login/mfa`, `/step-up/totp` and `/login/passkey/finish` have no in-memory token bucket (`hardening.go:20-38`), so the database count is the only limit.
**Proof:** 60 concurrent password guesses from one address were all evaluated (the per-pair limit is 5, the per-IP limit 40). 300 concurrent wrong TOTP codes for one user: 197 were evaluated (the limit is 10).
**Attack:** with a phished or stuffed password, an attacker sends bursts of a few hundred to a few thousand `/login/mfa` requests every 15 minutes (a new MFA challenge is free once the password is known). About 3 in 10^6 codes are valid in each window, so the attacker reaches a usable success rate in days instead of decades. Password spraying and guessing are likewise limited only by Argon2 throughput, not by the lockout. The same applies to re-verification on `/account/password` and the account-security forms, and to RADIUS MFA.
**Fix:** reserve the attempt atomically before checking: insert a pending failure row (or `UPDATE counter ... RETURNING`) inside the transaction, count including it, and delete or mark it success afterwards. Alternatively, serialise per key with an in-process mutex plus a DB-level advisory lock. Also add token buckets (`ratelimit`) per IP or /64 and per user for `/login`, `/login/mfa`, `/login/challenge`, `/step-up/totp` and `/login/passkey/finish`.

#### AU-2 · Medium · Confirmed by test — One shared attempt table lets anyone lock a user's second factor, MFA sign-in from an address, or API access from an address
**Where:** `server.go:793,810` record any submitted username. Internal budgets use the same `login_attempts.username` column with prefixes:
- `"mfa:"+userID` (`store/mfa.go:134,143`);
- `"factor:"+userID` (`httpserver/attempts.go:44`);
- `"mfa:"+ip` (`server.go:899`, `attempts.go:26-29`);
- `"bearer:"+ip` (`api.go:103`, `attempts.go:32`, also used by SCIM `scim.go:65` and `sources.go:384`).

**What:** `/login` with username `mfa:<victim-uuid>` inserts rows that `secondFactorBlocked` counts. User IDs are the OIDC `sub` (`oidc/tokens.go:38`), so every relying party knows them.
**Proof:** 10 failed anonymous `/login` posts from two addresses with username `mfa:<admin id>` made the victim's correct TOTP fail with "too many failed verification attempts". 40 posts with `bearer:203.0.113.50` blocked API bearer authentication from 203.0.113.50 for about 15 minutes.
**Impact:**
- **Targeted lockout:** a TOTP user can be locked out of sign-in, step-up, RADIUS MFA, MFA disable and password change indefinitely, renewed every 15 minutes. This undoes the A-6 fix ("known networks not lockable").
- **Address-wide lockout:** `mfa:<NAT-ip>` blocks every MFA sign-in from a company's NAT address.
- **Automation lockout:** `bearer:<ip>` blocks SCIM and API automation from a known server address.

**Fix:** keep internal budgets out of user-controlled space: a separate `kind` column, or separate tables, for factor, bearer and MFA failures. Count only rows of that kind. Refuse or normalise `/login` usernames that contain the reserved prefixes.

#### AU-3 · Medium · Confirmed in code — Application (outpost) sessions outlive the IdP idle timeout
**Where:** `internal/store/proxy.go:247-252` (ProxySessionUser checks only `sessions.expires_at`), `internal/store/session_settings.go:35-73` (idle sessions are deleted only when touched), with no reaper of idle sessions (grep: `session_idle` is used only there). The comment at `proxy.go:185` promises "its idle ... expiry ends the application session".
**Attack:** on a shared or kiosk machine, the user signs in to a forward-auth app and walks away. The IdP session is idle-expired but never touched, so its row stays, and the app session keeps working until the absolute lifetime (up to 31 days for the IdP and `SessionHours` for the app).
**Fix:** join `session_idle` in ProxySessionUser and apply the idle timeout. Delete idle-expired sessions in the cleanup task.

#### AU-4 · Low · Confirmed in code — A-16 fix incomplete: any same-site request resets the idle clock
**Where:** `server.go:709-719`. Only `/session/activity` requires the CSRF header, but `TouchSessionIdle` runs for every path, including `/static/app.css` and `/`.
**Attack:** a sibling subdomain (the threat in A-16) embeds `<img src="https://sso.example.com/static/app.css">` on a timer. Lax cookies are sent on same-site subresource requests, so the session never idles out.
**Fix:** count activity only for top-level navigations or same-origin requests (`Sec-Fetch-Site: same-origin|none` and `Sec-Fetch-Mode: navigate`), plus the CSRF-checked activity endpoint. Never count it for `/static/*`.

#### AU-5 · Low · Confirmed by test — The passkey decoy oracle can be used to forge signed anonymous CSRF tokens
**Where:** `cookies.go:167-176` (`csrfMAC` = HMAC(key, random32), no label) and `cookies.go:199-208` (`decoyCredentialID` returns the full HMAC(same key, "decoy-credential:"+name)).
**What:** a 15-byte username makes the decoy message exactly 32 bytes. Its MAC, truncated to 16 bytes, is a valid token: `validSignedToken` accepted the forged value in a test. That defeats the second A-7 defence (signed tokens), which matters wherever the `__Host-` prefix isn't applied (HTTP issuers). With HTTPS and `__Host-`, planting is still blocked.
**Fix:** use a separate derived key per purpose, or put a purpose label in every MAC input.

#### AU-6 · Low · Confirmed in code — The "known network" exemption removes the per-user limit for anyone on the same /24 or /48
**Where:** `store/risk.go:23-35, 95-127`.
**What:** after one successful sign-in from a /24 (IPv4) or /48 (IPv6), the 20-per-user cap no longer applies to that whole range. Only per-pair (5) and per-address (40) limits remain, and IPv6 is keyed per /64, so a /48 gives 65,536 fresh keys. The block message also reveals whether the user has signed in from the attacker's network.
**Fix:** keep a (higher) per-user cap on known networks. Base the exemption on a device cookie set after full sign-in, not on the network.

#### AU-7 · Low · Confirmed in code — A-11 is only partly fixed: passkey begin still distinguishes accounts that have passkeys
**Where:** `passkeys.go:114-136`.
**What:** real users get their real credential IDs (any number, any length). Unknown users, and users without passkeys, get exactly one 43-character HMAC ID. The count and the formats reveal which accounts have passkeys and leak stable credential IDs.
**Fix:** always return the same number of IDs derived by HMAC for unknown names, or drop the username path in favour of discoverable sign-in only.

#### AU-8 · Low · Confirmed in code — Sign-in and step-up passkey challenges are interchangeable, and anonymous begin stores rows
**Where:** `passkeys.go:131`, `policies.go:192`, `store/passkeys.go:19-41` (both use ceremony "authentication").
**What:** an assertion made for a step-up challenge can be redeemed at `/login/passkey/finish` to create a new full session. `/login/passkey/begin` with a real username stores a row per request, limited only per IP or /64 (30 burst, then 0.5/s), so table growth is unbounded.
**Fix:** use separate ceremonies (`login`, `stepup`), and bind step-up challenges to the session hash. Cap stored challenges per user.

#### AU-9 · Low · Confirmed in code — Pending sign-in steps survive a password change
**Where:** `store/users.go:18-27`. `revokeUserCredentials` leaves `mfa_login_challenges` (10 minutes), `passkey_challenges`, `radius_source_challenges`, `oidc_authorization_codes` and `proxy_logins` in place.
**Attack:** an attacker who phished the password and holds an MFA challenge cookie can still finish with a relayed code after the victim changes the password.
**Fix:** delete these rows for the user in `revokeUserCredentials`.

#### AU-10 · Low · Confirmed in code — A sign-in success is recorded before the second factor
**Where:** `server.go:814`, `login_challenge.go:55`.
**What:** a correct password alone writes a success row (the audit trail shows a successful login), resets the per-pair counter and makes the attacker's network "known" (AU-6), even though MFA was never completed.
**Fix:** call RecordLoginSuccess after the session is created. Record "password accepted, MFA pending" separately.

#### AU-11 · Low · Confirmed in code — The reset endpoint does Argon2 work before checking the token
**Where:** `store/recovery.go:110-112`. `password.Hash` runs before the token lookup.
**What:** invalid tokens cost a 64 MiB Argon2 run and an Argon2 slot (`password.go:24`), which delays real sign-ins.
**Fix:** validate the token first, then hash.

#### AU-12 · Low · Confirmed in code — Blocked sign-in attempts write unbounded audit rows and notifications
**Where:** `server.go:797`; `store/notifications.go:155-212`.
**What:** every blocked attempt inserts an audit event and fans out to matching notification rules (email or webhook), with no cap.
**Fix:** rate-limit or aggregate `auth.login_blocked`, and add a token bucket on `/login`.

#### AU-13 · Low · Confirmed by test — Unbounded recursion in the WebAuthn CBOR decoder
**Where:** `internal/passkey/passkey.go:415-492` (arrays, maps and tags recurse with no depth limit).
**What:** a signed-in user with a valid registration challenge can send a deeply nested attestation object. One request used about 256 MB of goroutine stack, and a few concurrent requests exhaust memory.
**Fix:** a depth limit of about 16, and reject indefinite or excessive nesting.

#### Info
- **AU-14:** no security email when MFA is disabled, a passkey is deleted, "always MFA" is relaxed, or a social or SAML identity is unlinked. Adding a factor does send one (`account.go:72-94, 186-198`; `passkeys.go:215-232`; `social.go:76-88`). Notify on removals too.
- **AU-15:** there is still no admin or CLI "reset MFA / remove passkeys / unlink identities" action for incident response. A password changed in the directory doesn't end NativeSSO sessions or tokens of LDAP-linked users (consider checking `pwdLastSet` during sync).
- **AU-16:** personal API tokens last up to 24 hours regardless of the admin policy's MFA max-age (`apiaccess.go:59-87`). Cap the lifetime at the remaining MFA freshness.
- **AU-17:** discoverable-challenge replay markers are deleted at `expires_at<=now` while verification accepts `now==expires`, and nodes with clock skew widen this window (`store/passkeys.go:192, 221`). Replay still needs a captured assertion, so the impact is negligible. Keep markers for expiry plus a margin.
- **AU-18:** `flash` and `nativesso_idle_hint` aren't host-prefixed, so a sibling subdomain can plant toast text (rendered with textContent, so content spoofing only) (`server.go:1181`, `ui.js:354-373`).
- **AU-19:** the session cookie is persistent (`MaxAge` = lifetime, up to 31 days) (`server.go:1178-1180`). Consider a browser-session cookie as an option.
- **AU-20:** the password policy is length ≥ 12 only, with no breached or common-password check. Admin-created usernames aren't run through `NormalizeUsername` (`server.go:1005`, `store.go:583`).

---

### Previous fixes verified
- **A-2 / A-3 / A-12:** proof is required for TOTP begin, passkey registration and deletion, social and SAML link, relaxing "always" and API tokens. A password is never accepted when TOTP is enabled, and passkey-only users need a passkey within 10 minutes.
- **A-4:** `/account/api` falls under the admin policy and RequireAdminMFA.
- **A-7:** `__Host-` prefixing works, and unprefixed protected cookies are dropped. (The HMAC half is weakened by AU-5.)
- **A-8:** passkey sessions use the configured lifetime.
- **A-9:** "sign out others" also deletes OIDC and API tokens.
- **A-13:** the stateless discoverable challenge holds up:
  - its key is purpose-specific;
  - it carries an expiry and is accepted only at `/login/passkey/finish`;
  - origin and RP ID are checked;
  - it is marked used atomically (`ON CONFLICT DO NOTHING`, then the affected-row check);
  - the userHandle must match the credential owner;
  - the base64url encoding fixed in #112 is correct.
- **A-14:** reset tokens die on an email change, disable or password change.
- **A-15:** step-up rotates the session token and CSRF token.
- **A-16:** the activity endpoint needs the CSRF header (but see AU-4).
- **A-17:** the timing floor is applied to sign-in and to forgot-password.
- **A-1:** the placeholder-password cleanup now covers every account.
- **M-2 / A-10:** the real address is used and IPv6 is grouped by /64 (but see AU-2 and AU-6).

### Areas found clean
- **Session tokens:** 256-bit, stored as SHA-256. Every sign-in issues a new token, the old cookie's session is deleted on sign-in, and lookups require an active user.
- **CSRF:** session CSRF on every state-changing POST, and logout is POST with CSRF.
- **Redirects:** `safeNext` is used for every `next`/`rd` (`http.Redirect` cleans paths, and the JSON redirects are same-origin).
- **TOTP:** 160-bit secret, ±1 step, the counter blocks replay, and seeds are encrypted bound to the user ID.
- **Recovery codes:** 80-bit, hashed, single use, and the update is atomic.
- **Password reset:** 256-bit hashed token, 30 minutes, single use with an atomic update, link built from the issuer (not the Host header), 2-minute cooldown, and it revokes credentials.
- **WebAuthn:**
  - exact origin, `crossOrigin` refused, RP ID hash checked, UP and UV required;
  - only "none" attestation, ES256 point checked on the curve;
  - counter regression rejected, and challenges are single use with an atomic delete.
- **RADIUS web challenge:** single use and short-lived.
- **Forwarded headers:** honoured only from trusted proxies, using the rightmost untrusted hop.
- **Templates:** no unsafe casts, and `ui.js` uses textContent.
- **Setup:** `/setup` can't create admins.
- **Users disabled by sync:** directory and SCIM sync disables revoke credentials.

---

## Appendix C: NativeSSO federation-protocol audit (OIDC, SAML IdP/SP, social login, outpost/proxy)

HEAD: master 6fac661. Scope: internal/oidc, internal/saml, internal/socialoidc, httpserver/{oidc,saml,saml_debug,saml_source,samlreplay,social,outpost,form_action,cookies}.go, static/saml-post.js, store/{oidc,saml*,social,app_access,proxy}.go, authorize/saml_post templates. Each finding was checked against the code. One throwaway test (`internal/saml/zz_audit_fed_test.go`) proved FE-1 and checked etree comment handling. It has been deleted, and `git status` no longer lists it. The other `zz_audit_*` files in the tree belong to other auditors.

---

### FE-1 · Medium · Confirmed by test: the redirect-signature check verifies a SAMLResponse, but the handler acts on an unsigned SAMLRequest (bypass of the S-1 fix)

**Where:** `internal/saml/logout.go:166-175` (`VerifyRedirectSignature`), `internal/httpserver/saml.go:33-36` (`verifySAMLRequest`), `:50-54` (`samlMessage`), `:64`, `:248`.

**What:** `VerifyRedirectSignature` decides which message it checks from the query: if a `SAMLResponse` parameter is present, it rebuilds the signed string as `SAMLResponse=…&RelayState=…&SigAlg=…`. `samlSSO` and `samlSLO` then read `params["SAMLRequest"]`. `RedirectParams` rejects repeated or encoded names, but it does not reject a query that carries both `SAMLRequest` and `SAMLResponse`. So `SAMLRequest=<forged, unsigned>&SAMLResponse=<SP-signed>&[RelayState=…]&SigAlg=…&Signature=…` passes, and the forged request is acted on.

**Proof (throwaway test):** a Signature over `SAMLResponse=legit&SigAlg=rsa-sha256` was made with the SP key, and a deflated forged `LogoutRequest` (ID `_forged`, NameID `victim`) was added as `SAMLRequest`. `VerifyRedirectSignature` returned nil, and `RedirectParams(q)["SAMLRequest"]` decoded to the forged request.

**Attack:** the attacker needs one redirect-binding `SAMLResponse` signed by a target SP's key. Examples:
- a LogoutResponse that the SP sends to any IdP it federates with (many SPs use one key for every IdP);
- one captured from logs or history.

With it, the attacker forges fresh LogoutRequests with any ID, IssueInstant and Destination, and any number of them, so the replay cache and freshness checks pass. A GET link then signs out any victim (CSRF logout), which defeats F-12 and S-2/S-3. On `/saml/sso` they can also forge AuthnRequests for an SP that requires signed requests: any registered ACS, ForceAuthn/IsPassive, InResponseTo.

**Fix:** in `VerifyRedirectSignature`, take the expected message name from the caller ("SAMLRequest" for /sso and /slo) and refuse a query that contains the other one. Better still, return the verified message and RelayState from the verifier and act only on those.

### FE-2 · Medium · Likely: social login has one shared callback and no `iss` check, so a mix-up attack (code injection) takes over accounts

**Where:** `internal/httpserver/social.go:33` (`socialRedirectURI` is the same for every source), `:98-128`; `internal/socialoidc/socialoidc.go:82-89, 92-118`.

**What:** every social source uses `/login/social/callback`. The callback picks the source from the stored state, not from where the code came from, and the RFC 9207 `iss` parameter is never checked.

**Attack:** one configured social source is malicious or compromised; call it A. B is an honest source that some victims have linked.
1. The victim clicks "Sign in with A". NativeSSO sends them to A with state S_A, PKCE challenge C_A and nonce N_A.
2. In its own browser, the attacker starts "Sign in with B" at NativeSSO. It gets cookie and state S_B, nonce N_B and challenge C_B. It does not finish.
3. A redirects the victim to B's authorize endpoint with NativeSSO's B client_id, `redirect_uri=/login/social/callback`, `state=S_A`, `code_challenge=C_B` and `nonce=N_B`. The victim is usually signed in at B already.
4. B returns `code=X` to the shared callback with state S_A. NativeSSO maps S_A to source A and posts X and the verifier to A's token endpoint, so A learns X.
5. The attacker calls `/login/social/callback?code=X&state=S_B` with its own S_B cookie. NativeSSO redeems X at B, with its own client secret and V_B (which matches C_B). It gets the victim's ID token with nonce N_B and signs the attacker in as the victim's NativeSSO account. MFA still applies if the victim has a factor enrolled.

**Fix:** give each source its own redirect URI (`/login/social/callback/{source_id}`) and require it to match the state's source. Also check the `iss` response parameter when the provider advertises `authorization_response_iss_parameter_supported`. Cache discovery documents.

### FE-3 · Medium · Confirmed in code: JIT usernames come from attacker-controlled claims, can squat directory names, and one clash aborts the whole LDAP sync, including deprovisioning

**Where:**
- `store/social.go:212-225` (`socialUsername` uses `preferred_username`, or else the email local part);
- `store/social.go:315-329`; `store/saml_source.go:248-262`;
- `store/ldap_sources.go:161-168` (`return fmt.Errorf("cannot import LDAP user %q because a local username already exists")` inside the sync transaction);
- `store/store.go:328-340` (RADIUS JIT only runs when the name does not exist locally).

**What:** for a social source with `allow_create`, the new account's username is whatever `preferred_username` the IdP sends. Many providers let the user choose it (GitLab, GitHub-style providers, Keycloak with username editing). Only the email domain is checked.

**Attack:**
- **Squatting a future username.** The attacker takes the username of a directory user who has not been imported yet, for example a new hire's `jdoe`, or `ceo`. Forward-auth and proxy apps receive `Remote-User: jdoe`. SAML `uid` and OIDC `preferred_username` carry it too. Downstream apps keyed by username treat the attacker as that person.
- **Breaking the directory sync.** The next LDAP sync of that name returns an error inside the transaction, so the whole sync rolls back. No new users are imported, attribute and group changes stop, and users removed from AD are no longer disabled. Terminated employees keep access until an administrator notices.
- **Blocking a RADIUS user.** RADIUS JIT never provisions the real user, because the name already exists.

**Fix:**
- Do not use IdP-supplied names verbatim. Prefix JIT usernames per source (`gl-jdoe`), or derive them from the subject.
- Refuse names that exist in any connected directory.
- Make the LDAP sync skip and report a clashing entry instead of aborting the transaction.

### FE-4 · Medium · Confirmed in code: group names are joined with "," into `Remote-Groups` and `X-NativeSSO-Groups`, so a crafted group name injects groups

**Where:** `internal/httpserver/outpost.go:105-112` (`strings.Join(groups, ",")`; `cleanHeader` only removes CR/LF); `store/directory.go:209-213` (`CreateGroup` accepts any non-empty name, commas included). LDAP-synced and SCIM groups keep the directory's names.

**Attack:** someone who can name a group and join it creates `staff,app-admins`:
- a `groups.write` delegate (the group confers no NativeSSO rights, so the privilege ceiling allows it);
- a directory admin of an OU;
- a SCIM source.

The header becomes `Remote-Groups: staff,app-admins`. An app behind forward-auth or proxy mode that splits on "," and authorizes on `app-admins` (Grafana, the Authelia/Authentik header convention, and others) grants admin rights. SAML and OIDC are not affected, because they send groups as separate values.

**Fix:** reject `,` (and control characters) in group names at creation, rename and sync, or encode each name (percent-encode, or JSON). Document the header format.

### FE-5 · Medium · Confirmed in code: the SAML IdP releases unverified email addresses as the NameID and the `email` attribute

**Where:** `internal/httpserver/saml.go:358-365` (NameID format "email" uses `user.Email`); `:539-543` and `:551-552` (default and mapped `email` attribute). Email verification (`store/email_verified.go`) is recorded only for social/SAML JIT users or when an admin marks it. LDAP-synced and admin-entered addresses are unverified.

**What:** OIDC sends `email_verified=false` for these addresses. SAML has no such signal: the SP receives the address as an authoritative NameID. M-4 stopped two NativeSSO accounts from sharing an address. It does not stop an account from holding an address that belongs to someone outside NativeSSO.

**Attack:** a directory user with self-write on `mail` (default in OpenLDAP/389-DS), or a `users.write` delegate, sets an address such as `owner@corp.com` that no NativeSSO account uses. That address is, for example, the SaaS tenant owner's login or an external contractor's. Every SP with NameID format "email" logs the attacker into that person's SP account.

**Fix:** for the "email" NameID format, refuse the assertion or fall back to persistent when the address is not verified. Add a per-SP option "release only verified email". Treat directory-synced addresses as verified only for a source marked authoritative, like S-11 for SAML sources.

### FE-6 · Low · Confirmed in code: the SAML-source state cookie is not `__Host-`, so a sibling subdomain can plant it for login CSRF (A-7 fix incomplete)

**Where:** `internal/httpserver/cookies.go:34-38` (`nativesso_saml_state` is exempt from the prefix); `saml_source.go:24-31` (Path `/saml/sp/`, SameSite=None) and `:116-121` (the only binding is cookie == RelayState).

**Attack:**
1. The attacker starts `/login/saml/{id}`, receives state S, signs in at the IdP as itself, and keeps the SAMLResponse.
2. From any sibling subdomain (XSS, or a hostile app), it sets `nativesso_saml_state=S; Domain=.example.com; Path=/saml/sp/` in the victim's browser.
3. It auto-posts SAMLResponse and RelayState S to `/saml/sp/{id}/acs`.

The victim is now signed in to NativeSSO, and therefore to every app, as the attacker. The social state cookie is prefixed and safe.

**Fix:** use `__Host-nativesso_saml_state` with Path=/ (SameSite=None, Secure). Alternatively, HMAC-bind the RelayState to a value in a `__Host-` cookie.

### FE-7 · Low · Confirmed in code: OIDC `prompt=login` and `max_age` are dropped from the return URL and never enforced

**Where:** `internal/httpserver/oidc.go:142-158`.

**What:** to avoid a GET logout (S-3), the handler sends the user to `/login?next=/oauth2/authorize?...` with `prompt` and `max_age` removed. The old session stays valid. Anyone at the browser, or the user, can open the `next` URL without signing in and gets a code with the old `auth_time`. SAML ForceAuthn does not have this problem: it keeps ForceAuthn and requires a sign-in within the last minute.

**Impact:** RPs that use `prompt=login` or `max_age` for re-authentication before sensitive actions are bypassed unless they check `auth_time` themselves. `prompt=login` gives them no reliable way to check.

**Fix:** keep the requirement in the return URL, for example a signed `login_after=<unix>` marker or `max_age`. Issue the code only if `session.AuthenticatedAt` is newer than the request, as ForceAuthn does.

### FE-8 · Low · Confirmed in code: the S-6 fix is incomplete; app delegates still release organisation group data without `users.read`

**Where:** `store/privilege.go:286-293` gates only the `groups`, `is_admin` and directory mapping sources. `store/oidc.go:135-162` (`SetOIDCClientScopes`) lets any holder of `applications.write` on one client add the `groups` scope. `ResolveClaims` (`store/oidc.go:642-644`) then emits every group name. Clients without a scope row (`ScopesRestricted=false`) get `groups` anyway. The SAML default attribute set (`httpserver/saml.go:538-543`) also sends `groups` for any SP with no mappings.

**Fix:** require `users.read` to grant the `groups` scope. Send `groups` in the SAML default set only when the SP's creator holds `users.read`, or drop it from the default set.

### FE-9 · Low · Likely: a claim mapping can replace `email` while `email_verified` stays true

**Where:** `internal/oidc/tokens.go:41-55`. `email` and `email_verified` are set from the user, then extras "may replace profile claims", `email` included. `store/oidc.go:651-668` (sources `email`, `ldap_attribute` and others).

**Attack:** a client has a mapping `email ← ldap_attribute mail` (or any user-writable attribute) and a user whose verified primary address differs. The ID token carries the attacker-chosen `email` with `email_verified: true`, and RPs that link accounts by verified email are taken over. Userinfo overrides the other way round (`httpserver/oidc.go:442-458`), so the two disagree.

**Fix:** add `email` and `email_verified` to `reservedClaims`, or drop `email_verified` whenever `email` is mapped.

### FE-10 · Low · Confirmed in code (impact depends on the upstream): proxy mode strips only `X-NativeSSO-*` and `Remote-*`; other identity headers from the client reach the upstream

**Where:** `internal/httpserver/outpost.go:114-121, 377-393`.

**What:** `X-Forwarded-User`, `X-Forwarded-Email`, `X-Forwarded-Preferred-Username`, `X-Auth-Request-User`, `X-Remote-User`, `X-WEBAUTH-USER` and `X-Forwarded-Groups` pass through unchanged. An upstream configured with any of these common trusted-header names, rather than NativeSSO's, can be told by any signed-in user that they are someone else.

**Fix:** strip a deny-list of well-known identity headers, or make the header names configurable per app and strip them.

### FE-11 · Low · Confirmed in code: app sessions and refresh tokens do not re-check the app's sign-in requirement or accepted methods

**Where:** `httpserver/access.go:428-431` (`tokenAccessAllowed` checks only `decision.Allowed`); `outpost.go:214-222` and `:358-366` (`ProxyUserAllowed`).

**What:** after an admin raises an app to "MFA" or "passkey", or limits its sign-in methods, existing outpost sessions (up to 720 h, tied to the IdP session) and OIDC refresh tokens (sliding 30 days) keep working.

**Fix:** store the assurance of the issuing session with the proxy session or refresh token, and compare it with the current requirement on each use or refresh.

### FE-12 · Low · Confirmed in code: the token and revoke endpoints accept `client_secret`, `code` and `refresh_token` in the URL query

**Where:** `internal/httpserver/oidc.go:296-299, 309, 325, 360-363, 369` (`r.FormValue` merges the query string into POST).

**Impact:** RFC 6749 §2.3.1 forbids this. Secrets end up in proxy and access logs.

**Fix:** read only `r.PostForm`, and reject requests that carry those parameters in the URL.

### FE-13 · Low · Confirmed in code: a global `applications.write` holder can redirect any SP's assertions and any client's codes, and so impersonate any user (administrators included) at those apps

**Where:** `httpserver/saml.go:135-139, 129-132`; `store/saml.go:447-485` (ACS and entity ID of any SP, signing cert removable); `httpserver/oidc.go:571-582`.

**Attack:**
1. The attacker adds its own ACS to an SP, or removes the SP's request-signing certificate.
2. It sends an administrator `/saml/sso?SAMLRequest=<unsigned request naming that ACS>`. The admin's browser silently posts the admin's assertion to the attacker.
3. The attacker replays the assertion to the real SP.

This sits outside the store's privilege ceiling ("nobody affects more than they hold").

**Fix:** require a fresh admin step-up, or a notification and audit alert, for ACS, redirect-URI and certificate changes. Possibly: changes to an app that admins use need admin rights.

### FE-14 · Info · Confirmed in code: the SAML IdP ignores RequestedAuthnContext, and OIDC has no acr/amr

**Where:** `internal/saml/saml.go:214` always asserts `PasswordProtectedTransport`, even after MFA or a passkey. `RequestedAuthnContext` and `acr_values` are ignored.

**Impact:** SPs and RPs cannot ask for or verify MFA through the protocol. An SP that sends `RequestedAuthnContext` (MFA, exact) gets a password assertion instead of an error.

**Fix:** emit `amr`/`acr` and a correct AuthnContextClassRef. Honour or refuse the requested context.

### FE-15 · Info · Confirmed in code: SAML-source identities are keyed on the raw NameID, with no format or qualifier

**Where:** `store/saml_source.go:190-216`.

**What:** with transient or email-format NameIDs, an address the IdP later reassigns signs the new holder into the old account.

**Fix:** require a persistent NameID, or store Format and NameQualifier and refuse transient.

### FE-16 · Info: smaller issues

- Unsigned SLO still redirects to the SP's SLO URL with an attacker-chosen RelayState, and the SLO RelayState has no length cap (SSO caps it at 512). `httpserver/saml.go:64, 120`.
- An unregistered ACS error lists all of the SP's registered ACS URLs to unauthenticated callers. `saml.go:305`.
- `/outpost.nativesso/sign_out` is GET (CSRF logout of an app). `outpost.go:184, 317`.
- `outpostAuthorize` completes silently for any attacker-supplied state. The code travels in the URL (and app proxy logs), so a leaked code plus the attacker's own state cookie gives an app session (code injection). `outpost.go:257-285`.
- Concurrent redemption of the same code (PostgreSQL, READ COMMITTED) makes the second call fail with "already consumed" without revoking the first call's tokens. `store/oidc.go:261-268`.
- The blueprint passes an empty issuer to `CreateProxyApp`, which skips the "not on the NativeSSO host" check (CLI only). `blueprint/blueprint.go:401`; `store/proxy.go:39`.
- The persistent NameID and OIDC `sub` are the global user ID, the same at every app (cross-app correlation).
- Discovery and JWKS are fetched on every social login and callback (no caching). This adds latency, and an IdP outage blocks sign-in.

---

### Previously reported items still open (re-verified at HEAD)

- **F-16:** no refresh-token reuse detection or family revocation. `RotateRefreshToken` (`store/oidc.go:331-382`) deletes the old token, and a replayed one only gets `invalid_grant`. Each rotation also gives a fresh 30 days, so a stolen public-client refresh token lives indefinitely alongside the real one.
- **F-17:** no `end_session_endpoint`, front- or back-channel logout, or SAML SLO propagation. OIDC tokens are not bound to the IdP session; sign-out leaves refresh tokens valid. Password change and "sign out others" do revoke them (`users.go:21`, `usersessions.go:73`).
- **F-20:** no `azp` or `sid` in ID tokens.
- **S-2 residual:** the request-ID replay cache is per process (`samlreplay.go:23-24`), as documented.

### Previous fixes verified OK

- **S-1:** encoded or repeated names are refused (`RedirectParams`), and handlers read only the strictly parsed query. The gap is FE-1 (message-type confusion).
- **S-2:** IssueInstant ±5 min and Destination are checked. Request IDs are consumed at issuance, and the signed start cookie is bound to SP and ID.
- **S-3:** `prompt=login`, `max_age` and ForceAuthn no longer end the session on GET. FE-7 is the downside.
- **S-4:** ID-token profile and email claims follow scope. **S-5:** per-client scope allow-list, re-checked on refresh.
- **S-6:** fixed for mappings only (see FE-8).
- **S-7:** `;`, `%25`, `%2e`, `%2f`, `%5c`, `//` and dot segments are refused, and the origin match is normalised.
- **S-8:** used codes are remembered, and reuse revokes the client's tokens for that user.
- **S-9:** userinfo fails closed. **S-10:** nil check on DigestValue. **S-11:** per-source email trust, required for JIT.
- **F-09, F-10, F-11, F-12, F-14** hold (FE-1 aside). **F-18** holds.
- **Z-4:** key stage, activate, import and generate need an administrator in the store (`requireAdminActor`).
- **Z-10/F-26:** outpost sessions are bound to the approving IdP session (`proxy_session_origin`).
- **A-7:** `__Host-` cookies for session, CSRF, social state, SAML start and outpost. Gap: the SAML state cookie (FE-6).
- **C-13/F-13:** SAML debug redacts SignatureValue and DigestValue, keeps 4 h and 500 rows, admin only.
- **F-04:** JIT never links by email; unverified or taken addresses are not stored.

### Areas found clean

- **OIDC authorize:**
  - The client and exact `redirect_uri` are validated before any redirect.
  - Only https, or http on loopback, without fragment or userinfo.
  - `state` required; S256 PKCE, 43 characters, with no downgrade (`verifyPKCE`); request objects refused.
  - `iss` returned in the response.
  - Consent needs the session CSRF token, re-validates the whole request, has form-action pinned to the redirect origin and frame-ancestors 'none'.
  - `prompt=none` never shows UI; skip-consent only for confidential clients with mandatory PKCE.
- **Token endpoint:**
  - Constant-time hashed secrets; public clients must send no secret.
  - Codes are 256-bit, 5-minute, bound to client and redirect URI, single use in a transaction.
  - User-active and app-access re-checked; scopes re-checked on refresh.
  - Revocation is limited to the client's own tokens.
- **ID tokens and JWKS:** the algorithm comes from the key; `at_hash` is correct; reserved claims are protected; retired keys stay published for 24 h.
- **socialoidc:**
  - Discovery issuer equality; endpoints pass CheckURL; the egress filter runs at dial time (no DNS rebinding); redirects are not followed.
  - Only RS256/ES256; RSA ≥ 2048; EC on-curve check; kid matching.
  - iss, aud and azp checked; exp with 1-minute skew; nonce required; sub length limited.
- **SAML IdP:**
  - Only registered, active SPs.
  - The ACS must match a registration (normalised origin, exact path, opt-in wildcard with traversal guards).
  - Assertions are signed with exclusive C14N and carry Audience, Recipient, Destination, InResponseTo and a 5-minute lifetime.
  - The POST page has CSP form-action set to the ACS origin, and html/template escaping.
  - AuthnRequests are capped at 64 KiB after inflating; no XXE.
- **SAML SP (sources):**
  - Exactly one Assertion; the signature is checked against the pinned cert; claims are read only from the validated element.
  - Recipient, InResponseTo and NotOnOrAfter required inside the signed assertion; Audience required.
  - SHA-1 refused.
  - Comment injection neutralised: etree `Text()` joins text across comments (test: `"admin@corp.com.evil.com"`).
  - The Ed25519 verifier is narrow and returns the re-parsed canonical bytes.
  - State is single use and bound to a cookie and the source ID.
- **Linking:** needs session, CSRF and re-verification. The callback re-checks that the linking user is the signed-in user. MFA applies after social or SAML sign-in.
- **Outpost:**
  - `X-Forwarded-Host` is trusted only from trusted proxies (last element).
  - The authorize step runs only on the issuer host; state is bound to the app and to a cookie; the code is single use.
  - Return paths go through `safeNext`; outpost cookies are prefixed for https apps and kept from the upstream.
  - The proxy transport uses the guarded dialer.
- **Application access:** new apps are restricted by default, and access is re-checked at token issue, refresh and userinfo.

---

## Appendix D: NativeSSO authorization and admin/web surface audit (HEAD 6fac661)

Scope: internal/httpserver (every route), store privilege ceiling (internal/store/privilege.go) on every write path, API / SCIM / blueprint / automation, branding, policies, deleted users, access, directory, PKI/GPG, templates, static JS, headers/CSP, CORS, redirects, body limits, SQL building, audit integrity. The previous report (SECURITY-REPORT-2026-12-23.md) and docs/SECURITY-FIXES.md were read first; fixed items are not repeated, except where the fix is incomplete or can be bypassed.

Method: I read the code. I confirmed two findings with a throwaway store test (internal/store/zz_audit_authz_test.go), which has since been deleted. `git status` shows it is gone. The other untracked zz_audit_* files belong to other auditors.

Severity scale: Critical / High / Medium / Low / Info. Confidence: Confirmed (shown by test or traced end-to-end in code), Likely, Speculative.

---

### Findings

#### AZ-1 SCIM /Groups write endpoints bypass the group privilege ceiling (escalation to any non-admin permission)
- Severity: High
- Confidence: Confirmed (shown by test)
- Where: internal/store/scim_provider.go:305 (scimApplyMembers), :345 (SCIMCreateGroup), :389 (SCIMUpdateGroup), :440 (SCIMDeleteGroup); routes internal/httpserver/scim.go:272-293 (permission groups.write)
- What: The web and REST APIs add members through store.AddGroupMember / AddGroupChild, which call requireGroupChange. SCIM group writes go through scimApplyMembers and SCIMUpdateGroup / SCIMCreateGroup / SCIMDeleteGroup instead. The only check there refuses groups that grant administrator. There is no requireGroupChange, no ceiling on rename or delete, and no rule limiting the SCIM client to groups it provisioned itself. Audit rows are written with an empty actor.
- Test evidence: a service account holding only groups.write was refused by AddGroupMember ("you cannot grant or change rights you do not hold yourself"). The same account, through SCIMUpdateGroup (PATCH add member), added alice to a group carrying a role with roles.manage. Afterwards HasPermission(alice, roles.manage) returned true. A SCIM rename of an arbitrary non-provisioned group succeeded. SCIMDeleteGroup deleted a role-carrying group that SCIM never created.
- Attack/impact: Anyone holding a SCIM token with groups.write (often handed to an HR system or a third-party connector) can put any account, including their own linked user, into any group that carries roles. That gives every permission short of is_admin: users.write, roles.manage, applications.write, pki.admin, and so on. roles.manage can then be chained further. The same token can delete or rename groups that LDAP or administrators own, which strips access from other users and breaks RADIUS/LDAP group policy. None of this is attributed in the audit log.
- Fix: In scimApplyMembers, call requireGroupChange(ctx, tx, groupID) for add and replace operations. Call the same ceiling check on rename and delete. Restrict SCIM PUT/PATCH/DELETE to groups whose source is this SCIM service (the provisioned flag), as SCIMUpdateUser already does for users. Pass the service-account id or name as the audit actor, using a non-FK column or a synthetic actor (see AZ-6).

#### AZ-2 Group-member and child removal, role deletion, unassignment and service-account deletion have no ceiling; the API's admin-group check is not recursive
- Severity: Medium
- Confidence: Confirmed (code)
- Where: internal/store/directory.go:73 RemoveGroupMember, :90 RemoveGroupChild, :114 DeleteRole, :126 UnassignRole, :678 DeleteServiceAccount (no requireCovers / requireGroupChange / requireAffectsUser). internal/httpserver/apiroutes.go DELETE /groups/{id}/members/{user_id} and DELETE /groups/{id}/children/{child_id} use apiMutableGroup (internal/httpserver/api.go:286), which only checks g.AdminGroup (direct designation, store/directory.go:26). The web handlers use guardAdminGroup with the recursive GroupGrantsAdmin (httpserver/directory.go:533).
- What: Through the API, a holder of groups.write can remove members from, or detach a child group from, a group that grants administrator through nesting (child of an admin group). This demotes administrators. Removal from higher-rights role-carrying groups is not limited at all. roles.manage can unassign roles from users who hold more rights, including other admins' roles, and can delete roles above its own level. service-accounts.write can delete service accounts with more rights than the actor.
- Attack/impact: A delegated operator can deny service to administrators and higher-tier operators by stripping their rights, or can disable automation by deleting a privileged service account. It cannot be used to escalate, but it breaks the "cannot change rights you do not hold" invariant that the ceiling is meant to enforce, and in multi-tenant delegation that amounts to a takeover of the hierarchy.
- Fix: Apply requireGroupChange (or a removal-specific check that the actor covers the group's rights) in RemoveGroupMember and RemoveGroupChild. Use requireCovers on the role in DeleteRole and UnassignRole, and requireCovers on the account's rights in DeleteServiceAccount. Make apiMutableGroup use the recursive GroupGrantsAdmin, as the web path does.

#### AZ-3 Z-8 incomplete: delegated user/group creators choose POSIX uid/gid/home/shell freely
- Severity: Medium
- Confidence: Confirmed (code)
- Where: internal/httpserver/server.go:1007-1011 (createUser passes uid_number, gid_number, home_directory, login_shell); internal/httpserver/directory.go:85 (group gid_number); internal/ldapsource/provision.go:360-384 (values used as given: only 0 means auto and only negative values are rejected), group gid around :482. The Z-8 fix added forbiddenRequestAttributes (provision.go:173-180), which covers extra_attrs only.
- What: A holder of users.write (or groups.write for groups) can provision an LDAP-backed account with uidNumber 0, or a duplicate of an existing user's UID, gidNumber 0/4/10/27 (root/adm/wheel/sudo on common distros), an arbitrary homeDirectory (/root, another user's home) and an arbitrary loginShell. A POSIX group can likewise be created with gidNumber 0 or 10.
- Attack/impact: On every Linux host that consumes the directory through SSSD/nslcd, the new account is root-equivalent or a member of a privileged group (sudo/wheel), or shares file ownership with an existing user. This escalates from directory operator to host root across the fleet, which is exactly what Z-8 was meant to stop.
- Fix: Unless the actor is an administrator, ignore caller-supplied uid/gid/home/shell and allocate from the source's FirstID range. At minimum, enforce uid/gid >= FirstID (and >= 1000), reject numbers already in use, restrict home to the HomeTemplate, and restrict shell to an allowlist.

#### AZ-4 LDAP/RADIUS source retargeting protects only administrators, not delegated higher-rights users or role-carrying groups
- Severity: Medium
- Confidence: Confirmed (code)
- Where: internal/store/ldap_sources.go:600-617 (UpdateLDAPSource: refuses a change of host/base DN only when an admin is linked); internal/store/radius_sources.go:65-75 (same for RADIUS); internal/store/ldap_sources.go:379 (sync holds back only groups that grant admin).
- What: A holder of ldap.manage (or radius.manage) can point an existing source at a directory they control whenever no is_admin user is linked to it. Users linked to that source who hold delegated rights (users.write, pki.admin, roles.manage, and so on) are then authenticated against the attacker's directory. The group-mapping fields (GroupFilter, GroupBaseDN, GroupMemberAttr, GroupNameAttr) and the write-back flags are not in the list of retarget-sensitive fields, so they can be changed with no re-check at all. During sync, membership in role-carrying groups is applied freely; only admin-granting groups are held back.
- Attack/impact: ldap.manage leads to takeover of any non-admin account with more rights than the actor (log in with a password the attacker sets in their own directory). It also leads to escalation by mapping their own entry into a role-carrying LDAP-synced group. RADIUS works the same way for radius.manage.
- Fix: Generalise the guard to "linked users or synced groups whose rights the actor does not cover" (requireCovers over the union of linked users' and synced groups' rights). Add the group-mapping attributes and write-back flags to the retarget-sensitive set. During sync, hold back memberships in any group whose rights the actor does not cover, not only admin groups.

#### AZ-5 Scoped applications.write can map static identity claims (email, email_verified, preferred_username, name) and impersonate any user at the RP
- Severity: Medium
- Confidence: Confirmed (code)
- Where: internal/store/oidc.go:546-547 (reservedClaims does not include email, email_verified, preferred_username, name, given_name, family_name, groups); :567 SetClaimMapping; internal/oidc/tokens.go:48-55 (extra mapped claims overwrite the profile/email claims in the ID token); internal/httpserver/oidc.go setClaimMapping (needs only scoped applications.write@application:ID).
- What: An application owner delegated a single client can add a static claim mapping such as email = "ceo@corp.example" with email_verified = true. Every ID token issued to that client then carries it, whoever signed in. UserInfo still returns the real values, so the two disagree.
- Attack/impact: Many RPs key accounts on email or preferred_username. A delegated app owner, or anyone who obtains that scoped right, can log in to the RP as any user, including RP administrators. The IdP is supposed to be the authority for these claims. Granting scoped app ownership becomes equivalent to impersonating everyone at that app.
- Fix: Add the identity claims (email, email_verified, preferred_username, name, given_name, family_name, phone_number, phone_number_verified, groups) to reservedClaims, or allow them only with source = user-attribute and never static. Make the profile/email claims take precedence over mapped extras in tokens.go, and apply the same mapping to UserInfo for consistency.

#### AZ-6 API-triggered LDAP sync writes audit rows with the service-account id: every audit row is lost and the API returns 500 after a successful sync
- Severity: Medium (audit integrity) / Low (availability)
- Confidence: Confirmed (shown by test that a non-user actor_id is rejected; call path traced)
- Where: internal/httpserver/sources.go:378-411 (apiSyncLDAPSource passes account.ID, a service-account id, as actorID and does not set WithActor); internal/store/store.go Audit (around :602-634) inserts actor_id, which REFERENCES users(id) with PRAGMA foreign_keys=ON.
- What: The audit insert fails with "FOREIGN KEY constraint failed (787)" (logged as "audit persistence failed"). Sync events, including user disables, moves, renames and group changes, are therefore not recorded. The error propagates, so the API caller sees a failure even though the directory changes were committed. The sync also runs with no Actor in the context, so it is treated as trusted (no ceiling), regardless of the service account's own rights beyond ldap.manage.
- Attack/impact: Anyone with an ldap.manage service token can run syncs that disable or alter users without an audit trail (anti-forensics). Monitoring and automation that depend on audit events (notifications, webhooks) miss these changes.
- Fix: Record service-account actors in a separate column (actor_service_id), or use a synthetic system user. Set store.WithActor for the service account. Treat audit failure the same way in every path, inside the transaction, so that changes are never committed without their audit rows.

#### AZ-7 proxy.manage can register a proxy-mode application on a hostname that serves the IdP and hijack IdP traffic on that host
- Severity: Medium
- Confidence: Likely
- Where: internal/store/proxy.go:30-95 (CreateProxyApp compares the external host against the issuer host with strings.EqualFold(iu.Host, host) only; the check is skipped when issuer is "", which the blueprint path passes); internal/httpserver/outpost.go:333-346 (proxyIntercept forwards every request whose Host matches a proxy-mode app before the IdP's own routes are reached).
- What: The issuer-host comparison is a plain string compare. It misses (a) an issuer with an explicit port ("https://sso.example:443") against host "sso.example", (b) other hostnames the same IdP answers on, such as brand hostnames or alternate vhosts, (c) differences in case or trailing dot ("sso.example."), and (d) the blueprint path, where it is skipped entirely.
- Attack/impact: A proxy.manage operator creates a proxy-mode application for brand host login.corp.example, pointing at a server they control. Requests to that hostname, including /login POSTs with passwords and /oauth2 flows, are then proxied to the attacker's upstream instead of being served by the IdP. The result is credential and code theft from an administrator-adjacent role.
- Fix: Normalise hosts (lowercase, strip the default port and the trailing dot). Refuse any external host that is the issuer host or any configured brand host, or that resolves to this IdP's own listeners. Never skip the check when the issuer is empty; pass the configured issuer from the blueprint import.

#### AZ-8 Deleted-users (missing LDAP accounts) actions do not apply the user ceiling
- Severity: Low
- Confidence: Confirmed (code)
- Where: internal/store/ldap_missing.go:232 DisableMissingLDAPUser, :309 DeleteMissingLDAPUser; missingUser around :217-227 checks only the is_admin column. Handlers in internal/httpserver/deletedusers.go (users.write).
- What: No requireAffectsUser. An account that is an administrator through an admin group, or that holds more delegated rights than the actor, can be disabled or deleted by a users.write holder, provided it is currently marked missing from its LDAP source. "Missing" can be manufactured by a sibling ldap.manage holder who changes the filter.
- Attack/impact: Denial of service or removal of higher-tier operators (deletion is permanent).
- Fix: Call requireAffectsUser(ctx, tx, userID) in both functions, and use the recursive admin check (group-derived admins) instead of the is_admin column.

#### AZ-9 policies.manage can deactivate the administrator MFA policy
- Severity: Low (Medium where policies.manage is delegated to non-admins)
- Confidence: Confirmed (code)
- Where: internal/store/policies.go:69 SetAuthenticationPolicyActive (no ceiling); internal/httpserver/policies.go:101 setAuthenticationPolicyStatus (policies.manage). The policy edit/save path has the same shape.
- What: A delegated policies.manage holder can disable or loosen an authentication policy whose subject is "administrator", or a permission they do not hold. That removes the step-up/MFA requirement that protects /admin and /account/api for more privileged users.
- Attack/impact: The defence-in-depth control for stolen admin passwords and sessions is weakened, without an administrator approving the change.
- Fix: Only administrators should create, change or deactivate policies whose subject is "administrator". For subject = permission X, require that the actor holds X (requireCovers).

#### AZ-10 Z-15 partial fix: applications.read scoped to one app exposes the whole user and group directory and per-user access decisions
- Severity: Low
- Confidence: Confirmed (code)
- Where: internal/httpserver/access.go:185 accessPageData (lists all users and groups when the viewer can change assignments, and for subject pickers), the test-user decision around :120-169 (returns DetailUser for any user id), and :223-251.
- What: The fix gated MFA status behind users.read. The rest of the access page still enumerates every user (username, display name, email) and every group to anyone with application-scoped read rights. The "test user" tool also reveals, for any user, whether they can access the app and why.
- Attack/impact: Directory enumeration by an app owner who was deliberately not given users.read or groups.read.
- Fix: When the actor lacks users.read or groups.read, show only subjects already assigned to the app, and use a search-by-exact-username picker. Gate the test-user tool behind users.read.

#### AZ-11 Personal API tokens outlive the admin MFA freshness window (residual A-4)
- Severity: Low
- Confidence: Confirmed (code)
- Where: internal/httpserver/apiaccess.go:59 apiTokenCreate (lifetime up to 24h, not bound to the policy's MFA max age); internal/httpserver/api.go:82-160 (token use does not re-check MFA or policy).
- What: An administrator satisfies step-up once and can then mint a 24-hour bearer token that carries all their rights with no further MFA. The admin policy's max-age therefore does not apply to the API.
- Attack/impact: A briefly hijacked session that has passed MFA (or an operator walking away) becomes 24 hours of admin API access that survives logout and session revocation, unless tokens are revoked on logout (verify).
- Fix: Cap token lifetime at the remaining MFA freshness of the governing policy, or require fresh step-up within N minutes before minting. Revoke a user's personal tokens on password change, MFA reset and admin demotion.

#### AZ-12 pkiInspect is available to any signed-in user, without a permission or a tight body cap
- Severity: Low
- Confidence: Confirmed (code)
- Where: internal/httpserver/pki.go:417 pkiInspectPage, :432 pkiInspect.
- What: Any authenticated end user can reach /admin/pki/inspect and POST arbitrary PEM/DER blobs, up to the default 10 MB ParseForm limit, to the certificate and CSR parsers. It is an admin-area page with no permission check.
- Attack/impact: CPU and memory pressure from large or crafted inputs, and admin UI surface exposed to end users. It is not an information leak.
- Fix: Require a pki.* permission (or keep it public but in a non-admin path), and wrap the body in MaxBytesReader at about 256 KB.

#### AZ-13 notifications.manage receives the whole audit stream (effectively audit.read)
- Severity: Low / Info
- Confidence: Confirmed (code)
- Where: internal/httpserver/automation.go (subscription creation accepts event "*" and any email or webhook target); internal/store/notifications.go.
- What: A holder of notifications.manage, without audit.read, can subscribe "*" to an external webhook or mailbox. They then receive every audit event, including failed-login usernames (often mistyped passwords), IPs, admin actions and target user ids.
- Fix: Require audit.read for wildcard or security-category subscriptions, or filter the delivered events by the subscriber's rights.

#### AZ-14 Informational and hardening items
- Severity: Info
- Confidence: Confirmed (code)
1. SVG logo sanitising uses a denylist regex (internal/brand/brand.go) that entity encoding bypasses (for example `javascript&#58;`). It is served with CSP "default-src 'none'; style-src 'unsafe-inline'; sandbox" and nosniff, so script does not run when the file is opened directly, and it is rendered through <img> elsewhere. Keep it so. Consider rasterising, or an allowlist sanitiser.
2. The flash/toast cookie is neither HttpOnly nor integrity-protected (internal/httpserver/server.go:1181). A sibling subdomain can plant a misleading toast message (text only, escaped). Sign it or make it host-only with __Host-.
3. The HMAC-signed anonymous CSRF tokens for login and MFA are not bound to a browser nonce. That only matters if the IdP is ever served over plain HTTP, because __Host- cookies otherwise prevent planting.
4. The login filter shows an application's display name for any app id passed in the URL (minor enumeration).
5. SCIM-originated audit rows have an empty actor and remote address (see AZ-1).
6. store/users.go:30 activeAdminCount counts only the is_admin column. "Last administrator" protection ignores admins who are admins through groups, and can refuse a demotion that would leave group-derived admins in place. Mostly a usability issue, but it means the last-admin guard is not exact.
7. Blueprint import (CLI only, cmd/nativesso/blueprint.go:59, trusted with no actor) matches existing applications by name and rewrites their redirect URIs and claim mappings. A malicious or mistaken blueprint silently retargets an existing client. Match by id, or require --allow-update.

---

### Appendix A: route table

Legend. Auth: Pub = public; Sess = signed-in session; Admin-area = session plus the admin-area policy (MFA when RequireAdminMFA is set, and the "admin" authentication policy via enforceAuthenticationPolicies for /admin* and /account/api*); Bearer = API/SCIM token; Proxy = outpost/forward-auth. CSRF: S = validSessionCSRF (session token in form) through adminAction / samlActionTo / userAction / roleAction / accessAction / provisioningAction / serviceAccountAction / deletedUserAction / emailAdmin; DS = signed double-submit (login and MFA forms); H = X-CSRF-Token header; N/A = bearer, GET, or a protocol endpoint authenticated by its own credentials.

All POST /admin/* and /account/* handlers were checked by script, and each reaches validSessionCSRF directly or through one of the helpers above.

#### Public, protocol and static
| Method | Path | Auth | Permission | CSRF |
|---|---|---|---|---|
| GET | / , /favicon.ico, /health/live, /health/ready | Pub | - | N/A |
| GET | /static/app.css, brand.css, ui.js, passkeys.js, saml-post.js, /static/swagger/{file} | Pub | - | N/A |
| GET | /brand/favicon, /brand/logo, /brand/icon/{file} | Pub | - | N/A |
| GET | /setup | Pub (only before the first admin exists) | - | form |
| GET/POST | /login | Pub | - | DS |
| POST | /login/challenge, /login/passkey/begin, /login/passkey/finish | Pub | - | DS / ceremony state |
| GET/POST | /login/mfa | Pending login | - | DS |
| GET/POST | /login/forgot, /login/reset | Pub | - | DS + reset token |
| GET | /login/saml/{id}, /login/social/{id}, /login/social/callback | Pub | - | state/RelayState |
| POST | /saml/sp/{id}/acs | Pub (signed assertion) | - | N/A |
| GET | /step-up ; POST /step-up/totp, /step-up/passkey/begin, /step-up/passkey/finish | Sess | - | S |
| POST | /logout | Sess | - | S |
| POST | /session/activity | Sess | - | H |
| GET | /.well-known/openid-configuration, /oauth2/jwks | Pub | - | N/A |
| GET/POST | /oauth2/authorize | Sess (consent) | client policy / access | S on POST |
| POST | /oauth2/token, /oauth2/revoke | Client auth | - | N/A |
| GET/POST | /oauth2/userinfo | Bearer access token | - | N/A |
| GET | /saml/metadata, /saml/sp/{id}/metadata | Pub | - | N/A |
| GET/POST | /saml/sso, /saml/slo | Pub/Sess (signed requests) | SP access | N/A |
| GET | /pki/bundle.pem, /pki/ca/{file}, /pki/chain/{file}, /pki/crl/{file}, /pki/ocsp/{id}/{request}; POST /pki/ocsp/{id} | Pub | - | N/A |
| GET | /pks/lookup ; POST /pks/add | Pub (upload only when policy = anyone, with quota and size limit) | - | N/A |
| GET | /outpost.nativesso/auth, auth/nginx, auth/{rest...}, start, authorize, callback, sign_out | Proxy (state cookie bound to IdP session) | app access | state |
| GET | /api/v1/openapi.json, /api/docs | Pub | - | N/A |

#### Account
| Method | Path | Auth | Permission | CSRF |
|---|---|---|---|---|
| GET | /account/security | Sess | self | - |
| POST | /account/password, /account/profile, /account/mfa-preference | Sess (+ reauth where applicable) | self | S |
| POST | /account/security/totp/begin, totp/activate, mfa/disable | Sess + verifyAccountSecurity | self | S |
| POST | /account/security/passkeys/begin, finish, delete | Sess | self | S |
| POST | /account/security/social/link, unlink, saml/link, unlink | Sess | self | S |
| POST | /account/sessions/revoke | Sess | self | S |
| GET | /account/api | Admin-area (policy) | API-eligible | - |
| POST | /account/api/tokens, /account/api/tokens/revoke | Admin-area + verifyAccountSecurity | self (token inherits rights) | S |

#### Admin (all Admin-area; every POST is S)
| Method | Path | Permission |
|---|---|---|
| GET | /admin | any admin-area permission |
| POST | /admin/users | users.write (+ directory-data right for LDAP fields; AZ-3) |
| POST | /admin/users/status, /password, /profile, /email-verified | users.write + store requireAffectsUser (password: guardAdminTarget) |
| POST | /admin/users/admin | admin only (requireAdminActor) |
| GET | /admin/users/{id} | users.read |
| GET/POST | /admin/groups, /groups/members, /members/remove, /children, /children/remove | groups.read / groups.write + guardAdminGroup (recursive) + requireGroupChange on add |
| POST | /admin/groups/admin | admin only |
| GET/POST | /admin/roles, /roles/assign, /roles/unassign, /roles/delete | roles.manage (ceiling on create/assign only; AZ-2) |
| GET/POST | /admin/service-accounts, /status, /token, /delete | service-accounts.read/write (no ceiling on delete; AZ-2) |
| GET/POST | /admin/applications, /applications/manage, /applications/claims | applications.read/write, scoped per client (AZ-5) |
| POST | /admin/oidc/key/generate, /oidc/key/import | applications.write at handler, store admin-only |
| GET/POST | /admin/saml, /saml/update, /status, /delete, /attributes, /security | applications.read/write (scoped) |
| POST | /admin/saml/key/stage, /key/activate, /key/import | applications.write at handler, store admin-only (Z-4 fixed) |
| GET/POST | /admin/saml/debug | admin (emailAdmin) |
| GET/POST | /admin/saml/sources, /delete, /status, /email-trust | social.manage |
| GET/POST | /admin/social, /delete, /status, /test | social.manage |
| GET/POST | /admin/access, /access/settings, /methods, /assign, /unassign, /delete | applications.read/write scoped (AZ-10) |
| GET/POST | /admin/proxy, /proxy/status, /proxy/delete | proxy.manage (AZ-7) |
| GET/POST | /admin/provisioning, /save, /test, /preview, /sync, /clear | applications.write scoped |
| GET/POST | /admin/scim, /scim/sources, /delete, /status, /sync, /test | scim.manage |
| GET/POST | /admin/sources, /sources/ldap, /sources/ldap/{id}, /detect, /inspect, /sync, /sync-options | ldap.manage (AZ-4) |
| GET/POST | /admin/sources/radius, /radius/{id}, /radius/link, /radius/test | radius.manage (AZ-4) |
| GET/POST | /admin/ldap | ldap.manage (LDAP server settings) |
| GET/POST | /admin/radius, /radius/clients, /clients/status, /radius/sessions | radius.manage |
| GET/POST | /admin/radius/policy, /policy/attributes, /attributes/delete, /policy/group | radius.manage |
| GET/POST | /admin/deleted-users, /delete, /disable, /disable-all, /dismiss | users.write (AZ-8) |
| GET/POST | /admin/policies, /policies/status | policies.manage (AZ-9) |
| GET/POST | /admin/branding, /branding/delete; GET /branding/preview/{id}/{kind} | branding.manage |
| GET/POST | /admin/email, /email/test | admin only |
| GET/POST | /admin/session-settings | admin only |
| GET/POST | /admin/notifications, /delete, /status | notifications.manage (AZ-13) |
| GET/POST | /admin/tasks, /tasks/run | tasks.manage (retention floor 90 days unless admin) |
| GET | /admin/audit | audit.read |
| GET/POST | /admin/pki, /pki/ca, /ca/status, /profile, /oid, /oid/delete, /certificates/revoke | pki.admin |
| GET | /admin/pki/certificates, /certificates/{file} | pki.read / owner |
| GET/POST | /admin/pki/requests, /requests/approve, /requests/reject | pki.request / pki.approve |
| GET/POST | /admin/pki/inspect | any session (AZ-12) |
| GET/POST | /admin/pki/gpg, /gpg/settings, /upstream, /upstream/delete, /generate, /import, /delete, /gpg/ldap; GET /gpg/key/{file} | pki.admin |

#### REST API (/api/v1, Bearer; user token: global HasPermission; service token: exact permission; body 1 MB; Actor set)
| Method | Path | Permission |
|---|---|---|
| GET | /whoami | any token |
| GET | /users, /users/{id} | users.read |
| POST, PATCH, DELETE | /users, /users/{id} | users.write (store ceiling via apiMutableUser + requireAffectsUser) |
| GET | /groups, /groups/{id} | groups.read |
| POST | /groups | groups.write |
| PUT | /groups/{id}/members/{user_id}, /groups/{id}/children/{child_id} | groups.write + requireGroupChange |
| DELETE | /groups/{id}/members/{user_id}, /groups/{id}/children/{child_id} | groups.write, direct-admin check only (AZ-2) |
| GET, POST, DELETE | /roles, /roles/{id} | roles.manage |
| PUT, DELETE | /roles/{id}/assignments | roles.manage |
| GET | /service-accounts | service-accounts.read |
| POST, PATCH, DELETE | /service-accounts, /service-accounts/{id}, /service-accounts/{id}/token | service-accounts.write |
| GET, POST, DELETE | /oidc-clients, /oidc-clients/{id}, POST /oidc-clients/{id}/secret | applications.read/write |
| GET, POST, PATCH, DELETE | /saml-providers, /saml-providers/{id} | applications.read/write |
| GET | /proxy-applications | proxy.manage |
| GET | /audit-events | audit.read |
| GET, POST | /tasks, /tasks/{name}/run | tasks.manage |
| POST | /sources/ldap/{id}/sync | ldap.manage (AZ-6) |

#### SCIM (/scim/v2, Bearer service-account token)
| Method | Path | Permission |
|---|---|---|
| GET | /ServiceProviderConfig, /ResourceTypes, /Schemas | any valid token |
| GET | /Users, /Users/{id} | users.read |
| POST, PUT, PATCH, DELETE | /Users, /Users/{id} | users.write (provisioned-only + requireAffectsUser + admin refusal) |
| GET | /Groups, /Groups/{id} | groups.read |
| POST, PUT, PATCH, DELETE | /Groups, /Groups/{id} | groups.write, admin-group refusal only (AZ-1) |

---

### Previous fixes verified OK
- Z-1: CreateRole applies requireCoversPermissions (store/directory.go:366); AssignRole applies requireCovers (:425).
- Z-2: LinkRADIUSUser applies requireAffectsUser.
- Z-4: SAML/OIDC signing-key stage, activate and import, and custom certs, are admin-only in the store (store/saml.go:236/264, custom_cert.go:56/81, keys.go:83), whatever handler reaches them.
- Z-5 / Z-7: SetUserActive, SetUserPassword and UpdateUserProfile apply requireAffectsUser on web, REST and SCIM paths. SCIMUpdateUser additionally refuses admins and non-provisioned users.
- Z-6: web and REST group additions apply requireGroupChange; the web group guards are recursive. (SCIM is not covered: AZ-1.)
- Z-8: extra_attrs denylist present (incomplete: AZ-3).
- Z-10: outpost sessions are bound to the IdP session (proxy_session_origin).
- Z-12: task retention cannot be lowered below 90 days by non-admins.
- Z-15: MFA status is gated by users.read (incomplete: AZ-10).
- A-4: the admin authentication policy applies to /account/api* (residual: AZ-11).
- A-7: cookies are rewritten to the __Host- prefix.
- A-16: /session/activity requires the X-CSRF-Token header.
- C-1: stored LDAP/RADIUS bind secrets are reused only when the destination is unchanged (sameDestination).
- SetUserAdmin and SetGroupAdmin require an administrator actor. SMTP, session settings and SAML debug are admin-only (emailAdmin).

### Areas found clean
- CSRF: every state-changing POST under /admin and /account reaches validSessionCSRF (checked by script over all registered POST handlers and their helper chains). Login and MFA use signed double-submit; the API and SCIM are bearer-only, with no cookie auth.
- Templates: no template.HTML, template.JS or template.URL anywhere. No inline scripts or event handlers. The only dynamic URL attributes are AdminHome and the SAML POST ACS action, both server-controlled.
- Static JS (ui.js, passkeys.js, saml-post.js): textContent throughout. innerHTML is used only to restore the element's own earlier content. Navigation targets come from server-side safeNext.
- Headers: CSP "default-src 'self'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'", plus X-Frame-Options DENY, nosniff, COOP, HSTS and Referrer-Policy no-referrer (hardening.go, form_action.go). No CORS headers are emitted for cookie-authenticated routes.
- Open redirects: safeNext (server.go:1240-1250) accepts only local paths and rejects "//" and "/\".
- Swagger UI: bundled 5.x assets, queryConfigEnabled false, own CSP. The OpenAPI document holds no secrets.
- Body limits: API 1 MB, branding MaxBytesReader, HKP upload cap and quota. The remaining forms use the default ParseForm 10 MB (see AZ-12).
- SQL: ORDER BY and LIKE construction uses fixed column maps and bound parameters. I found no injection on SQLite or PostgreSQL.
- Social sign-in links accounts only by (source, subject), never by email.
- The GPG LDAP publisher dials through the guarded safehttp.ConnectorDialer (SSRF guard).
- Branding: colors are regex-validated. Images are type-checked and size-capped and served with a sandbox CSP.
- PKI downloads are restricted to the owner or pki readers.
- Mass assignment: handlers read named form fields only. Fields that change privilege (is_admin, groups, LDAP mappings) need requireDirectoryDataRight or an admin actor.

---

## Appendix E: NativeSSO audit: cryptography, storage and operations (HEAD 6fac661)

Scope: internal/keys, internal/store (sealing, rotation, backup, maintenance, PKI, GPG, SMTP, email, migrations), internal/pki, internal/pgp + httpserver/gpg*.go, internal/update + cmd/nativesso, internal/config, internal/setupwizard, internal/oidc/tokens.go, randomness, constant-time comparisons, DB TLS, deploy/, .github/workflows, go.mod/go.sum, tools/swagger, SECURITY.md and docs claims.

Method: read the code; two throwaway probes (internal/store and internal/pki, both named zz_audit_crypto_test.go) to confirm the PKI findings. Both were deleted. `git status --porcelain` shows no file of mine. The untracked zz_audit_*_test.go files still in the tree belong to the other auditors running in parallel.

---

### Findings

#### CR-1: migrate-env runs as root on every start and quietly undoes the database TLS requirement (C-6 regression)
- Severity: Medium
- Confidence: Confirmed
- Where: internal/config/envupgrade.go:34-36 (UpgradeSettings adds `NATIVESSO_DATABASE_ALLOW_INSECURE=true` when the DSN is insecure); cmd/nativesso/migrateenv.go:80-90 (writes it back to the env file); deploy/*.service `ExecStartPre=-+... migrate-env` and internal/setupwizard/install.go:184 (the generated unit does the same); internal/config/config.go:216-218 (ValidateDatabaseTLS).
- What: Fix C-6 made the server refuse a remote PostgreSQL DSN without TLS unless the operator opts in explicitly with NATIVESSO_DATABASE_ALLOW_INSECURE=true. But the env "upgrade" step runs as root (`+`) from ExecStartPre on every service start, and it writes that opt-in for the operator whenever the DSN is insecure. On any systemd install the check never fires: the first restart turns it off for good. Nothing is logged at runtime, and the opt-in is referenced in only four places. Separately, ValidateDatabaseTLS accepts `sslmode=require`, which encrypts the connection but does not authenticate the server: libpq/pgx `require` does no certificate or hostname verification unless a root CA is configured.
- Attack/impact: A network attacker between the IdP and the database reads or changes every query: password hashes, sealed secrets with their AAD, session and token hashes, refresh tokens, audit data. They could also write admin rows. The operator believes C-6 protects them.
- Fix: migrate-env must never add ALLOW_INSECURE. Have it print an error and leave startup to fail. Treat `require` as insecure (ask for `verify-full`, or `verify-ca` with an explicit opt-in). Log a loud warning at every start while ALLOW_INSECURE is set.

#### CR-2: No way to revoke intermediate (sub-)CA certificates
- Severity: Medium
- Confidence: Confirmed
- Where: internal/store/pki.go GenerateCRL (around 818-848) selects only from pki_certificates; SetCAStatus offers only "retired"; internal/pki/revocation.go answers OCSP "unknown" for serials it does not find. A grep for CA revocation finds no code path.
- What: A sub-CA signed by a parent CA in NativeSSO never appears on the parent's CRL, and OCSP cannot report it as revoked. "Retiring" a CA stops new issuance only. Relying parties still trust the CA's certificate and everything it has signed.
- Attack/impact: If a sub-CA key is compromised (backup leak, file-backend key theft, rotation mistake), there is no in-product way to distrust it short of the CA's expiry, which can be years away. The attacker keeps minting trusted certificates.
- Fix: Add a "revoked" CA status with a reason. Put the serials of revoked child CAs on the parent CRL and return "revoked" from the parent's OCSP. Refuse issuance from a revoked CA and from anything below it.

#### CR-3: No emergency revocation for compromised OIDC or SAML signing keys
- Severity: Medium (Low if the operator can tolerate the window)
- Confidence: Confirmed
- Where: internal/store/keys.go:21-58 (the previous OIDC key stays in JWKS for 24h after rotation); internal/store/saml.go:282, 297-320 (retired SAML certificates stay in saml_idp_retired and are published for 30 days); internal/httpserver/saml.go:229 passes them to internal/saml/saml.go:118-121, which emits each one as `md:KeyDescriptor use="signing"`. No code sets them inactive early.
- What: Rotation is designed for planned rollover only. After a key compromise, the old key is still advertised as a valid signing key: OIDC relying parties accept tokens it signs for 24h, and SAML SPs that refresh metadata accept assertions it signs for 30 days.
- Attack/impact: With a stolen signing key, an attacker forges ID tokens or SAML assertions for any user, including admins at the SPs. Rotation does not stop this for the length of the window.
- Fix: Add a "rotate and revoke" (compromise) mode that drops the old key from JWKS and metadata at once. Also expose a CLI/admin action that purges retired keys.

#### CR-4: Reserved-extension check (C-3 fix) bypassed in the store path; CA signs certificates whose CRL DP/AIA/SKI are overridden; approval then panics
- Severity: Low (admin-level preconditions; integrity of the CA's output)
- Confidence: Confirmed (probe)
- Where: internal/store/pki.go:451 (CreateProfile validates `core := pki.Profile{...}` built without `Extensions`, so the reservedExtension check in pki.Profile.Validate never sees the custom extensions); internal/store/pki.go:351-381 (CreateOIDDef has no reserved-OID check); internal/pki/pki.go Issue (custom extensions go into ExtraExtensions, which override the fields Go sets itself); internal/store/pki.go:678 `cert, _ := x509.ParseCertificate(der)` followed by line 689 `cert.Subject` (nil-pointer dereference); the same unchecked parse at pki.go:215 in CreateCA.
- What: The probe defined OIDs 2.5.29.31 (CRL Distribution Points) and 1.3.6.1.5.5.7.1.1 (AIA), attached them to a profile, and approved a request. The CA signed a certificate carrying the attacker-chosen values in place of the real CRL DP and AIA. Go then failed to parse that certificate ("invalid CRL distribution points"), so ParseCertificate returned nil and ApproveCertRequest panicked at pki.go:689. The certificate was signed, but no DB row and no audit record exist for it. With well-formed values instead (a valid DER URL pointing elsewhere), the parse succeeds and the certificate is stored normally, with revocation pointers that the PKI admin controls.
- Attack/impact: A PKI-profile admin (or a stolen session of one) can issue certificates whose revocation checks point to an attacker URL or to nothing, which defeats later revocation. Malformed values crash the request handler (recovered per request, but the CA signature is spent and goes unrecorded), so these certificates are untracked.
- Fix: Run the reserved-OID check in CreateOIDDef and in CreateProfile (validate the full profile, Extensions included). Check the ParseCertificate errors at pki.go:215 and :678 and fail before any state change. As defense in depth, have pki.Issue refuse ExtraExtensions in 2.5.29.* and 1.3.6.1.5.5.7.1.*.

#### CR-5: CSR subject attributes other than CN are copied into issued certificates unchecked
- Severity: Low
- Confidence: Confirmed
- Where: internal/pki/pki.go:480-481 (CheckCSR keeps csr.Subject and clears only ExtraNames); name rules in internal/pki/names.go check CN and SANs only.
- What: The requester sets O, OU, C, L, ST, SERIALNUMBER and the other subject fields, and they appear verbatim in the issued certificate.
- Attack/impact: Relying parties that authorize by O or OU (common for mTLS, VPN and RADIUS EAP-TLS policies) can be targeted: a user allowed only their own CN obtains a certificate with `OU=Admins` or the organization name of another tenant. The approval summary is built from CN, so an approver does not see the injected fields.
- Fix: Build the subject from the profile (fixed O/OU/C) and the validated CN, ignoring the CSR's other RDNs, or let each profile list the subject attributes requesters may supply. Show the full subject in the approval UI.

#### CR-6: Release builds can ship without an update trust anchor; rollback skips the binding checks
- Severity: Low
- Confidence: Confirmed
- Where: .github/workflows/release.yml (build step passes `-X ...TrustedKeyFingerprint=${{ vars.UPDATE_KEY_FINGERPRINT }}` and does not fail when it is empty); internal/update/update.go:33-36 (an empty anchor means trust on first use from the local pubkey file); cmd/nativesso/update.go:137-142 and internal/update/update.go:283-303 (the rollback path re-reads the public key file after CheckTrustAnchor, and accepts manifests without Bound() product/channel/expiry).
- What: If the repository variable is missing (for example on the Gitea mirror, where `vars` may not be configured), the release binary has no anchor. Updates are then verified only against whatever key file sits on disk. Rollback verifies a manifest that need not be bound to product, channel or expiry, and it reads the key file twice (TOCTOU).
- Attack/impact: Anyone who can write the updater's key file or directory (a compromised service account, a mistake during an operator's root session) can install arbitrary signed binaries. Rollback can replay an old, unbound but validly signed manifest, re-opening the downgrade path C-15 was meant to close.
- Fix: Fail the release when UPDATE_KEY_FINGERPRINT is empty, and refuse to self-update when the anchor is empty, unless an explicit `--trust-local-key` flag is given. Rollback should take the key bytes already verified against the anchor and require Bound() manifests.

#### CR-7: CI supply-chain controls are GitHub-only, so they do nothing on the Gitea host
- Severity: Low
- Confidence: Likely
- Where: .github/workflows/release.yml (actions/attest-build-provenance, `permissions: id-token: write`, `gh release create`); .github/dependabot.yml; SECURITY.md and docs presenting provenance and Dependabot as protections. The repository remote is Gitea (ssh://gitea/Moo/Native-SSO.git).
- What: Gitea Actions has no Sigstore OIDC issuer for attest, no Dependabot, and no `gh` against a Gitea API. The provenance attestation and dependency-update automation the docs describe are not produced. Depending on runner configuration the release job also fails or skips those steps silently.
- Attack/impact: Users and operators cannot verify build provenance, and dependency updates are not tracked automatically (`go list -m -u all` already shows several outdated modules, below). This is a false sense of assurance rather than a direct exploit.
- Fix: Either release from GitHub, or replace the steps with Gitea-compatible ones: cosign keyless or key-based signing of artifacts, Renovate instead of Dependabot, and a Gitea release API step. Correct the docs.

#### CR-8: Proxy samples let clients spoof host and IP on the outpost and handshake endpoints
- Severity: Low
- Confidence: Likely
- Where: deploy/proxy nginx-proxy-mode.conf (does not set or clear X-Forwarded-Host and X-Original-URL); the Envoy sample (routes /outpost.nativesso/ with the client's raw XFF/XFH headers, no use_remote_address, no TLS); consumers are internal/httpserver/clientinfo.go (forwardedHost trusts the last XFH element or X-Original-Url from trusted peers) and internal/httpserver/outpost.go:66-84.
- What: When the proxy is a trusted peer but passes client-supplied X-Forwarded-Host, X-Original-URL or X-Forwarded-For through, NativeSSO takes those values as the truth.
- Attack/impact: Client IP spoofing defeats per-IP rate limits, IP-based policy and audit attribution. Host spoofing on outpost handshakes changes the computed redirect/return target and the host the session is bound to, which opens open-redirect-style flows and cookie/host confusion for forward-auth apps.
- Fix: In nginx, `proxy_set_header X-Forwarded-Host $host; proxy_set_header X-Original-URL "";` (or the actual request URI). In Envoy, `use_remote_address: true`, `xff_num_trusted_hops: 0`, strip incoming x-forwarded-host and x-original-url, and terminate TLS. Add a sample-config test.

#### CR-9: Uploaded OpenPGP keys can be flooded with certifications through the "richer key" replace rule
- Severity: Low
- Confidence: Likely
- Where: internal/store/gpg.go:155 (an upload replaces the stored key when the new one is "richer"); internal/pgp/pgp.go:240-251 (the count includes third-party signatures, which are not verified); the upload quota is global (30/min) in internal/httpserver/gpg.go.
- What: Under the "anyone may upload" policy, anyone can re-upload a victim's public key with thousands of garbage third-party certifications (up to 1 MiB). It counts as richer and replaces the stored copy. This is the SKS certificate-flooding attack. An attacker can also use up the global quota and block legitimate uploads.
- Attack/impact: HKP and WKD clients fetching the key get a bloated or unusable certificate (GnuPG chokes on heavily flooded keys), which denies encryption to that user. The quota exhaustion is a cheap DoS on the upload endpoint.
- Fix: Strip unverifiable third-party certifications on import (keep only self-signatures, like hagrid/keys.openpgp.org), and compare richness on verified components only. Rate-limit uploads per IP and per fingerprint, not globally.

#### CR-10: File-CA key rotation writes the staging file through symlinks
- Severity: Low
- Confidence: Likely
- Where: internal/store/rotation.go:288-289 (`os.WriteFile(f.path+".rotating", ...)`); rename at 321-325; internal/store/pki.go readCAKeyFile also reads `.rotating`.
- What: os.WriteFile follows an existing symlink at `<key>.rotating`. The key directory belongs to the service user, while operators are directed to run `rotate-key` as root (the env file is root-owned 0600, see CR-11). A compromised service account can therefore plant `<key>.rotating -> /etc/sudoers.d/x` (or any root-owned file).
- Attack/impact: Privilege escalation, service user to root: root truncates and overwrites an arbitrary file with the sealed key blob. That gives at least a destructive clobber (DoS on /etc files), and possibly more, depending on the target's parser.
- Fix: Create the staging file with `os.OpenFile(..., O_CREATE|O_EXCL|O_WRONLY|O_NOFOLLOW, 0600)` after removing any stale entry with Lstat checks, or use CreateTemp in the directory followed by rename. Refuse to run rotation as root when the files are owned by another user.

#### CR-11: Setup wizard and docs disagree on file ownership; the wizard can chown a system directory
- Severity: Low
- Confidence: Confirmed
- Where: internal/setupwizard/install.go:252 (chownSQLite chowns `filepath.Dir(dbpath)`); the env file is written root:root 0600 while docs/en/operations.md says to run CLI commands with `sudo -u nativesso`; the setup token is logged through slog.
- What: (a) For a DSN such as `file:/var/lib/nativesso.db`, the wizard chowns `/var/lib` to the service user, which hands that user control of a shared system directory. (b) The service user cannot read the env file the docs tell it to use, so operators run maintenance as root. Root then creates root-owned SQLite -wal/-shm sidecars (the service breaks) and is exposed to CR-10. (c) The one-time setup token goes to the journal, readable by the adm/systemd-journal groups during the setup window.
- Attack/impact: Local privilege escalation and integrity risk on shared directories; operational breakage that pushes operators toward insecure fixes.
- Fix: Only chown a directory the wizard created itself (for example /var/lib/nativesso). Make the env file root:nativesso 0640, or document running as root explicitly, and fix sidecar ownership. Print the setup token to the terminal only and keep it out of the log.

#### CR-12: Pre-upgrade webhook targets and outbox bodies stay in plaintext for good
- Severity: Low
- Confidence: Confirmed
- Where: internal/store/rotation.go:33-36 (the registry covers rows only `WHERE ... LIKE 'sealed:v%'`); internal/store/notifications.go:133-142 (the read path accepts plaintext); no migration re-seals them.
- What: Webhook URLs (often carrying a token in the path or query, e.g. Slack/Teams incoming-webhook URLs) and queued email bodies written before sealing existed stay in cleartext. Key rotation skips them on purpose, and so does every later write.
- Attack/impact: A DB dump or backup leak exposes the webhook credentials and any pending emails (password reset links, OTPs) that the docs say are sealed.
- Fix: Add a one-off migration (or a step at startup or in rotate-key) that seals every non-sealed value in these columns, then reject plaintext on read.

#### CR-13: The connector egress dialer still reaches loopback and private networks (Z-14 partly fixed)
- Severity: Low
- Confidence: Confirmed
- Where: internal/safehttp/safehttp.go:99-108 (ConnectorDialer allows private and loopback ranges; only link-local/metadata are blocked).
- What: Admin-configured connectors (LDAP sources, external CA, social OIDC discovery, SCIM outbound, webhooks routed through this dialer) can target 127.0.0.1 and RFC1918 addresses.
- Attack/impact: An admin with lower privilege, or a stolen admin session, can probe the internal network through the error messages and timing of connection tests, and reach internal-only HTTP services (SSRF). The previous fix only closed metadata endpoints.
- Fix: Deny loopback and private ranges by default. Add an explicit per-connector or global allowlist (`NATIVESSO_EGRESS_ALLOW=10.0.0.0/8,...`). Make connection-test errors generic.

#### CR-14: The anonymous-CSRF HMAC key is shared without domain separation; a decoy credential ID is a valid CSRF token
- Severity: Info
- Confidence: Confirmed
- Where: internal/httpserver/cookies.go:167-208 (csrfKey = sha256("nativesso-anonymous-csrf:v1:"||key); csrfMAC(random32) MACs the raw 32 bytes, while decoyCredentialID MACs "decoy-credential:"+username under the same key).
- What: For a 15-character username the decoy message is 32 bytes, so the decoy credential ID the login page returns for that username is also a well-formed, validly signed anonymous CSRF token. The signed anonymous CSRF token is not bound to a browser anyway (any visitor can mint one), so this signature (defense 2 of A-7) adds nothing. Only the __Host- cookie prefix protects against CSRF here.
- Attack/impact: No direct exploit beyond what an anonymous visitor can already do. It is a design weakness that will matter if the signed token is ever relied on alone.
- Fix: Prefix every MAC input with a distinct label (`"csrf:"`, `"decoy:"`), or derive a separate key per purpose with HKDF. Document that the __Host- cookie is the real protection, or bind the token to a pre-session cookie.

#### CR-15: MFA secrets are sealed with the raw master key, with no key id or subkey; v1 sealed values are still accepted
- Severity: Info
- Confidence: Confirmed
- Where: internal/store/mfa.go:258-294 (AES-GCM with the raw encryption key, AAD "nativesso-totp-v1:"+userID); internal/store/smtp.go openSecret still opens `sealed:v1`.
- What: Fix C-12 introduced per-purpose HKDF subkeys and key ids, but MFA secrets were left out. Using one key for both raw-key MFA sealing and the HKDF parent violates key separation (no practical break with AES-GCM and random nonces today). v1 acceptance keeps the old raw-key format readable forever.
- Fix: Move MFA to sealed:v2 with kind "mfa" (re-seal during rotation), and drop v1 reads after a migration.

#### CR-16: Webhook signatures have no timestamp, and an empty secret is allowed
- Severity: Info
- Confidence: Confirmed
- Where: internal/store/notifications.go (signature = HMAC over the body only); empty secret accepted when the rule is created.
- What: Receivers cannot detect a replay, and a rule with an empty secret sends an "HMAC" with an empty key that anyone can forge.
- Fix: Sign `timestamp + "." + body`, send the timestamp in a header, require a non-empty random secret (generate one by default).

#### CR-17: SQLite file hardening is best-effort and inconsistent
- Severity: Info
- Confidence: Confirmed
- Where: internal/store/store.go:91-109 restrictSQLiteFiles (does not URL-unescape the path the way SQLitePath does, ignores chmod errors, does not refuse to start on group/world-readable files).
- What: For a DSN with escaped characters the chmod targets the wrong path, and the DB stays world-readable without any warning.
- Fix: Use the same path resolution as SQLitePath, log chmod failures, and refuse to start (or warn loudly) when the DB or its sidecars are group/other-readable.

#### CR-18: Secrets exposed to child processes and stdout/logs
- Severity: Info
- Confidence: Confirmed
- Where: internal/store/backup.go:275-280 (verifyPostgres runs pg_restore with the full environment, NATIVESSO_ENCRYPTION_KEY included, whereas postgresTool strips NATIVESSO_*); cmd/nativesso/admin.go (keygen and blueprint print secrets to stdout); the setup token is logged (CR-11).
- Fix: Use the stripped environment for every child; write generated secrets to a 0600 file or require `--show`.

#### CR-19: Database TLS check misses key=value DSNs that put spaces around '='
- Severity: Info
- Confidence: Confirmed
- Where: internal/config/config.go ValidateDatabaseTLS (strings.Fields-based parse).
- What: `host = db.example sslmode = disable` is not parsed as an insecure remote DSN, but pgx accepts it.
- Fix: Parse with pgconn.ParseConfig and check the resulting TLSConfig and host.

#### CR-20: Security documentation is stale or points to things that do not exist
- Severity: Info (Low as a process issue)
- Confidence: Confirmed
- Where: SECURITY.md (says "RS256 signing"; reporting goes through GitHub private advisories, which the Gitea host does not have, and there is no email contact); docs/HARDENING.md is referenced by README.md, docs/en/README.md, docs/en/operations.md, HA.md, ROADMAP.md, TASKS.md and docs/he, but has never existed (`git log` shows no history); docs/en/security-and-limits.md says the file-CA key is a plain PEM file at 0600 (it is now sealed) and lists PKI name constraints as not implemented while name rules exist; the provenance/Dependabot claims (CR-7).
- Impact: Researchers have no working private disclosure channel, and operators follow hardening guidance that does not exist.
- Fix: Add a real contact (security@ address or Gitea private issue process), write HARDENING.md or remove the links, and update the stale statements.

#### CR-21: Minor PKI and operational hygiene
- Severity: Info
- Confidence: Confirmed
- Items:
  - The CRL cache is per node and has no singleflight, so in HA mode nodes can serve different CRLs and generate concurrently. Revocation becomes visible at different times on different nodes.
  - The 7-day CRL nextUpdate is long for an IdP-issued client-cert PKI. Make it configurable.
  - The approval summary in the PKI UI is built from the CN, so a request can label itself ("renewal for X"). This combines with CR-5.
  - flock in the updater is a no-op off unix, so concurrent updates on Windows are not serialized.
  - Updated module versions are available (below). No known vulnerabilities, but the CR-7 automation gap means nothing prompts these updates.

---

### Dependency and toolchain checks
- `go mod verify`: all modules verified.
- govulncheck: `govulncheck@latest` with the local go1.27.5 reported "No vulnerabilities found". govulncheck v1.11.0 with GOTOOLCHAIN=go1.26.12 (the toolchain go.mod pins) scanned 28 modules plus the stdlib: "No vulnerabilities found".
- `go list -m -u all`: updates are available, among them beevik/etree 1.7.1 -> 1.8.1 (used for SAML XML), cloudflare/circl 1.6.3 -> 1.6.5, jackc/pgx/v5 5.11.0 -> 5.14.0, modernc.org/sqlite 1.61 -> 1.64, modernc.org/libc 1.79 -> 1.83.5, and others. Updating etree and pgx first is recommended, since they handle hostile input and the network.
- tools/swagger: swagger-ui 5.36.0 with the dompurify 3.5.2 override and queryConfigEnabled:false. No known CVEs apply.
- Randomness: no math/rand in security paths; crypto/rand is used throughout.

### Previous fixes verified OK
- C-2: the npm/frontend job runs separately, without release secrets; the clean-tree check is present; actions are pinned by SHA.
- C-3: name rules, CA binding and no ocspSigning EKU hold in pki.Profile.Validate and Issue. The reserved-extension part is bypassed (CR-4).
- C-4: the OCSP precheck holds.
- C-5: file:/// URL handling holds.
- C-6: holds in code, but the deployment path voids it (CR-1).
- C-7: redaction holds in logs, audit and exports for the fields covered.
- C-9: envfile accepts only NATIVESSO_* and refuses group/other-writable files.
- C-10: govulncheck is pinned in CI.
- C-12: sealed:v2 with key ids, HKDF-SHA256 per-kind subkeys and AAD bound to purpose and row is correct. MFA is the exception (CR-15).
- C-13: SAML debug capture redacts SignatureValue/DigestValue, excludes the query string, and keeps entries 4h.
- C-14: file-CA keys are sealed and confined with confineKeyPath. See CR-10 for the rotation staging file.
- C-15: update manifests are bound to product, channel and expiry; the staged binary is re-hashed; downgrades are refused; renames are atomic. See CR-6 for rollback.
- The rotation registry (protectedFields) matches every sealSecret call site. Rotation re-seals all registered fields in one transaction, and the file-CA keys are swapped after commit.
- CheckEncryptionKey detects a wrong key at startup.
- Backups are created 0600 with CreateTemp+Link and never overwrite. postgresTool strips NATIVESSO_* and passes PGPASSWORD through the environment.

### Areas found clean
- internal/keys and internal/oidc/tokens.go: fixed algorithms per key type, kid selection, no `alg: none`/HS confusion. The only external JWT verification (socialoidc) allows RS256/ES256 only, with RSA >= 2048.
- Constant-time comparison: secrets, MACs, token hashes, setup token and client secrets all use subtle/hmac.Equal. The remaining `==`/`!=` on state cookies cannot be exploited.
- Token hashing at rest: session, refresh, reset and API tokens are stored as hashes.
- Passkey stateless discoverable challenge: HMAC plus a replay table with ON CONFLICT.
- Mailer: STARTTLS is required, plaintext only to loopback.
- GPG LDAP source: refuses InsecureSkipVerify; ldapi is blocked by the dialer. pgp.Parse has a 1 MiB cap.
- Custom TLS and SAML certificate management is admin-only (requireAdminActor).
- SAML debug store, migrations (no plaintext secret columns added after sealing, apart from the legacy rows in CR-12).
- systemd units: the hardening directives are present (NoNewPrivileges, ProtectSystem, etc.), apart from the root ExecStartPre in CR-1.
- The Caddy and Traefik proxy samples, and the HAProxy and Apache samples (fixed previously).
- Setup wizard: binds to loopback only with a 256-bit token. The issues are in CR-11.

---

## Appendix F: NativeSSO delta and fix-verification audit (443feba..6fac661)

Scope: the 61 commits after the audited commit 443feba (about 9,400 added lines), with the most weight on outbound SCIM provisioning, per-user email_verified, stateless passkey challenges, the scope allow-list, the SAML email-trust switch, the updater trust anchor, key ids and subkeys, the timing floor, PKI name rules, `__Host-` cookies and signed CSRF tokens, and the privilege ceiling. I also spot-checked the fixed findings and re-assessed the "Not done" items.

Method: I read the code and diffs. Throwaway tests ran in a `git archive HEAD` copy under the scratchpad, because other auditors' `zz_audit_*` files in the live tree were breaking the build. All my throwaway files are deleted. I created nothing in the repository; the untracked `zz_audit_*_test.go` files listed by `git status` belong to the other parallel reviewers. PostgreSQL was not available, so nothing here was tested on it.

Confidence levels: **Confirmed (test)** means reproduced with a throwaway test. **Confirmed (code)** means traced in the code. **Likely** means the code supports it but it was not reproduced.

---

### Findings

#### RG-1 · Medium · Confirmed (test): the SCIM provider bypasses the group privilege ceiling (Z-6 fix not applied to SCIM)
**Where:** `internal/store/scim_provider.go:389` (`SCIMUpdateGroup`), `:305` (`scimApplyMembers`), `:440` (`SCIMDeleteGroup`). Routes: `internal/httpserver/scim.go:279-293` (`groups.write`).

**What:** the web and API path (`AddGroupMember`, `directory.go:235`) calls `requireGroupChange`. A service account holding `groups.write` (with or without `users.write`) is refused when the group confers rights it lacks. `SCIMUpdateGroup` blocks only groups that grant administrator (`GroupGrantsAdmin`). It then adds any user, not only SCIM-provisioned ones, to any other group, whatever roles that group carries. It can also rename any group, including directory-managed and locally managed ones. `SCIMDeleteGroup` deletes any non-admin group, and with it the group's role grants.

**Proof:** a throwaway test created the role "Delegates" (`roles.manage`, `users.write`, `applications.write`), assigned it to the group "Helpdesk", and used a service-account actor holding `[groups.write, users.write]`:
- `AddGroupMember` was refused ("you cannot grant or change rights you do not hold yourself").
- `SCIMUpdateGroup{Add: mallory}` succeeded, and mallory then held `applications.write`, `roles.manage` and `users.write`.
- `SCIMDeleteGroup` then deleted the locally managed group.

**Attack/impact:** whoever holds a SCIM provisioning token can raise any account to the rights of any non-admin group. That includes a leaked token or an upstream IdP (Entra/Okta) administrator. The same token can also:
- rename a group the attacker is in to a name that downstream apps treat as privileged (`groups` claim, LDAP `memberOf`);
- delete locally managed groups (DoS of delegated administration).

**Fix:**
- In `SCIMUpdateGroup` and `SCIMCreateGroup`, call `requireGroupChange(ctx, id)` before any membership change.
- Limit SCIM group writes (rename, members, delete) to groups listed in `scim_provisioned` (kind='group'), as was done for users.
- Limit added members to SCIM-provisioned users.

#### RG-2 · Medium · Confirmed (test): outbound SCIM provisioning adopts, re-enables and overwrites an unrelated application account with the same username
**Where:** `internal/scimclient/client.go:201-215` (`CreateUser`: 409 Conflict, then `findUserByName`, then `UpdateUser` with `active:true` and NativeSSO's email); `internal/store/app_scim_sync.go:122-130`. Removal later deactivates or deletes it (`app_scim_sync.go:172-189`).

**What:** when the application already holds a user with the same `userName`, the first sync takes that account over. The account may be a local admin or break-glass account, and may be deliberately disabled. The sync PUTs NativeSSO's display name and email with `active:true`, and records the account as NativeSSO-managed. SCIM `userName` matching is case-insensitive (RFC 7643).

**Proof:** the fake SCIM app held `{id:pre1, userName:"root", active:false, email:ops@app.example}`. Adding a NativeSSO user "root" to a group with access and syncing gave: pre1 `active:true`, `emails=[root@example.com]`, `externalId` set to the NativeSSO user id.

**Attack/impact:** anyone who can get a NativeSSO account with a chosen username gains control of the matching application account. They can re-enable it, and take it over through the application's password reset, since the email is now theirs. Ways to choose a username include:
- social JIT, which uses `preferred_username`, or the email local part;
- inbound SCIM;
- RADIUS JIT through a source that `radius.manage` controls;
- an LDAP directory entry.

Even without an attacker, a name collision silently re-enables disabled accounts. With `remove_action=delete`, a pre-existing account that NativeSSO never created is later deleted.

**Fix:**
- Never adopt silently. On a 409, record a "conflict: an account with this name already exists in the application" failure for the administrator to resolve. Alternatively, adopt only when the remote `externalId` is empty or equals the NativeSSO id, and only with an explicit per-app "adopt existing accounts" switch.
- Never flip `active` or overwrite emails on an adopted account until an administrator confirms.

#### RG-3 · Low · Confirmed (test): SAML redirect signature confusion, a signed `SAMLResponse` vouches for an unsigned `SAMLRequest` (S-1 residual)
**Where:** `internal/saml/logout.go:143` (`VerifyRedirectSignature`, message selection at `:167`) and `:117` (`RedirectParams`); handlers `internal/httpserver/saml.go:64` and `:248` read `params["SAMLRequest"]`.

**What:** the verifier signs over `SAMLResponse` whenever that parameter is present. The handler reads `SAMLRequest` from the same query. `RedirectParams` allows both names together.

**Proof:** the query `SAMLRequest=FORGED&SAMLResponse=<signed>&RelayState=r&SigAlg=rsa-sha256&Signature=<valid over SAMLResponse>` verified against the SP certificate, and `RedirectParams` returned `SAMLRequest="FORGED"`.

**Attack/impact:** this needs any redirect-binding `SAMLResponse` (a LogoutResponse) signed with the SP's key. That is plausible for SaaS SPs that use one key across tenants or IdPs. With it, the attacker forges a LogoutRequest (sign a victim out) or an AuthnRequest (ACS choice among registered ones, ForceAuthn, InResponseTo, RelayState). The freshness and replay checks run on the forged XML, so they pass.

**Fix:** pass the expected message name into `VerifyRedirectSignature` and refuse a query that carries both `SAMLRequest` and `SAMLResponse`, or the unexpected one.

#### RG-4 · Medium · Confirmed (code): source retargeting and directory group sync protect only full administrators, not delegated administrators (Z-2 and Z-3 residual)
**Where:**
- `internal/store/ldap_sources.go:600-617` (`UpdateLDAPSource` retarget guard);
- `internal/store/radius_sources.go:65-74` (`UpdateRADIUSSource`);
- `internal/store/privilege.go:241` (`sourceLinksAdministrator` checks `IsEffectiveAdmin` only);
- LDAP sync holds back only admin-granting groups (`ldap_sources.go:378-390`), and the SCIM source sync does the same.

**What:** an `ldap.manage` or `radius.manage` holder may repoint a source to a server they control whenever no *full administrator* is linked to it. The C-1 fix only forces them to type a new bind password, which is their own server's. Every non-admin linked account then signs in with any password through the attacker's server. That includes delegated administrators holding `users.write`, `roles.manage` or global `applications.write`. In the same way, a directory sync changes membership of non-admin groups that carry delegated roles.

**Impact:** `ldap.manage` and `radius.manage` still lead to every right below administrator. This contradicts the stated rule "nobody may grant or affect more than they hold" (`privilege.go:10-11`).

**Fix:**
- In the retarget guards, require `requireCovers(actor, UserRights(u))` for every linked user, not only `IsEffectiveAdmin`, or an administrator when any linked user holds rights the actor lacks.
- In sync, hold back groups whose `GroupRights` are not covered by the initiator (scheduled runs: groups carrying any role).

#### RG-5 · Medium · Confirmed (code): Z-8 is only partly fixed, as `uid_number`, `gid_number`, `home_directory` and `login_shell` are still free form fields
**Where:** `internal/httpserver/server.go:1006-1011` (create user) and `internal/httpserver/directory.go:85-88` (create group), then `internal/ldapsource/provision.go:360-380, 482`. The only check is `optionalInt` (`server.go:967`, which rejects negatives only). The comment at `provision.go:172` claims "uidNumber and gidNumber are allocated by NativeSSO itself".

**What:** the deny-list blocks `uidNumber` and `gidNumber` in `extra_attrs`, but the dedicated fields pass any value of at least 1. A `users.write` holder can create a POSIX user with `gidNumber=10` (wheel) or `27` (sudo), or a `uidNumber` equal to an existing person's (file ownership on NFS and hosts), with home `/root`. A `groups.write` holder can create a posixGroup with `gidNumber=27`.

**Fix:** refuse explicit uid and gid values below `FirstID`, or values already in use, unless an administrator creates the entry. Validate `home_directory` against the template root.

#### RG-6 · Low · Confirmed (code): outpost sessions outlive the IdP session's idle timeout, and pre-upgrade proxy sessions stay unbound (Z-10 residual)
**Where:** `internal/store/proxy.go:247-253` (`ProxySessionUser`); idle expiry is lazy (`session_settings.go:34-77`).

**What:** the application session is valid while an IdP `sessions` row exists with `expires_at` in the future. Idle expiry deletes that row only when the IdP cookie is presented again. A user who walks away therefore keeps the outpost application usable until the absolute IdP expiry, which the code comment says should not happen. Proxy sessions created before schema 57 have no origin row, and the `NOT EXISTS` branch accepts them for up to 720 hours.

**Fix:**
- Check `session_idle.idle_reset_at` against the idle timeout in `ProxySessionUser`, or prune idle sessions in the cleanup task.
- Delete proxy sessions without an origin once, at migration.

#### RG-7 · Low · Confirmed (code): login CSRF and content injection from sibling subdomains are still possible (A-7 residual)
**Where:** `internal/httpserver/cookies.go:36-38` (`nativesso_saml_state` stays unprefixed), `saml_source.go:30, 117`; `server.go:1182` (`flash` cookie).

**What:**
- A sibling subdomain can plant `nativesso_saml_state` (Path `/saml/sp/`, Domain parent) carrying the attacker's own RelayState. It can then auto-POST the attacker's `SAMLResponse` to the ACS, and the victim is signed in as the attacker.
- `flash` is unprefixed and is rendered as a notice on IdP pages, which allows phishing text.
- The signed anonymous CSRF tokens are not bound to the browser: an attacker can plant any server-issued token. Over plain HTTP the HMAC therefore adds nothing, contrary to the f223ca6 commit message. In production, HTTPS and `__Host-` carry the defence.

**Fix:**
- Bind the SAML state to a `__Host-` cookie (Path=/) instead of a path-scoped one, keeping SameSite=None.
- Prefix or HMAC the flash cookie.

#### RG-8 · Low · Confirmed (code): the S-11 upgrade marks every existing SAML source as email-authoritative, and such sources now produce `email_verified=true`
**Where:** `internal/store/migrations/sqlite.sql:641` (the same in `postgres.sql`); `saml_source.go:205, 273-276`; `email_verified.go`.

**What:** schema 60 sets `email_trusted=true` for every pre-existing SAML source, which keeps the old behaviour. Since 0b564a8, a JIT sign-up through a trusted source also records the address as verified. ID tokens and userinfo then send `email_verified=true`, where before they always sent `false`. The upgrade therefore *raises* the trust given to SAML IdPs whose users can edit their own `mail` attribute, which is the exact S-11 scenario.

**Impact:** relying parties that auto-link accounts on a verified email can be taken over for addresses not yet used in NativeSSO.

**Fix:**
- Migrate existing sources to `email_trusted=false`, and list them for the administrator to opt in.
- At least, do not record verification for sources that were trusted only by migration.

#### RG-9 · Low · Confirmed (code): scope allow-list gaps (S-5 and S-6 residual)
**Where:** `internal/store/oidc.go:135` (`SetOIDCClientScopes`); legacy clients have no row and are unrestricted (`ScopesRestricted=false`).

**What:**
1. Every client created before schema 61 can still request `groups` and `offline_access`.
2. Someone with `applications.write` on one app can enable the `groups` scope without `users.read`. That releases the group memberships of everyone who signs in, which is what S-6 put behind `users.read` for the `groups` claim mapping (`requireDirectoryDataRight`).

**Fix:**
- Call `requireDirectoryDataRight(ctx, "groups")` when `groups` is added.
- Bring legacy clients under the default list at migration, or flag them prominently.

#### RG-10 · Low · Confirmed (code): PKI name rules leave most of the Subject and the URI path unconstrained (C-3 residual)
**Where:** `internal/pki/pki.go:480-481` (`plan.Subject = csr.Subject`); `internal/pki/names.go` (checks CN, DNS, IP, email, and URI host only).

**What:** O, OU, L, ST, C and serialNumber are copied from the CSR unchecked. For example, `O=system:masters` grants cluster-admin in Kubernetes client-certificate authentication. `uri:` rules check only the host, so `spiffe://example.com/<any workload>` matches. Approval is still required.

**Fix:**
- Add per-profile Subject templates or allow-lists, or drop O and OU unless allowed.
- Allow `uri:` rules with a path prefix.
- Show the full Subject on the approval page.

#### RG-11 · Low · Likely: the passkey decoy can still be told apart (A-11 residual)
**Where:** `internal/httpserver/passkeys.go:114-125`; `cookies.go:199`.

**What:** an unknown user always gets exactly one 43-character credential ID (32-byte HMAC). Real users return their actual IDs: often several, and of authenticator-specific lengths (16, 20, 64 bytes and so on).

**Fix:** derive decoy IDs with lengths and counts that match the real distribution, or return no `allowCredentials` for name-based passkey sign-in.

#### RG-12 · Low · Confirmed (code): the updater trust anchor fails open (C-15 residual)
**Where:** `internal/update/update.go:67` (`CheckTrustAnchor` returns `anchored=false` with no error when the fingerprint is empty); `.github/workflows/release.yml:75-81` builds with `${{ vars.UPDATE_KEY_FINGERPRINT }}`, which may be empty, and does not fail. Manifests are skipped when `UPDATE_SIGNING_KEY` is missing (`:128`).

**What:** if the repository variable is unset, the release binary trusts any `--pubkey` and only prints a note. The repository is on Gitea, where GitHub `vars` and `attest` may not exist at all.

**Fix:** fail the release job when `UPDATE_KEY_FINGERPRINT` is empty on a tag build, and make `update apply` refuse unanchored builds unless `--trust-key-fingerprint` is given.

#### RG-13 · Low · Confirmed (code): destructive directory operations have no ceiling
**Where:** `internal/store/directory.go:73` (`RemoveGroupMember`), `:90` (`RemoveGroupChild`), `:114` (`DeleteRole`), `:126` (`UnassignRole`), `:149` (`SetServiceAccountActive(false)`), `:678` (`DeleteServiceAccount`).

**What:** a delegate with `roles.manage`, `groups.write` or `service-accounts.write` can strip roles or memberships from people more privileged than themselves, or disable the SCIM integration account. This is a DoS and lockout of delegated administration, not an escalation.

**Fix:** apply `requireCovers` to the rights being removed, as for granting.

#### RG-14 · Low/Info · Confirmed (code): data exposure from outbound provisioning
**Where:** `internal/httpserver/provisioning.go:81-91`; `internal/store/app_scim.go:259-305, 408-421`; `scimclient/client.go:129-136, 146-154`.

**What:**
- Preview, Test and Sync need only `applications.write` on the app (`canChange`). Preview returns up to 10 usernames without `users.read`, which Z-15 required for listing users.
- Unverified emails are pushed as `primary` (the per-user `email_verified` is ignored).
- Every NativeSSO group containing a provisioned user is pushed with its name, including administrator groups.
- Remote ids up to 1 MiB are stored unbounded. A hostile endpoint can store up to 500 MB per run.

**Fix:**
- Require `users.read` for preview.
- Send emails only when verified, or mark them unverified.
- Provision only the groups the administrator selects.
- Cap remote ids at about 256 bytes.

#### RG-15 · Info: rate-limit evasion with an IPv6 /48
**Where:** `internal/ratelimit/ratelimit.go:66-103`.

**What:** keys are per /64, and LRU eviction drops idle keys when 50,000 are held. An attacker with a /48 (65,536 /64s) can rotate networks, or push their own bucket out, so per-client limits do not bind them. The per-user lockout still applies.

**Fix:** add a coarser /48 bucket.

#### RG-16 · Info: Windows builds are not production-safe, and the test suite fails on Windows
**Where:** `internal/store/flock_other.go`, `internal/update/flock_other.go` (no-op locks); `config/envfile.go` (every Windows file reports mode 0666, so the env file is always refused).

**What:** see the test results below. The code says Windows is for development only, but nothing prevents running `server` there. The no-op locks mean backup, restore and key rotation are not excluded from a live server.

**Fix:** refuse `server`, `worker` and the maintenance commands on `!unix`, or implement `LockFileEx`. Skip the Unix-only tests with `runtime.GOOS` guards.

#### RG-17 · Info: PostgreSQL divergence is not verified
**What:** there are no `UNIQUE(lower(username))` or `UNIQUE(lower(groups.name))` indexes on PostgreSQL. Under READ COMMITTED, two concurrent JIT or SCIM creates that differ only in case both pass the COUNT check. `Authenticate`'s `QueryRow ... lower(username)=lower($1)` then picks an arbitrary row (the M-3 ambiguity). SQLite `lower()` is ASCII-only, while PostgreSQL's is Unicode, so uniqueness differs for non-ASCII names and emails. The `INSERT ... SELECT $1` statements in `proxy.go:232` and `store.go:525` were not run against PostgreSQL by me (the R-11 and R-17 history shows this class of bug).

**Fix:** a concurrency-safe unique index (create it `CONCURRENTLY` after a duplicate report), and a PostgreSQL CI job (it exists in release.yml; also run it in ci.yml).

---

### Areas found clean
- **Stateless passkey challenges:**
  - HMAC with a purpose-derived key;
  - the expiry and `next` (`safeNext`) are inside the MAC;
  - the challenge is compared exactly as a string in the signed clientDataJSON, so a non-canonical base64 replay does not work;
  - single use through `INSERT ... ON CONFLICT DO NOTHING` with the RowsAffected check, which is atomic;
  - user handle checked against the credential owner;
  - nothing stored for anonymous requests.
- **Key ids and subkeys:**
  - HKDF-style subkey per kind;
  - AAD still names purpose and row;
  - a v1 to v2 downgrade cannot cross kinds;
  - the rotation registry includes the App SCIM token (`(app_kind||':'||app_id)` matches the purpose) and the CA key, file and token kinds.
- **SCIM client transport:** HTTPS-only (HTTP only for loopback), no redirects, the egress filter is applied at dial time, the token is not in errors, the response body is capped at 1 MiB, and filter values are quoted safely (`%q` gives JSON-compatible escapes).
- **App SCIM token storage:**
  - sealed and bound to the app row;
  - re-entry required when the URL changes;
  - removed with the application (`app_access.go:192`);
  - saving requires `users.read`;
  - the mass-removal guard and the paused-app guard work.
- **email_verified:** bound to the address (case-insensitive), so any change of email ends it. Self-verification is refused, `requireAffectsUser` applies, and the claim is released only under the email scope.
- **Scope allow-list enforcement:** checked at authorize; refresh refuses and revokes on a withdrawn scope.
- **Timing floor:** applied after the work, released when the context is cancelled, and outside the Argon2 slot. Its only side effect is lower RADIUS throughput (64 in flight, each held for 500 ms), which is acceptable.
- **`__Host-` handling:**
  - the prefix is applied only when Secure, Path=/ and no Domain all hold;
  - unprefixed protected cookies are dropped;
  - outpost cookies are quarantined, and trusted only for http:// apps.
- **Updater:** the product, channel and expiry checks are correct; `apply` refuses unbound manifests by default; the fingerprint comparison is constant-time.
- **Egress:** loopback, NAT64 and 6to4 are refused; LDAP, RADIUS, SMTP and GPG use `ConnectorDialer`.
- **Z-12:** audit retention below 90 days needs an administrator, and disabled tasks cannot be run on demand.
- **A-1:** the full sweep runs once; the placeholder tests now run and pass (they no longer skip).

---

### Previous findings: verified status (current code)

| ID | Status | Evidence / note |
|---|---|---|
| H-1 LDAP BER crash | Fixed | `decodeInteger` caps at 4 bytes and is sign-correct (`ldapserver/server.go:842`); `recover` at `:180` |
| H-2 / M-1 / L-1 | Fixed (not re-tested here) | Parse once, caps; another reviewer covers LDAP |
| A-1 placeholder without link | Fixed | Full sweep with a marker; 4 tests pass, none skip |
| Z-1 service-account mint | Fixed | `CreateRole` and `CreateServiceAccount` ceilings (`directory.go:393, 486-500`) |
| Z-2 radius.manage takeover | Partly | Linking is ceilinged; retargeting only protects full admins (RG-4) |
| Z-3 ldap.manage | Partly | Secret re-entry and admin-linked guard; delegates and non-admin privileged groups are exposed (RG-4) |
| Z-4 signing keys | Fixed | `requireAdminActor` in `keys.go:83`, `custom_cert.go:56,81`, `saml.go:236,264` |
| Z-5 users.write takeover | Fixed | `requireAffectsUser` in users.go and SCIM; SCIM limited to provisioned users |
| Z-6 roles/groups ceiling | **Bypassed** | Web and API are fixed; the SCIM provider is not (RG-1, test) |
| Z-7 disabling admins | Fixed | `SetUserActive` calls `requireAffectsUser` (`users.go:40`) |
| Z-8 LDAP create attributes | **Partly / bypassed** | `uid_number` and `gid_number` fields (RG-5) |
| Z-10 / F-26 outpost binding | Partly | Idle timeout and legacy sessions (RG-6) |
| Z-11 / F-15 SCIM source safeguards | Partly | Admin groups held; non-admin privileged groups are not (RG-4) |
| S-1 SAML redirect signature | Partly | Encoded and repeated names fixed; SAMLResponse/SAMLRequest confusion (RG-3, test) |
| A-2 / A-3 re-verification | Fixed | `verifyAccountSecurity` on TOTP, linking, passkeys and tokens; second factor required when enrolled |
| A-4 API token MFA | Fixed (code read) | `loadSession` requires MFA for `/account/api` under `RequireAdminMFA` |
| M-2 / A-6 / A-10 throttling | Fixed, residual | Real IP and separate budget; /48 rotation (RG-15) |
| C-1 / F-28 secrets follow destination | Fixed | `sources.go:102-105, 250-252`; SMTP `access.go:560` |
| A-7 / F-31 cookies | Partly | SAML state cookie and flash (RG-7) |
| M-3 / M-4 rename and email collisions | Fixed in code | PostgreSQL unique indexes still missing (RG-17) |
| S-2 / S-3 | Fixed | Freshness, Destination and ID cache (per process, so replay across nodes within 5 minutes; Info); GET no longer signs out |
| S-5 scope allow-list | Partly | Legacy clients unrestricted; `groups` scope without `users.read` (RG-9) |
| S-11 SAML email trust | Partly | Existing sources trusted by migration, now with email_verified=true (RG-8) |
| A-11 passkey begin oracle | Partly | Decoy can be told apart (RG-11) |
| A-13 discoverable challenges | Fixed | Stateless and single use |
| C-3 / F-34 PKI names | Partly | Subject O/OU and URI path unconstrained (RG-10) |
| C-12 key ids and subkeys | Fixed | |
| C-14 file-backend CA keys | Fixed (code read) | Sealed with kind "CA key file" and rotated |
| C-15 updater anchor | Partly | Fails open without a fingerprint (RG-12) |
| A-17 timing floor | Fixed with documented residual | |
| Z-12 audit retention | Fixed | |
| Z-13 / Z-14 egress | Fixed | Connectors allow private ranges by design; the internal port-scan surface remains for connector admins (Info) |

#### "Not done" items, re-assessed
| Item | Still open? | Current severity |
|---|---|---|
| L-2 rest: PROXY protocol for LDAP behind a TCP proxy | Open | Low (all clients collapse to 127.0.0.1 behind a TCP proxy, which defeats the per-IP caps and the loopback SASL rule) |
| PostgreSQL `lower()` unique indexes | Open | Low (TOCTOU duplicates under concurrency, see RG-17) |
| LDAP app passwords / LDAP binds bypass MFA | Open by design | Medium for MFA-dependent deployments: the LDAP bind is a password-only oracle that also returns the directory |
| Per-entry LDAP visibility | Open | Low |
| Online rotation with two keys | Open (key ids are now in place) | Info |
| Off-server audit log | Open | Low (audit retention floor added) |
| Timing floor residual (slow upstream) | Open, documented | Info |
| F-16 refresh-token families and reuse detection | Open (no family or reuse logic in `store/oidc.go`) | Low |
| F-17 logout revocation / `end_session_endpoint` | Open (absent) | Low to Medium: refresh tokens live 30 days after IdP sign-out |
| F-19 client-auth lockout | Open | Info (256-bit secrets) |
| F-20 `azp` / `sid` claims | Open | Info |
| F-35 HKP upload email verification | Open, off by default | Low |
| GitHub Actions SHA pinning | Fixed (all pinned) | n/a (the repo is on Gitea, so check the workflows actually run there) |

---

### Build and test results (Windows 11, go1.27.5, SQLite only)
- `go build ./...`: OK.
- `go vet ./...`: OK, no findings.
- `go test ./... -count=1 -timeout 15m`: exit 1. Every package passed except four: `cmd/nativesso`, `config`, `store` and `update`. All failures are Windows platform or flaky timing, not logic regressions:
  - `cmd/nativesso`:
    - `TestSQLiteRestoreWithRollback` ("invalid uri authority" from a Windows path in the `file:` URI);
    - `TestPackagedUnitCountsOnlyWhenEnabled` (symlink privilege).
  - `config`: `TestLoadEnvFile`, `TestEnvFileIgnoresForeignNamesAndRefusesWritableFiles`, `TestUpgradeEnvFileAddsOnlyMissingSettings` (every Windows file reports mode 0666, so the loader refuses it; see RG-16).
  - `store`:
    - `TestMaintenanceLockExclusion` (the lock is a no-op on Windows, RG-16);
    - `TestBackupVerifyAndRestoreSafety` (Windows `file:` URI);
    - `TestSQLiteFileURLFormsAreRestricted` (chmod is not effective on Windows);
    - `TestPasswordChecksTakeAtLeastTheTimingFloor`: **flaky**. It failed under the full parallel run ("with the floor off a check was still delayed", because a dummy Argon2 took more than 280 ms under load) and passed 3 of 3 times when run alone.
  - `update`: `TestSignVerifyApplyAndRollback` ("sync <dir>: Access is denied" on Windows).
- The httpserver suite took about 390 s and the store suite about 300 s, both passing apart from the above.
- The suite was not run on Linux or PostgreSQL.

### Housekeeping
- The throwaway tests (`internal/store` and `internal/saml` `zz_audit_delta_test.go`) ran only in a scratch `git archive` copy, which was deleted afterwards.
- One copy briefly placed in the live tree was removed before it compiled successfully.
- `git status` shows no files of mine. The untracked `zz_audit_*_test.go` files present belong to the other parallel reviewers.
