# Administration guide

Sign in at `/login`, then use the left menu of the admin interface (`/admin`). Every
administrative page is protected by a **permission**; the first administrator has all of them.
Settings that need a restart (LDAP/RADIUS listeners) say so on the page.

**Tables.** A table that is wider than the page scrolls sideways. Drag the right edge of a column header to resize that
column (or focus the handle and press the left and right arrow keys, with Shift for larger steps); double-click the handle
to restore the automatic width. The widths are remembered in the browser, per page and table.

## 1. Identity

### Users (`/admin`) — `users.read`, `users.write`
Create users, **disable/enable** them, **edit their profile** (display name, email) and **reset passwords**.
Disabling or resetting a password ends all of the user's sessions and OIDC tokens immediately. You cannot
disable yourself or the last active administrator. Only an administrator can reset the password or edit the
profile of another administrator: with `users.write` alone that would be a path to taking over the account.

Users synchronized from an **LDAP source** sign in against the directory. Their password reset and profile
edit are written to the directory when the source enables [write-back](#ldap-write-back), and refused
otherwise, because a local change would be ignored at sign-in or undone by the next synchronization.
The same holds for **group membership and nesting** of directory groups, and users and groups can be
**created directly in the directory**: see [writing groups and creating entries](#writing-groups-and-creating-entries).
Users provisioned by a SCIM source are edited at the source.

**Administrators.** *Make administrator* / *Remove administrator* (on the users page, visible only to
administrators) grants or removes the administrator flag, which carries every permission. Holding
`users.write` is deliberately **not** enough to do this, and the last active flagged administrator cannot
be demoted, so there is always a recovery account. A user who is an administrator only through a
group is shown as "Administrator via group".

**User page** (`/admin/users/<id>`, click a name): profile, sign-in factors, groups, and every application
with whether the user may use it and why: open to all users, assigned directly, or member (directly or
through a nested group) of an assigned group. Group-granted applications appear here automatically.

### Email verification (`/admin/email-verification`) — `users.read`, `users.write`
Applications receive `email_verified` with every user's address, and some refuse a sign-in while it is
`false` (Vaultwarden says *"Email is not verified by the SSO provider"*). This page lists every address
with its state (*Verified*, *Not verified*, *Link sent* or *Denied*), who decided and when. Per row, or for
the selected rows:

* **Accept** marks the address verified, recorded under your name.
* **Deny** rejects it: applications keep receiving `email_verified=false`, outstanding links stop
  working, and no link can be sent for it.
* **Send link** emails the user a single-use link, valid for 24 hours. Opening it shows a *Confirm*
  button (so mail scanners that open links do not use it up); pressing it verifies the address. Needs
  email delivery (the *Email* page, `/admin/email`). A second link inside 2 minutes is refused.
* **Reset** returns a verified or denied address to *Not verified*.

A decision belongs to the address: when the address changes, by an administrator or a synchronization,
it starts over as not verified and outstanding links stop working. Nobody can accept their own address;
users, administrators included, verify their own with *Verify my email address* on *Account security*.
Only an administrator can handle an administrator's address. The same buttons are on each user's page.
Every decision is in the audit log (`user.email_verified`, `user.email_denied`,
`user.email_unverified`, `user.email_verification_sent`).

### Groups (`/admin/groups`) — `groups.read`, `groups.write`
Groups can contain users and other groups (cycles are rejected). Each group lists its members
and child groups with *remove* buttons. Membership is inherited through nesting everywhere
(RBAC, claims, SAML attributes, proxy access, RADIUS policy, LDAP).

**Administrator groups.** An administrator can click *Make members administrators* on a group: its members,
and members of groups nested inside it, become administrators (useful to map a directory group such as
"Domain Admins" from an LDAP source). To prevent privilege escalation, only administrators may change the
members or nesting of such a group (or of any group nested inside one), designate groups, or edit them over
SCIM; `groups.write` alone cannot. Revoking the designation removes the access at once.

### Roles and RBAC (`/admin/roles`) — `roles.manage`
A role is a set of permissions assigned to users, groups or service accounts. Permissions are
global (e.g. `users.write`) or **scoped to one object**:

* `applications.read|write@application:<id>` — one OIDC application
* `groups.read|write@group:<id>` — one group and its nested groups

The role form has a "Scoped permissions" section with a checkbox per object. A scoped grant never
acts as a global one, and write does not imply read. Roles can be deleted and unassigned.

Permission names: `users.read/write`, `groups.read/write`, `applications.read/write`,
`service-accounts.read/write`, `audit.read`, `roles.manage`, `policies.manage`, `ldap.manage`,
`radius.manage`, `sources.sync`, `tasks.manage`, `notifications.manage`, `scim.manage`, `social.manage`,
`proxy.manage`, `branding.manage`, `pki.admin`, `pki.request`, `pki.approve`, `pki.read`.

`sources.sync` grants the right to trigger LDAP source synchronisations (via the web UI or the API)
without full `ldap.manage`; useful for automation service accounts.

### Service accounts (`/admin/service-accounts`)
Machine identities with a bearer token (shown once) and roles. *Disable* blocks the token;
*Rotate token* issues a new one and revokes the old. Used by SCIM and by `/api/v1/whoami`.

**API: trigger an LDAP source sync** (`ldap.manage` or `sources.sync`):

```
POST /api/v1/sources/ldap/{id}/sync
Authorization: Bearer <service-token>
```

Returns `200 OK` with `{"source_id","users","groups","status"}` on success, or an error object.

### Audit log (`/admin/audit`) — `audit.read`
Every administrative and authentication event. Notification rules (below) can forward events.

## 2. Authentication

### Account security (`/account/security`) — every user
This is the **self-management screen and the home page of ordinary users**: after sign-in, users with no administrative permission land here, and administration pages they may not use send them back to it. Administrators land in the administration area (the page of the first area they may manage) and find an *Administration* link on this screen.

The screen has these sections:

* **Profile** — username and email (read-only: only an administrator changes the email, because it drives recovery and account linking) and an editable **display name**. For users from an LDAP source the name is written to the directory when profile write-back is enabled on the source; SCIM-provisioned users change it at the source.
* **Applications** — the OIDC, SAML and proxy applications the user may open, with the sign-in requirement, and the user's groups. Applications the user is not assigned to are not listed.
* **Password** — change it after proving the current password (and an authenticator or recovery code when TOTP is enrolled). For an LDAP user the new password is written to the directory when password write-back is enabled, and refused with an explanation otherwise. Changing it ends every session and token, including the current one.
* **Sign-in requirement** — *Default* (a second factor is asked for when an authenticator is enrolled or a policy requires it) or *Always*: a password alone is never accepted for this user, on the web sign-in, social and SAML included; an authenticator code or a passkey is needed. *Always* needs an enrolled factor, and the last authenticator or passkey cannot be removed while it is on; going back to *Default* needs the current password or a verification code.
* **Active sessions** — the browsers where the user is signed in (start, expiry, method, whether a second factor was used), with *End session* for each other one and *Sign out all other sessions*. Only the user's own sessions can be ended; the current one is ended by signing out.
* **Recent activity** — the user's own latest audit events (type, time, address), without payloads.
* **Passkeys (WebAuthn), authenticator (TOTP) with recovery codes, linked sign-in providers.**
  **Signing in with a passkey needs no username.** On the sign-in page, choose a passkey from the
  username field's autofill list (browsers that support it), or press *Sign in with a passkey* with the
  username left empty: the device offers the passkeys it holds for this site and the passkey says who is
  signing in. Typing a username first still works. A passkey is offered this way when it was created as a
  discoverable (resident) credential, which is what NativeSSO asks for when registering; a passkey made on
  an authenticator that cannot store one still needs the username. A disabled account cannot sign in.
  The step-up page (`/step-up`) asks for the passkey as soon as it opens when a passkey is the way to
  confirm: a policy requires one, or no authenticator app is enrolled. When an authenticator code is also
  possible the code field keeps focus and *Use a passkey* stays a button; after a wrong code the page does
  not prompt again. Dismissing the prompt leaves the button to try again.

TOTP authenticator with ten single-use recovery codes, passkeys, and linking/unlinking of
external sign-in providers (social and SAML).

### Authentication policies (`/admin/policies`) — `policies.manage`
Require MFA, with a maximum age, for the contexts *login*, *oidc* or *admin*, for everyone,
administrators or holders of a permission. Users without a usable factor are refused.

### Password recovery
When SMTP is configured, `/login/forgot` emails a single-use link valid 30 minutes (one request per
account per two minutes; identical answer whether or not the account exists). A reset signs the
user out everywhere and never bypasses MFA. Accounts managed by LDAP, RADIUS, SCIM or social/SAML
sign-in are excluded. Without SMTP use `nativesso admin reset-password`.

### Login risk controls
Web password sign-in is throttled (5 failures per username+address, 20 per username, 40 per
address, per 15 minutes) and a sign-in from a network the account has not used in 90 days is
audited and, with email configured, mailed to the user.

## 3. NativeSSO as a provider

### OpenID Connect (`/admin/applications`) — `applications.read/write` (scopable)
Requires `NATIVESSO_OIDC_ENABLED=true`. Register applications (confidential or public/PKCE),
exact redirect URIs, then per application: **edit**, **rotate secret**, **delete**, and
**claim mappings** (map `username`, `email`, `display_name`, `user_id`, `is_admin`, `groups`, a
static value, or a [directory attribute](#directory-attributes) to any non-reserved claim). The `groups` scope adds a `groups` claim.
The page always shows a **Connection details** panel with every address an application needs:
issuer, discovery (`/.well-known/openid-configuration`), authorization, token, userinfo, JWKS and
revocation endpoints, plus scopes, PKCE (S256, required by default) and client authentication
methods. The same list appears next to the one-time secret after registering, and under
**Connection details** for each application. **Require PKCE** (under Manage, confidential
applications only) can be set to *optional* for software that cannot send PKCE, such as memos;
the client secret still protects the code exchange, PKCE is still verified when sent, and a
verifier sent for a code issued without a challenge is refused. Public clients always need PKCE.
**Skip consent screen** can be enabled per application (under Manage, all client types) to bypass
the user-facing authorization page for trusted first-party apps; authorization codes are then
issued immediately without user interaction. When `prompt=consent` is passed the screen is still
shown. **Allow sign-in in a popup window** (under Manage, off by default) is for software such as HashiCorp Vault that opens the sign-in in a popup and watches whether it closed; NativeSSO normally sends `Cross-Origin-Opener-Policy: same-origin`, which cuts that link. When on, `unsafe-none` is sent instead on the sign-in pages shown while signing in to that application (the authorization page, sign-in, second factor, step-up and consent), which weakens cross-origin window isolation for those pages only; every other page keeps `same-origin`. Tokens can be revoked at `/oauth2/revoke` (RFC 7009). Unsupported: request objects, implicit/hybrid flows, dynamic registration.

### SAML 2.0 applications (`/admin/applications`) and identity provider (`/admin/saml`) — `applications.read/write`
Requires `NATIVESSO_SAML_ENABLED=true`. SAML service providers are listed on **Applications** next to
the OIDC clients (type *SAML*; visible to administrators with `applications.read` on every application).
Give service providers `/saml/metadata` and register each one: name, entity ID, one or more **ACS URLs**
(one per line; the first is the default) and NameID format (email or persistent). Under *Manage* you can:

* **Edit** the name, entity ID, ACS URLs and NameID format. A request may name any registered ACS URL;
  the response is posted there. A request that names none gets the first one without a wildcard; an
  unregistered one is refused, with an error naming the requested and the registered URLs. Scheme and
  host compare without regard to case and an explicit `:443`/`:80` is ignored. **Wildcards:** `*` in the
  path or query matches any text (`https://app.example.com/*` accepts `https://app.example.com/index_sso.php?acs`);
  it is refused in the scheme, host or port, so a pattern never sends assertions to another site or over
  plain HTTP.
* Set a **single logout URL** and a **request-signing certificate** (then unsigned or wrongly signed
  requests are refused).
* Choose the **attributes released**. With no mappings an assertion carries `uid`, `displayName`, `email`
  and `groups`. Each mapping sends one attribute name (a plain name or a URI such as
  `urn:oid:0.9.2342.19200300.100.1.3`) from a user property: username, email, display name, group names,
  user ID, administrator flag, a static value, or a [directory attribute](#directory-attributes). Once any
  mapping exists, only mapped attributes are sent;
  empty values are left out.
* Manage **access** (below), **disable**, or **delete** the application.

The page shows the **identity provider details** for providers configured by hand: IdP entity ID, metadata,
single sign-on and single logout URLs, NameID formats, and the signing certificate (PEM and SHA-256
fingerprint); after registering a provider you land on them next to its entity ID and ACS URLs. Assertions
are signed (RSA-SHA256 by default). The **SAML identity provider** page (`/admin/saml`) keeps the same
details and the signing keys. **Signing certificate rotation:** *Stage* a new key (published
next to the current one), let providers re-import the metadata, then *Activate* it; the old one stays
published 30 days.

**SAML message log** (`/admin/saml/debug`, also `/saml/debug`; administrators only; in the sidebar under
System): *Start recording* for 15 minutes, 1 hour or 4 hours, and NativeSSO stores every SAML message it
receives or sends: AuthnRequests and logout messages from service providers, the Responses it posts back,
and the messages exchanged with SAML sign-in sources. Each message is a block you open to read: the time,
direction, party (issuer or destination host), message type, binding (and whether a redirect was signed),
how NativeSSO answered (for example the ACS mismatch error, or the redirect it sent), the endpoint,
RelayState and the XML, indented, with a *Copy XML* button; *Expand all* and *Collapse all* open every
block. Recording turns itself off at the chosen time or with *Stop recording*; messages are kept for at
most four hours (the latest 500) and *Delete all* removes them at once. Signature and digest values are
not stored. Starting, stopping and deleting are audited (`saml.debug_*`). Responses carry assertions and
users' attributes, so record only while you investigate.

**OpenID Connect message log** (`/admin/oidc/debug`, also `/oidc/debug`; administrators only; in the sidebar
under System) is the same for NativeSSO's OpenID Connect endpoints (authorize, token, userinfo, revoke): for
each request the parameters, the headers that matter, how NativeSSO answered (status, the redirect target, the
error and its description), the claims of an ID token decoded, and the time it took. Authorization codes, access
and refresh tokens, client secrets, PKCE verifiers, passwords and cookies are shown as `[redacted]`. It is switched
on and off the same way, for at most four hours, and events are kept for four hours (the latest 1000).

**Debugging one source.** Every LDAP, RADIUS, SCIM, social and SAML source has a **Debug** button on its row
(`/admin/debug/source`). While recording is on for that source, for at most four hours, everything NativeSSO does for
it is traced in full, and the *Test*, *Inspect*, *Detect* and *Synchronize* buttons show the exact error instead of the
general message (for that source only). The trace holds, for LDAP, the connection (URL, TLS mode, trusted CAs, the
certificate the server presented and why it was refused), StartTLS, each bind (the DN, never the password), each search
(base DN, scope, filter, attributes, and the entries returned with their attributes) and any write, with LDAP result codes
by name, and what a synchronization imported and skipped; for RADIUS, the request, the response code and attributes and the
Response Authenticator check (which says when the shared secret is wrong); for SCIM and social sources, every HTTP request
and response with its timing; and for social and SAML sources also the callback, each validation, the claims or attributes
and the decision about the account. Passwords, shared secrets, tokens, codes and authorization headers are replaced with
`[redacted]` before anything is stored. A trace can still hold names, email addresses and group memberships, so record only
while you investigate.

**OIDC scope allow-list.** Each OIDC application has the list of scopes it may be granted (*Applications*, *Scopes this application may ask for*). A new application starts with `openid profile email`; `groups` (group names in tokens) and `offline_access` (30-day refresh tokens) are ticked explicitly. A request for another scope fails with `invalid_scope`, and a refresh does not carry forward a scope that was withdrawn. Applications created before this release have no list and may ask for every scope; saving a list brings them under it.

**Trusting a SAML source's email.** A SAML source's email addresses count as verified only when *Trust the provider's email addresses as verified* is ticked. Without it the allowed-domain check fails and the address is not stored on a new account, so automatic account creation needs it on, and it cannot be switched off while creation is on. Sources that existed before this release keep it on; new sources start with it off.

### Provisioning to applications (SCIM) — `/admin/provisioning`

NativeSSO can keep an application's own user list in step with who may use it, by acting as a SCIM 2.0 client of that application. For each OIDC, SAML or proxy application you can see, set the application's **SCIM base URL**, a **bearer token**, whether it is on, and what happens when a user loses access: **deactivate** the account (default) or **delete** it.

* **What is provisioned.** The active users that the application's access model lets in (everyone, or the assigned users and groups, including nested groups) and the groups that contain them, with each user's username, display name and email. No password is ever sent. An account that already exists in the application with the same username is adopted, not duplicated.
* **When.** The *app-provisioning* scheduled task reconciles every enabled application every five minutes (see *Scheduled tasks*), and **Sync now** does it at once. It compares what the application should hold with what was provisioned before, so any change to access, groups, profiles or disabled users is picked up, and anything that failed is retried automatically: first after a minute, then with growing delays up to six hours. **Sync now** retries immediately. A run gives up after repeated "unreachable" answers and does at most 500 operations.
* **Safety.** *Preview* shows what the next run would do without contacting the application. A run that would remove most of the accounts at once (more than half, and more than two) is held back and reported: it usually means a wrong access setting. A paused application is never read as "remove everyone". Deactivation is the default so nothing is lost. The URL must pass the outbound-address filter (`NATIVESSO_ALLOW_PRIVATE_EGRESS` for internal applications). The token is stored sealed and is kept only while the address is unchanged. Because it sends user data to an address chosen by the application's administrator, saving settings needs `users.read` as well as write access to the application. Every run and change is in the audit log (`app_scim.*`).
* **Removing the settings** leaves the accounts already created in the application as they are.

### SCIM 2.0 provider (`/scim/v2`) — `scim` enabled by `NATIVESSO_SCIM_ENABLED=true`
Point an identity provider (Azure AD, Okta, …) at `https://<issuer>/scim/v2` with a service-account
token whose role has `users.read/write` and `groups.read/write`. Users and groups: list, get, create,
PUT, PATCH, DELETE (user DELETE deactivates). Administrators cannot be changed over SCIM.

### LDAP/LDAPS server (`/admin/ldap`) — `ldap.manage`
Read-only virtual directory (`dc=…`, `ou=users`, `ou=groups`), simple and SASL PLAIN bind, paged
results, substring filters, StartTLS/LDAPS, optional Active Directory style attributes
(`sAMAccountName`, `userPrincipalName`, `memberOf`), **bind group** (only members may bind) and an
**anonymous attribute whitelist**. Run with `nativesso ldap`; restart after changes.

### RADIUS server (`/admin/radius`, `/admin/radius/policy`, `/admin/radius/sessions`) — `radius.manage`
Clients by CIDR with per-client secrets; PAP. Users with a second factor receive an
**Access-Challenge** and must answer it; a per-client required group; reply attributes (standard
and vendor-specific) per client/group; accounting sessions are tracked and listed. CHAP, MS-CHAPv2
and EAP are not supported. Run with `nativesso radius`.

### Application access (on each application's page)
Every OIDC and SAML application (`/admin/applications`, under *Manage*) and proxy application
(`/admin/proxy`) has an **Access** section on its own page:

* A user or group that already has access is no longer offered in that application's *Assign* list; it
  returns when you remove the assignment.
* `/admin/access` (*Test access* in the menu) only explains why a given user can or cannot use an application.

* **Who may use it.** *All users* (the default, and the behaviour before this page existed) or *Only
  assigned users and groups*. Assign users, or groups, which include the members of their nested groups.
  A limited application with nobody assigned admits nobody. Disabled users and applications are always refused.
* **Sign-in requirement.** *Any sign-in* (one factor), *Two-factor* (authenticator code or passkey), or
  *Passkey*. A session that does not meet it goes through step-up (`/step-up`) before continuing; for
  *Passkey* only a passkey is offered, and a user without one is told to register it in *Account security*.
  It works alongside the global [authentication policies](#authentication-policies-adminpolicies--policiesmanage).
* **Accepted sign-in methods.** Leave all unchecked to accept any, or tick the ones the application
  accepts: *Password (local accounts)*, *Passkey (WebAuthn)*, and each LDAP, RADIUS, social and SAML
  source. Every session records how it was opened (an LDAP or RADIUS user's password counts as that
  source; the two-factor step keeps the first factor's source). A user who signed in another way is sent
  to the sign-in page, which then offers only the accepted methods; when *Passkey* is the only one,
  confirming a passkey on the step-up page is enough, and a passkey confirmed by step-up counts as a
  passkey sign-in. `prompt=none` and passive SAML requests get `login_required` instead. If a source is
  removed, the application shows it as *Removed source* until you save again.
* **Enforcement.** At OIDC authorization and code exchange, and on every refresh (removing access stops
  the application's refreshes), on every SAML request, and when signing in to a proxy application.
  A denied OIDC request returns `access_denied` to the application; `prompt=none` with an unmet requirement
  returns `interaction_required`. Denials are audited as `app_access.denied`.
* **Test access.** Pick a user and an application to see *Allowed* or *Denied* with the reasons, the sign-in
  requirement, and whether the user has the factor it needs. Below the result, **Data sent** lists exactly
  what the application receives for that user, built the way a real sign-in builds it: the OIDC claims for
  the scopes it may ask for (or the scopes you type, for example `openid email`), including
  `email_verified`; the SAML NameID and attributes; or the identity headers of a proxy application. It
  needs `users.read`, since it shows the user's address, groups and directory attributes.
* **Delete** an application of any kind (type its name to confirm). Its access settings are removed with it.

Changing an application's access needs the permission that already governs it: `applications.write` (for
OIDC, scoped per application) for OIDC and SAML, `proxy.manage` for proxy applications. A proxy application's
former *required group* was converted into a group assignment when upgrading.

## 4. NativeSSO as a consumer (sources)

| Source | Page | Notes |
| --- | --- | --- |
| LDAP / RADIUS | `/admin/sources` | LDAP: TLS verification, preview, scheduled sync, bind authentication, optional profile and password [write-back](#ldap-write-back). RADIUS: PAP, JIT users, **Access-Challenge** answered on the sign-in page |
| Social OIDC | `/admin/social` (`social.manage`) | Any OIDC provider with discovery; PKCE; RS256/ES256 ID tokens; optional account creation (domain restriction needs a verified email) |
| SAML | `/admin/saml/sources` (`social.manage`) | SP-initiated; strict response validation; optional account creation |
| SCIM | `/admin/scim` (`scim.manage`) | Pulls users/groups; collisions are skipped, never taken over; removed users are disabled |

### How an LDAP source identifies its users
Each synchronization has to decide which local account an entry belongs to. On the source's form,
**Identify directory users by** sets that, per source:

| Choice | The account follows the entry when… | Notes |
| --- | --- | --- |
| **The entry's DN** (default) | its DN is unchanged; a moved entry is followed by its login name when that is unambiguous | The behaviour of earlier releases. A renamed entry looks like a new user unless the login name is the same |
| **A unique ID** | it is renamed or moved, whatever its DN or login name becomes | Recommended for Active Directory. The attribute is `objectGUID` on Active Directory and `entryUUID` on OpenLDAP when you leave it empty; `nsUniqueId` (389 Directory Server), `ipaUniqueID` (FreeIPA) or another attribute can be named. An administrator's account follows too, because the ID is not something the entry's owner can choose |
| **The login name** | it is moved to another place in the directory | The username attribute: `sAMAccountName` on Active Directory, `uid` elsewhere. A renamed login name is a new identity. An administrator's account is held for review (`ldap_source.user_move_held`), as for every move by name |

The first synchronization after you choose a key links it to the accounts that already exist (through their DN), so
nothing is duplicated. Entries that lack the attribute fall back to the DN and are reported
(`ldap_source.identity_missing`); two entries that carry the same key are both left out
(`ldap_source.identity_duplicate`); an entry whose DN is linked to one account and whose key belongs to another is refused
(`ldap_source.identity_conflict`). Use an attribute the directory sets and users cannot edit: whoever can change it can make
an entry take over another account. Changing the setting is held to the same rule as pointing the source at another
server: it needs the rights of every account linked through the source.

### Directory attributes
An LDAP source can copy extra attributes from each user's entry, for applications that need more than
username, email, display name and groups. On the source's form, list them under **Attributes to
import**, separated by spaces (for example `givenName sn title department telephoneNumber
employeeNumber`; at most 40). Every synchronization replaces a user's values with what the directory
holds, all values of multi-valued attributes included; the entry's DN is always kept. `objectGUID` and
`objectSid` are written as text (`4f9b1b6e-…`, `S-1-5-21-…`), other binary values as base64, and values
over 8 KB (photos, certificates) are left out. The user's page lists the imported values.

Applications receive them through a claim mapping (OIDC) or attribute mapping (SAML) with a
*Directory* source; the mapping's value names the attribute:

| Source | OIDC claim | SAML attribute |
| --- | --- | --- |
| Directory attribute: first value | a string | one value |
| Directory attribute: all values | an array | one `AttributeValue` per value |
| Directory DN | the DN as a string | one value |

A user without the attribute (including local users) does not get the claim or attribute at all. For
example, OIDC's standard `given_name` and `family_name` map to `givenName` and `sn`. Blueprints accept the
same sources (`ldap_attribute`, `ldap_attribute_all`, `ldap_dn`) with the attribute name as `value`.

### LDAP write-back
Off by default, and set per LDAP source on its edit page:

* **Profile write-back.** An administrator's edit of a synchronized user's email or display name is
  written to the source's email and display-name attributes (an empty email removes the attribute),
  and only then saved locally. If the directory refuses, nothing changes.
* **Password write-back.** A password reset (from the users page or `nativesso admin reset-password`)
  is written to the directory with either the **Password Modify** extended operation (RFC 3062: OpenLDAP,
  389 Directory Server, FreeIPA) or the **Active Directory** `unicodePwd` attribute, which needs LDAPS or
  StartTLS. The directory's own password policy still applies, and its refusal is shown. The user's
  NativeSSO sessions and tokens end.

Write-back uses the source's bind account, so that account needs write access. **Give it the narrowest rights
the directory allows:** reset-password, the two profile attributes, and (if you turn on the options below)
group membership and entry creation, on the subtrees NativeSSO manages only, never on privileged accounts
such as Domain Admins. Every change is audited with the source's ID.

**Protected accounts.** Write-back (password, profile and group membership) never touches a protected
entry, and says so in the error. Protection is the union of two things. The built-in Active Directory check
is always on: `adminCount=1` or membership of a well-known administrative group such as Domain Admins. On
top of it, each source has **Protected DNs** (an entry at or beneath any listed DN is protected; matching
ignores case and spacing) and **Protected groups** (members of a listed group, including nested groups under
the group base DN, are protected), one DN per line on the source's edit page. Use them on OpenLDAP, 389
Directory Server and FreeIPA, where the built-in check protects almost nothing. Protection applies to
write-back only: a protected account can still sign in through NativeSSO.

### Writing groups and creating entries
Also off by default and set on the source's edit page, under *Write to the directory*:

* **Group membership.** Adding a synchronized user to a directory group, removing them, or nesting groups
  writes the change to the directory first (and only then saves it here). The attribute follows the group's
  object classes: `member` for `groupOfNames` and Active Directory groups, `uniqueMember` for
  `groupOfUniqueNames`, `memberUid` (the username) for `posixGroup`; a group with several of those classes is
  updated in each. Because `groupOfNames` cannot be empty, removing the last member leaves the group's own DN as
  a placeholder, as the synchronization already expects. Without this switch such changes are refused,
  since the next synchronization would undo them. Only users of the same directory can join a directory
  group, and a `posixGroup` cannot contain groups.
* **Creating users and groups.** With *Allow creating users/groups* on, the *Create user* and *Create group*
  forms offer *Create in: LDAP: <source>*. The entry is added to the directory and linked at once, so the user
  can sign in without waiting for a synchronization; an optional password is set in the directory (Password
  Modify, or `unicodePwd` for Active Directory) and nothing is kept here. If setting the password fails the new
  entry is removed again.
* **Object classes and attributes.** Per source: user object classes (for example
  `inetOrgPerson,posixAccount,shadowAccount`), the attribute that names the entry (`uid`, or `cn` for Active
  Directory), the default group type (`groupOfNames`, `groupOfUniqueNames`, `posixGroup` or Active Directory
  `group`, changeable per group), extra group classes, and **extra attributes** (one `attribute=value` per line,
  with `{username}`, `{displayname}`, `{email}`, `{uidnumber}`, `{gidnumber}`, `{home}`, `{name}`). With
  `posixAccount`, `uidNumber`/`gidNumber` are allocated (one above the highest in use, starting at 10000 unless
  set) and the home directory and shell come from the source's pattern; both can be overridden per user. Each
  create form has the same fields for one-off values.
* **Automatic configuration.** *Apply a preset* (OpenLDAP/389 DS, POSIX, Active Directory) sets filters,
  attribute names and creation options together; *Detect from directory* reads an existing user and group and
  saves their object classes, group type and POSIX defaults on the source. Review both on the edit page.

Number allocation is not atomic: two simultaneous creations can pick the same number unless the directory
enforces uniqueness (most do). Synchronization now also reads `member`, `uniqueMember` and `memberUid` from
every group, so one source can mix group types (set the group filter to match them, for example
`(|(objectClass=groupOfNames)(objectClass=posixGroup))`).

**Linking rule (social and SAML):** an external identity is never attached to an existing local
account by name or email. Users link explicitly from *Account security*; accounts created by a
provider have no password and cannot unlink their only provider.

### Users that disappear from an LDAP directory — *Deleted users* (`/admin/deleted-users`)

Every synchronization compares the directory with the users NativeSSO imported from it.

* A user the directory **no longer returns** is listed under *Deleted users* with the time it went
  missing and **why**, asked of the directory itself: the entry was deleted or moved, is outside the user
  base DN, no longer matches the user filter, lacks the username attribute, or cannot be read by the bind
  account. By default the account is **disabled**; each case is written to the audit log
  (`ldap_source.user_missing`, with the user, DN, reason and what was done).
* A user who **returns** is listed no more and, if a synchronization had disabled them, enabled again
  (`ldap_source.user_restored`). An account an administrator disabled stays disabled however often the
  directory returns the user. A user **moved** to another DN keeps the same account (`ldap_source.user_moved`).
* **Safety check.** When more than a set share of a source's users (default 50%, from three users up) disappear
  in one synchronization, or the directory answers with no users at all, **nothing is disabled**: the users are
  listed as still enabled, the source page and *Deleted users* show why, and *Disable them anyway* applies it
  after you have looked (a wrong filter, base DN or bind account makes everyone look deleted). The last active
  administrator is never disabled this way.
* **Per source** (the first panel on a source's edit page): disable the account of a disappeared user, or only
  list them; and the safety threshold (1-100%, 100 turns it off).
* Actions on the list: *Disable* (users.write), *Dismiss* (leave the account as it is and hide the row) and
  *Delete* (remove a disabled account for good; refused for administrators and for accounts still referenced,
  for example by certificate requests). Viewing needs `users.read`.

## 5. Protecting applications without SSO — proxy outpost (`/admin/proxy`, `proxy.manage`)
Register an application (external URL, mode, optional required group, session length). The required group
becomes a group assignment; manage who may use it, and its sign-in requirement, in the *Access* section on the application's own page ([Application access](#application-access-on-each-applications-page)).
*Forward* mode: your reverse proxy calls `/outpost.nativesso/auth` (or `/auth/nginx`).
*Proxy* mode: NativeSSO forwards to the upstream. Route `/outpost.nativesso/` on the application's
host to NativeSSO. Group membership is re-checked on every request. Identity headers:
`X-NativeSSO-User/Email/Name/Uid/Groups` and `Remote-*`. Verified configurations for nginx, Traefik, Caddy, Apache and Envoy (and notes for ingress-nginx and
HAProxy) are in [reverse-proxy.md](reverse-proxy.md).

## 6. Automation and messaging

* **Session settings** (`/admin/session-settings`, administrators only): **session lifetime**
  (5–44640 minutes, default 720 / 12 h) and **idle timeout** (0 = disabled, 1–10080 minutes).
  The server keeps the idle clock: every request resets it, and an open page reports mouse,
  keyboard, touch and scroll activity at most once a minute (so the effective limit can be up to a
  minute shorter while someone works on a page without loading another). When the time is up the
  session is ended on the server and the open page replaces itself with the sign-in page, with a
  note that it signed out after the inactivity period and a link back to where the user was. Activity
  in another tab keeps every tab signed in. The ended page is not kept in history, and a signed-in page
  restored with *Back* checks the session and leaves if it is gone (also after a normal sign-out).
  Without scripts, the next request after the timeout ends the session the same way. Idle sign-outs
  are audited as `auth.session_idle_timeout`.
* **Email** (`/admin/email`, administrators only): host, port, encryption (STARTTLS, implicit TLS, or none for
  a loopback relay), from address, and credentials. Saved settings take precedence over the `NATIVESSO_SMTP_*`
  environment variables and apply within seconds without a restart; *Clear saved settings* returns to the
  environment. The password is encrypted with `NATIVESSO_ENCRYPTION_KEY` when one is set. *Send a test message*
  sends immediately and shows the relay's answer. Mail goes through a durable outbox sent by the worker with retries.
* **Scheduled tasks** (`/admin/tasks`, `tasks.manage`): `cleanup`, `audit-retention` (off),
  `scim-sync`, `key-rotation` (off), `pki-expiry`. Enable, set interval/retention, *Run now*.
* **Notifications** (`/admin/notifications`, `notifications.manage`): rules matching audit events
  (`auth.*`, `pki.certificate_expiring`, `*`) to an email address or a signed webhook
  (`X-NativeSSO-Signature: sha256=HMAC`).
* **Blueprints** (`nativesso blueprint apply file.yaml`): groups, roles, applications, SAML providers,
  proxy apps and notification rules as code; idempotent and additive.

## 7. Branding (`/admin/branding`, `branding.manage`)
Per custom domain (host), or as the default: service name, tagline, footer, **colour scheme**, **logo** and
**favicon**. Appearance only: all domains share one issuer and directory.

* **Colours** — pick a preset (Indigo, Ocean, Forest, Sunset, Rose, Amethyst, Amber, Graphite) or choose
  *Custom colours*: the accent, plus background, panel and text colours for the dark and the light theme.
  Picking a preset fills the colour fields; editing a colour switches to *Custom*. Text on buttons turns
  dark automatically when the accent is light. A theme whose colours you leave at the built-in values is not
  restyled.
* **Logo and favicon** — choose one of 12 built-in marks (shield, key, lock, fingerprint, globe, bolt, cloud,
  hexagon, cube, ID badge, compass, star; drawn in your accent colour), the product's initial letter (the
  default), or upload your own PNG, JPEG, GIF, WebP, ICO (favicon) or plain SVG up to 256 KB. A favicon with no
  choice of its own follows the logo. Uploads are identified by content, not file name; SVG containing scripts,
  event handlers or embedded objects is refused, and images are served with a sandboxing
  `Content-Security-Policy`, so an uploaded image can never run code.
* Images are available without signing in at `/brand/logo`, `/brand/favicon` and `/favicon.ico` for the
  requesting host. *Edit* on a profile reloads it into the form; saving without a new file keeps the stored image.

## 8. Private PKI (`/admin/pki`)
Four permissions separate duties: `pki.admin` (authorities, profiles, OIDs, retire, revoke),
`pki.request`, `pki.approve` (never your own request), `pki.read`.

1. **Authorities** — create a self-signed root, then subordinate CAs (path length, validity never
   beyond the parent). Key storage: *software* (encrypted, needs `NATIVESSO_ENCRYPTION_KEY`), *file*
   (0600 file, e.g. offline root) or *external* signing service (key never leaves it).
2. **OID registry** — name OIDs in your private arc with a value type and default; mark critical.
3. **Profiles** — key usage, extended key usage, validity limits, SAN types, key algorithms, minimum
   A profile can also carry **name rules** and the **certificate authorities** allowed to issue it. Rules are one per line, `kind:value`: `dns:example.com` (that name and everything under it; `dns:.example.com` for subdomains only), `email:example.com` or `email:a@example.com`, `ip:10.0.0.0/8`, `uri:app.example.com`, and `cn:*` for any common name (a common name that matches a `dns` rule is also accepted). With rules set, every name in a request must match a rule of its own kind, and a wildcard name is accepted only if the whole subtree it stands for is allowed. A profile with no rules accepts any name, as before, and one with no CAs ticked may be issued by any CA. Both are checked when a request is made and again when it is approved, so tightening a profile applies to requests still waiting.
   RSA size, custom extensions.
4. **Requests** (`/admin/pki/requests`) — a requester pastes a CSR; an approver approves (issues) or
   rejects. Constraints are checked at submission and again at approval.
5. **Certificates** (`/admin/pki/certificates`) — download with chain; `pki.admin` revokes with a reason.
6. **Revocation and trust** — `/pki/crl/<id>.crl`, `/pki/ocsp/<id>`, `/pki/ca/<id>.crt`,
   `/pki/chain/<id>.pem`, `/pki/bundle.pem`; all embedded in issued certificates.
7. **Inspect** (`/admin/pki/inspect`) — paste a chain; see details and whether it chains to your bundle.
8. **OpenPGP key server** (`/admin/pki/gpg`) — see below.

### OpenPGP key server (`/admin/pki/gpg`) — `pki.admin` (view with `pki.read`)
A key server for OpenPGP (GPG) public keys, speaking HKP on the normal HTTPS port, so clients use
`gpg --keyserver hkps://<your-host> --recv-keys <fingerprint>` (also Thunderbird, Sequoia, Kleopatra). It is
**off until you enable it**; while off, `/pks/*` answers 404.

* **Lookups** — `GET /pks/lookup?op=get|index|vindex&search=<0xFINGERPRINT | 0xKEYID | text>[&options=mr]`.
  Text searches match names and email addresses; `%` and `_` are literal. `op=get` returns armored keys,
  `index`/`vindex` list them (machine-readable with `options=mr`). Other operations answer 501.
* **Uploads** — `POST /pks/add` (`gpg --send-keys`). *Administrators only* is the default. *Anyone* accepts
  any self-signed key without verifying the identity (there is no email confirmation), so expect junk on a
  public server. Only valid self-signed identities are kept, private keys are refused, and a stored key is
  replaced only by a copy with at least as many identities, subkeys and signatures, or by one that revokes it;
  a revoked key never comes back to life.
* **Generate keys** — one form creates a key pair on the server for every type the OpenPGP library can make:
  Ed25519 + X25519 (RFC 9580 v6), Ed25519/Curve25519 (v4, the GnuPG default), Ed448 + X448 (v6), RSA 2048/3072/4096,
  ECDSA/ECDH on NIST P-256/384/521, Brainpool P-256/384/512 and secp256k1. A matching encryption subkey,
  several email identities, an expiry and a passphrase are supported. The **private key and a revocation
  certificate are shown once and never stored**; the audit log records only the public fingerprint. DSA and
  ElGamal (obsolete) cannot be generated. You can import existing public keys on the same page.
* **Other key servers** — rules of *proxy* or *redirect* type for everything (`*`) or for searches that contain
  an address at one email domain. *Redirect* answers HTTP 302 to the same query on the other server before
  looking locally. *Proxy* looks locally first and asks the other server only when nothing is found; what it
  returns is parsed and re-armored (keys) or rebuilt from `pub`/`uid` lines (index), so it cannot inject other
  content, and is not stored here. Addresses must be HTTPS (`hkps://` is accepted; plain HTTP only for loopback),
  and link-local addresses are refused.
* **Publish to LDAP** (`/admin/pki/gpg/ldap`) — writes keys into a directory with **temporary credentials**: the
  account DN and password are typed into the form, used for that single request, and never stored, logged or
  shown again. *Test connection* checks the bind and whether the schema exists. *Install schema* adds the key
  attributes (`nssoPgpFingerprint`, `nssoPgpKeyId`, `nssoPgpUserId`, `nssoPgpAlgorithm`, `nssoPgpRevoked`,
  `nssoPgpKey`) and classes (`nssoPgpKeyInfo`, a structural class for one entry per key, and `nssoPgpKeyHolder`,
  auxiliary, for attaching keys to existing entries such as people): for OpenLDAP as a new entry below
  `cn=schema,cn=config` (the account must be allowed to write `cn=config`, or use `ldapi://` as root), or for
  389 Directory Server/ApacheDS by modifying the subschema entry. The OID arc defaults to the OpenLDAP
  *experimental* arc: use your own enterprise number in production. A half-installed schema is refused.
  *Publish* creates (or updates) `nssoPgpFingerprint=<fingerprint>,<container>` entries, or adds the key to an
  existing entry. Active Directory is not supported.

## 9. REST API and Swagger (`/api/docs`)

NativeSSO serves a JSON REST API under `/api/v1` and an interactive Swagger UI at `/api/docs`
(the OpenAPI 3 document is at `/api/v1/openapi.json`). Both are served without a login; calls
need a service-account token (`Authorization: Bearer …`) whose role grants the permission
shown on each endpoint. Covered: users, groups (members and nesting), roles and assignments,
service accounts, OIDC clients, SAML providers, proxy applications, audit events and scheduled
tasks. Administrator users and administrator groups cannot be changed over the API, and
`DELETE /users/{id}` deactivates. Service accounts can be deleted from their page or with `DELETE /service-accounts/{id}`; having none is fine. Changes are audited with the service account named in the
event's `request` details.

### Your own temporary API token (`/account/api`)

Any signed-in user can make a short-lived API token for themselves under *My API access* (also linked
from the sidebar and from *My account*), so the API is reachable without any service account. It
**acts as you**: through the API it can do what your roles allow and no more (the page lists those
permissions), and administrator users and groups stay read-only. Choose 15 minutes, 1, 8 or 24 hours
(24 hours at most), confirm with your password or an authenticator code, and copy the token: it
starts with `nsu_` and is shown once. At most ten can be active; revoke one at any time. A token ends
when it expires, when you revoke it, when the account is disabled or when its password is reset.
Actions taken with it are audited as you, with the token's id in the event's `request` details.
Temporary tokens work on `/api/v1` only, not on SCIM.

## 10. Custom certificates and keys

Supported key types, everywhere a key or certificate is configured (SAML signing, OIDC signing and
per-provider request-signing certificates): **RSA** (2048 bits or more), **ECDSA** on **P-256, P-384 and
P-521**, and **Ed25519**. Private keys may be PKCS#1, SEC 1 or PKCS#8 PEM, without a passphrase.

| Key | SAML signature (`SigAlg`) | OIDC `alg` | JWK |
|---|---|---|---|
| RSA | RSA-SHA256 | RS256 | `RSA` |
| ECDSA P-256 | ECDSA-SHA256 | ES256 | `EC` / `P-256` |
| ECDSA P-384 | ECDSA-SHA384 | ES384 | `EC` / `P-384` |
| ECDSA P-521 | ECDSA-SHA512 | ES512 | `EC` / `P-521` |
| Ed25519 | `eddsa-ed25519` (RFC 9231) | EdDSA | `OKP` / `Ed25519` |

On the SAML page, paste your own certificate and private key under *Custom signing certificate*. It is
staged so service providers can import it from the metadata, then activated with *Activate the staged
key*. *Custom OIDC token signing key* imports a key as the ID-token signing key; the discovery document
(`id_token_signing_alg_values_supported`) and JWKS follow it, and the previous key stays in the JWKS for
24 hours. The scheduled key-rotation task replaces the OIDC key with a generated one **of the same type**;
disable the task to keep an imported key. A provider's request-signing certificate, set on each SAML
provider, may be any supported type; its requests are verified with the matching algorithm.

Some service providers cannot verify ECDSA or Ed25519 SAML signatures (Ed25519 in particular is rarely
supported): check the provider before activating such a key. The default generated identity stays RSA 2048.

**Generating keys.** You do not need your own certificate to use another key type. On the SAML page, choose a type (RSA 2048, ECDSA P-256/P-384/P-521, Ed25519) next to *Stage a new key*: NativeSSO generates the key and a ten-year self-signed certificate, publishes it in the metadata, and uses it once you activate it. *Generate an OIDC token signing key* does the same for ID tokens and takes effect at once. Private keys never leave NativeSSO.

## 11. Audit details from proxy headers

When the TCP peer is in `NATIVESSO_TRUSTED_PROXIES` (default: loopback), the client address is
read from `X-Forwarded-For`, `X-Real-IP` or `Forwarded` (the right-most address that is not itself
a trusted proxy), and used for the audit log, login rate limits and sessions. The user agent,
`X-Request-Id`, forwarded host/protocol and `X-SSL-Client-*` / `X-Forwarded-Client-Cert` headers are
stored in the `request` field of every audit event. Headers from other peers are ignored.
