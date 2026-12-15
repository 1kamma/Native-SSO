# Administration guide

Sign in at `/login`, then use the left menu of the admin interface (`/admin`). Every
administrative page is protected by a **permission**; the first administrator has all of them.
Settings that need a restart (LDAP/RADIUS listeners) say so on the page.

## 1. Identity

### Users (`/admin`) — `users.read`, `users.write`
Create users, **disable/enable** them, **edit their profile** (display name, email) and **reset passwords**.
Disabling or resetting a password ends all of the user's sessions and OIDC tokens immediately. You cannot
disable yourself or the last active administrator. Only an administrator can reset the password or edit the
profile of another administrator: with `users.write` alone that would be a path to taking over the account.

Users synchronized from an **LDAP source** sign in against the directory. Their password reset and profile
edit are written to the directory when the source enables [write-back](#ldap-write-back), and refused
otherwise, because a local change would be ignored at sign-in or undone by the next synchronization.
Users provisioned by a SCIM source are edited at the source.

**Administrators.** *Make administrator* / *Remove administrator* (on the users page, visible only to
administrators) grants or removes the administrator flag, which carries every permission. Holding
`users.write` is deliberately **not** enough to do this, and the last active flagged administrator cannot
be demoted, so there is always a recovery account. A user who is an administrator only through a
group is shown as "Administrator via group".

**User page** (`/admin/users/<id>`, click a name): profile, sign-in factors, groups, and every application
with whether the user may use it and why: open to all users, assigned directly, or member (directly or
through a nested group) of an assigned group. Group-granted applications appear here automatically.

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
`radius.manage`, `tasks.manage`, `notifications.manage`, `scim.manage`, `social.manage`,
`proxy.manage`, `branding.manage`, `pki.admin`, `pki.request`, `pki.approve`, `pki.read`.

### Service accounts (`/admin/service-accounts`)
Machine identities with a bearer token (shown once) and roles. *Disable* blocks the token;
*Rotate token* issues a new one and revokes the old. Used by SCIM and by `/api/v1/whoami`.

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
**claim mappings** (map `username`, `email`, `display_name`, `user_id`, `is_admin`, `groups` or a
static value to any non-reserved claim). The `groups` scope adds a `groups` claim.
The page always shows a **Connection details** panel with every address an application needs:
issuer, discovery (`/.well-known/openid-configuration`), authorization, token, userinfo, JWKS and
revocation endpoints, plus scopes, PKCE (S256, required by default) and client authentication
methods. The same list appears next to the one-time secret after registering, and under
**Connection details** for each application. **Require PKCE** (under Manage, confidential
applications only) can be set to *optional* for software that cannot send PKCE, such as memos;
the client secret still protects the code exchange, PKCE is still verified when sent, and a
verifier sent for a code issued without a challenge is refused. Public clients always need PKCE. Tokens can be revoked at `/oauth2/revoke` (RFC 7009). Unsupported: request objects, implicit/hybrid flows, dynamic registration.

### SAML 2.0 identity provider (`/admin/saml`) — `applications.read/write`
Requires `NATIVESSO_SAML_ENABLED=true`. Give service providers `/saml/metadata`, register each one
(entity ID, ACS URL, NameID format email/persistent). The page always shows the **Identity provider
details** for providers configured by hand: IdP entity ID, metadata, single sign-on and single logout
URLs, NameID formats, and the signing certificate (PEM and SHA-256 fingerprint). After registering a
provider you land on the same details next to its entity ID and ACS URL. Assertions are signed (RSA-SHA256). Per
provider you can set a **single logout URL** and a **request-signing certificate** (then unsigned or
wrongly signed requests are refused). **Signing certificate rotation:** *Stage* a new key (published
next to the current one), let providers re-import the metadata, then *Activate* it; the old one stays
published 30 days.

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

### Application access (`/admin/access`)
One page for every OIDC application, SAML provider and proxy application:

* **Who may use it.** *All users* (the default, and the behaviour before this page existed) or *Only
  assigned users and groups*. Assign users, or groups, which include the members of their nested groups.
  A limited application with nobody assigned admits nobody. Disabled users and applications are always refused.
* **Sign-in requirement.** *Any sign-in* (one factor), *Two-factor* (authenticator code or passkey), or
  *Passkey*. A session that does not meet it goes through step-up (`/step-up`) before continuing; for
  *Passkey* only a passkey is offered, and a user without one is told to register it in *Account security*.
  It works alongside the global [authentication policies](#authentication-policies-adminpolicies--policiesmanage).
* **Enforcement.** At OIDC authorization and code exchange, and on every refresh (removing access stops
  the application's refreshes), on every SAML request, and when signing in to a proxy application.
  A denied OIDC request returns `access_denied` to the application; `prompt=none` with an unmet requirement
  returns `interaction_required`. Denials are audited as `app_access.denied`.
* **Test access.** Pick a user and an application to see *Allowed* or *Denied* with the reasons, the sign-in
  requirement, and whether the user has the factor it needs.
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
the directory allows:** reset-password and the two profile attributes, on the users NativeSSO manages only,
never on privileged accounts such as Domain Admins. Usernames, group memberships and new accounts are not written.
Every change is audited with the source's ID.

**Linking rule (social and SAML):** an external identity is never attached to an existing local
account by name or email. Users link explicitly from *Account security*; accounts created by a
provider have no password and cannot unlink their only provider.

## 5. Protecting applications without SSO — proxy outpost (`/admin/proxy`, `proxy.manage`)
Register an application (external URL, mode, optional required group, session length). The required group
becomes a group assignment; manage who may use it, and its sign-in requirement, on [Application access](#application-access-adminaccess).
*Forward* mode: your reverse proxy calls `/outpost.nativesso/auth` (or `/auth/nginx`).
*Proxy* mode: NativeSSO forwards to the upstream. Route `/outpost.nativesso/` on the application's
host to NativeSSO. Group membership is re-checked on every request. Identity headers:
`X-NativeSSO-User/Email/Name/Uid/Groups` and `Remote-*`. Verified configurations for nginx, Traefik, Caddy, Apache and Envoy (and notes for ingress-nginx and
HAProxy) are in [reverse-proxy.md](reverse-proxy.md).

## 6. Automation and messaging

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
Product name, accent colour, tagline and footer per custom domain (host) or as the default. Appearance
only: all domains share one issuer and directory. No logos.

## 8. Private PKI (`/admin/pki`)
Four permissions separate duties: `pki.admin` (authorities, profiles, OIDs, retire, revoke),
`pki.request`, `pki.approve` (never your own request), `pki.read`.

1. **Authorities** — create a self-signed root, then subordinate CAs (path length, validity never
   beyond the parent). Key storage: *software* (encrypted, needs `NATIVESSO_ENCRYPTION_KEY`), *file*
   (0600 file, e.g. offline root) or *external* signing service (key never leaves it).
2. **OID registry** — name OIDs in your private arc with a value type and default; mark critical.
3. **Profiles** — key usage, extended key usage, validity limits, SAN types, key algorithms, minimum
   RSA size, custom extensions.
4. **Requests** (`/admin/pki/requests`) — a requester pastes a CSR; an approver approves (issues) or
   rejects. Constraints are checked at submission and again at approval.
5. **Certificates** (`/admin/pki/certificates`) — download with chain; `pki.admin` revokes with a reason.
6. **Revocation and trust** — `/pki/crl/<id>.crl`, `/pki/ocsp/<id>`, `/pki/ca/<id>.crt`,
   `/pki/chain/<id>.pem`, `/pki/bundle.pem`; all embedded in issued certificates.
7. **Inspect** (`/admin/pki/inspect`) — paste a chain; see details and whether it chains to your bundle.
