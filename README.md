# NativeSSO

**Pre-production only. Read the [offline upgrade instructions](docs/HARDENING.md) before starting this version.**

NativeSSO is the foundation for a multi-service SSO platform distributed as one
static Go binary per architecture. One artifact runs `server`, `worker` and
future migration/outpost roles. It targets PostgreSQL or SQLite and systemd without
Docker, an extracted runtime, Python or a Linux root filesystem bundle.

## Documentation

| | English | עברית |
| --- | --- | --- |
| Overview and quick start | [docs/en/README.md](docs/en/README.md) | [docs/he/README.md](docs/he/README.md) |
| Administration guide | [docs/en/administration.md](docs/en/administration.md) | [docs/he/administration.md](docs/he/administration.md) |
| Operations guide | [docs/en/operations.md](docs/en/operations.md) | [docs/he/operations.md](docs/he/operations.md) |
| Reverse proxies and the outpost (nginx, Traefik, Caddy, Apache, Envoy, …) | [docs/en/reverse-proxy.md](docs/en/reverse-proxy.md) | [docs/he/reverse-proxy.md](docs/he/reverse-proxy.md) |
| Security model and limitations | [docs/en/security-and-limits.md](docs/en/security-and-limits.md) | [docs/he/security-and-limits.md](docs/he/security-and-limits.md) |
| **Human review checklist and evaluation sheet** | [docs/en/REVIEW-CHECKLIST.md](docs/en/REVIEW-CHECKLIST.md) | [docs/he/REVIEW-CHECKLIST.md](docs/he/REVIEW-CHECKLIST.md) |

Engineering notes: [ROADMAP](docs/ROADMAP.md), [TASKS](docs/TASKS.md), [HA](docs/HA.md),
[OIDC conformance](docs/CONFORMANCE.md). The sections below are feature-by-feature reference
notes written while the features were built.

## Current status

NativeSSO covers identity management (users, nested groups, scoped RBAC, service accounts,
audit), authentication (passwords, TOTP, passkeys, policies, recovery, throttling), provider
protocols (OIDC, SAML, SCIM, LDAP, RADIUS), federation sources (social OIDC, SAML, SCIM, LDAP,
RADIUS), an application-protecting outpost, automation (tasks, notifications, blueprints),
operations tooling (backup, key rotation, signed updates, branding, HA groundwork) and a
private PKI. Tests pass on SQLite and PostgreSQL. **Not yet verified:** the OpenID conformance
suite and interoperability with third-party products; read the
[limitations](docs/en/security-and-limits.md) and run the
[review checklist](docs/en/REVIEW-CHECKLIST.md) before relying on it.

## Development

Go 1.26.12 or newer is required.

```bash
go test ./...
export NATIVESSO_DATABASE_DRIVER=sqlite
export NATIVESSO_DATABASE_URL=file:nativesso.db
# Fresh development database only. Save this key securely before restarting.
export NATIVESSO_ENCRYPTION_KEY="$(openssl rand -base64 32)"
go run ./cmd/nativesso admin create --username admin
go run ./cmd/nativesso server
```

For PostgreSQL, create the role and database before the first start. SQLite
creates its database file automatically. Then open `http://127.0.0.1:8080/`.
Sign in and enroll a passkey or authenticator under `/account/security`. Administration requires a second factor.

## Guided server setup

On a new Linux server, run the standalone bootstrap page before starting the
normal roles:

```bash
chmod +x ./nativesso-linux-amd64
sudo ./nativesso-linux-amd64 setup
```

The command listens on `127.0.0.1:9090` and prints a one-time URL containing a
random setup token. For a remote server, keep it on loopback and use an SSH
tunnel:

```bash
ssh -L 9090:127.0.0.1:9090 root@sso.example.com
```

The setup page configures the public issuer and local listener, SQLite or
PostgreSQL, OIDC, the MFA encryption key, the worker, native LDAP/StartTLS/LDAPS,
native RADIUS, the service account, binary and environment paths, and service
startup. It tests and migrates the database, generates omitted secrets, writes
the environment file with mode `0600`, installs hardened systemd units and can
enable and start the selected roles. Existing files are preserved unless
replacement is selected.

SQLite is created completely by the wizard. For PostgreSQL, create the
PostgreSQL server, database and login first; the wizard verifies the supplied
connection, applies the NativeSSO schema and stops without installing services
if the connection or migration fails.

After bootstrap, run `nativesso --env-file /etc/nativesso/nativesso.env admin create --username admin` with the installed service configuration, then stop the wizard. Use the generated key.

Alternative setup options:

```bash
sudo ./nativesso-linux-amd64 setup \
  --listen 127.0.0.1:9090 \
  --config /etc/nativesso/nativesso.env
```

Configuration:

```ini
NATIVESSO_LISTEN=127.0.0.1:8080
NATIVESSO_ISSUER=https://sso.example.com
NATIVESSO_DATABASE_DRIVER=postgres
NATIVESSO_DATABASE_URL=postgres://nativesso:password@127.0.0.1/nativesso
NATIVESSO_OIDC_ENABLED=false
NATIVESSO_ENCRYPTION_KEY=replace-with-a-base64-encoded-32-byte-key
```

For a self-contained SQLite installation:

```ini
NATIVESSO_DATABASE_DRIVER=sqlite
NATIVESSO_DATABASE_URL=file:/var/lib/nativesso/nativesso.db
```

SQLite runs in WAL mode with foreign keys enabled and is intended for a single
NativeSSO node. PostgreSQL remains the backend for multiple server/worker nodes.
Both drivers are compiled into the same CGO-free binary.

## Multifactor authentication

### Passkeys

Sign in normally and open `/account/security` to register a platform passkey or
hardware security key. Registration requires the current password, or a current
TOTP/recovery code when TOTP is enabled. The login page then supports
username-first passwordless sign-in with that passkey.

Passkeys are bound to the hostname in `NATIVESSO_ISSUER`, so configure the final
HTTPS issuer before enrolling them. NativeSSO validates the WebAuthn challenge,
origin, relying-party ID, user presence, credential ownership, signature and
signature counter. ES256, Ed25519 and RS256 credentials are accepted. Challenge
records expire after five minutes and are consumed after successful use.

### Authenticator applications and recovery codes

For a new deployment without a wizard-generated key, generate one before the first command. Keep it for the lifetime of this database or perform an offline rotation.

```bash
openssl rand -base64 32
```

Store the result as `NATIVESSO_ENCRYPTION_KEY` in
`/etc/nativesso/nativesso.env`, restart the server, then open
`/account/security`. The same key must be configured on every NativeSSO server
and retained in protected backups. Losing or changing it makes enrolled TOTP
secrets unreadable; previously saved recovery codes remain usable.

NativeSSO supports six-digit RFC 6238 TOTP with a 30-second period and a
one-step clock window. A code counter cannot be reused. Enrollment creates ten
random recovery codes, displays them once and stores only their SHA-256 hashes.
Each recovery code is consumed atomically. Password authentication completes
before the short-lived second-factor challenge is created, including for LDAP
and RADIUS-backed users.

## Authentication policies and step-up

Administrators with `policies.manage` can open `/admin/policies` and create MFA
rules for interactive password login, OIDC authorization, or the administration
interface. A rule can apply to everyone, built-in administrators, or users who
hold a selected RBAC permission. When multiple rules match, NativeSSO enforces
the shortest configured MFA age.

Sessions record the authentication method, initial authentication time and most
recent MFA time. TOTP, recovery codes and passkeys can satisfy a step-up prompt.
Passkey and completed TOTP logins start with strong assurance; password-only
sessions must step up when a matching policy requires it. Login policies deny
password login for matching users without an enrolled factor, so enroll factors
before enabling a broad login rule.

## Experimental OIDC provider

Set `NATIVESSO_OIDC_ENABLED=true`, sign in as an administrator, and open
`/admin/applications`. Register a confidential web client or a public client
and enter every allowed redirect URI exactly. Confidential secrets are shown
once. NativeSSO requires PKCE with `code_challenge_method=S256` for every
client.

The discovery document is available at
`/.well-known/openid-configuration` only when the provider is enabled. The
implemented grants are `authorization_code` and `refresh_token`; scopes are
`openid`, `profile`, `email`, and `offline_access`.

## RBAC and service accounts

The initial administrator has every permission. Other users receive permissions
from roles assigned directly or to any group in their parent-group chain. Manage
groups at `/admin/groups`, roles at `/admin/roles`, service identities at
`/admin/service-accounts`, and recent events at `/admin/audit`.

Service tokens are shown once and stored only as SHA-256 digests. Check the
identity and effective permissions attached to one with:

```bash
curl -H "Authorization: Bearer $NATIVESSO_SERVICE_TOKEN" \
  https://sso.example.com/api/v1/whoami
```

Trigger an LDAP source synchronisation from a service account with `ldap.manage`
or the narrower `sources.sync` permission:

```bash
curl -X POST -H "Authorization: Bearer $NATIVESSO_SERVICE_TOKEN" \
  https://sso.example.com/api/v1/sources/ldap/{id}/sync
```

The issuer must use HTTPS except on loopback. Put TLS in a reverse proxy until
native TLS configuration is implemented.

## Release binaries

Push a signed `v*` tag. The release workflow tests the repository once, then
cross-compiles with `CGO_ENABLED=0` for every platform below and publishes one
binary per platform with a `.sha256` file next to it, plus a combined `SHA256SUMS`:

| OS | Architectures | Asset name |
| --- | --- | --- |
| Linux | amd64, arm64, arm (ARMv7), 386, riscv64, ppc64le, s390x, loong64 | `nativesso-linux-<arch>` |
| FreeBSD | amd64, arm64, arm (ARMv7), 386 | `nativesso-freebsd-<arch>` |
| OpenBSD | amd64, arm64 | `nativesso-openbsd-<arch>` |
| NetBSD | amd64 | `nativesso-netbsd-amd64` |
| macOS | arm64, amd64 | `nativesso-darwin-<arch>` |
| Windows | amd64, arm64, 386 | `nativesso-windows-<arch>.exe` |

Linux and the BSDs are the supported server platforms. macOS and Windows builds are
for development, testing and small installs: there is no systemd there, and on Windows
the maintenance lock and the updater lock do nothing, so do not run two maintenance
commands against one database at once. Some platforms cannot be built at all because
the pure-Go SQLite driver does not support them: AIX, DragonFly, illumos, Solaris,
MIPS, big-endian PPC64, NetBSD on 386/arm/arm64, and OpenBSD on 386/arm/ppc64/riscv64.
32-bit ARM is built for ARMv7 (Raspberry Pi 2 and later; not the Pi 1 or Zero).

Signed update manifests are published for every platform when the release signing
key is configured. CI cross-compiles every platform on each push, and
`tools/check-release.sh` fails if the Makefile's `PLATFORMS` and the release matrix differ.

No runtime archive or filesystem image is included.

The Makefile supports build overrides:

```bash
make test
NATIVESSO_TEST_POSTGRES_URL='postgres://nativesso:password@127.0.0.1/nativesso_test?sslmode=disable' make test-postgres
make build VERSION=v0.1.0
make build GOOS=linux GOARCH=arm64 OUTPUT=dist
make build-all VERSION=v0.1.0   # every platform, no tests
make release VERSION=v0.1.0     # tests, every platform, SHA256SUMS
make release-linux VERSION=v0.1.0  # linux/amd64 and linux/arm64 only
```

## Native LDAP/LDAPS server

The `ldap` role exposes active users and nested groups as a read-only LDAPv3
directory. It implements LDAPv3 simple bind, anonymous search when explicitly
enabled, Root DSE discovery, base/one-level/subtree search, equality/presence/
AND/OR/NOT filters, direct LDAPS and StartTLS. Non-loopback listeners require
StartTLS or direct LDAPS. In StartTLS mode the Root DSE advertises the standard
extension OID, and binds or non-root searches are rejected until the TLS
upgrade succeeds.

```bash
NATIVESSO_DATABASE_DRIVER=sqlite \
NATIVESSO_DATABASE_URL=file:nativesso.db \
NATIVESSO_LDAP_LISTEN=127.0.0.1:1389 \
NATIVESSO_LDAP_BASE_DN=dc=nativesso,dc=local \
./dist/nativesso-linux-amd64 ldap

ldapsearch -x -H ldap://127.0.0.1:1389 \
  -D 'uid=admin,ou=users,dc=nativesso,dc=local' -W \
  -b 'dc=nativesso,dc=local' '(objectClass=*)'
```

For StartTLS, select `starttls` in the LDAP administration page or set
`NATIVESSO_LDAP_TLS_MODE=starttls`, configure the certificate and key paths, and
connect with `ldapsearch -ZZ -H ldap://server:389`. The directory rejects add,
modify and delete operations. SASL binds, paged results and configurable
attribute mappings remain later Milestone 3 work.

Administrators with the `ldap.manage` permission can configure the listener,
base DN, anonymous search policy, TLS mode and file paths, and server-side search limit at
`/admin/ldap`. The saved database settings override the LDAP environment
defaults. Restart `nativesso-ldap.service` after a change because the LDAP role
loads its listener and TLS configuration when it starts.

The native listener address is the local address on which NativeSSO accepts
LDAP clients. It is not the address of an existing LDAP server. A non-loopback
native listener therefore requires its own certificate and key with StartTLS or
direct LDAPS selected.

## External LDAP sources

Open `/admin/sources` to configure an existing LDAP directory. External
connections accept `ldaps://` or `ldap://` with StartTLS. NativeSSO verifies the
server hostname and certificate chain against the operating-system trust store;
an additional PEM CA chain can be stored with the source. Verification cannot
be disabled.

The source supports anonymous search or a bind DN, separate user and group base
DNs, filters and attribute mappings. **Verify and fetch** performs paged user
and group searches and shows counts and samples. **Synchronize** imports users,
groups, direct user memberships and nested groups using stable source/DN links.
Cyclic external nesting is rejected before directory changes are committed.
Missing users are disabled; stale groups are retained with empty memberships so
existing role assignments are not destroyed.

Set an automatic interval from 5 to 10080 minutes on the source and run the
`worker` role to schedule synchronization. An interval of 0 keeps the source
manual. Due work is claimed with a database lease, so PostgreSQL deployments can
run multiple workers without synchronizing the same source concurrently. A
failed run records its error and retries at the configured interval; a worker
that exits mid-run can be reclaimed when the ten-minute lease expires. These
runs perform a full reconciliation; incremental LDAP change tracking remains
future work.

Synchronized users authenticate against the external directory. NativeSSO first
finds the exact LDAP entry with an escaped username filter, then binds as that
entry over the same verified TLS connection. A local account is never silently
claimed when an LDAP username or group name conflicts.

Existing sources can be edited from the source table. All connection, trust,
bind, search and mapping fields are editable. A blank password retains the
stored password, while clearing the bind DN switches to anonymous search.
Configuration changes mark the source for verification.

## Native RADIUS server

The `radius` role implements RADIUS Access-Request PAP authentication and basic
Accounting-Request acknowledgement over UDP. Packets are accepted only from the
configured CIDR and responses are authenticated with the shared secret.

```bash
NATIVESSO_DATABASE_DRIVER=sqlite \
NATIVESSO_DATABASE_URL=file:nativesso.db \
NATIVESSO_RADIUS_LISTEN=0.0.0.0:1812 \
NATIVESSO_RADIUS_ALLOWED_NETWORK=192.0.2.0/24 \
NATIVESSO_RADIUS_SECRET='replace-with-a-long-random-secret' \
./dist/nativesso-linux-amd64 radius
```

CHAP, MS-CHAPv2, EAP and reply attributes remain later Milestone 3 work.

Administrators with the `radius.manage` permission can open `/admin/radius` to
configure the UDP listener and create network clients. Each client receives a
random one-time shared secret and can independently allow PAP and accounting.
The server chooses the most specific matching CIDR. Restart
`nativesso-radius.service` after configuration changes.

The environment secret and allowed network remain a first-run fallback. Once a
managed client exists, the database client list is authoritative. Shared
secrets must remain recoverable by the RADIUS process, so protect access to the
NativeSSO database and configuration interface.

An external RADIUS server cannot expose a user or group directory because
RADIUS has no enumeration operation. Configure one at `/admin/sources` as an
upstream password-authentication source. NativeSSO sends PAP Access-Request
packets with Message-Authenticator, verifies the response authenticator, and
accepts only Access-Accept. Access-Challenge/EAP is not part of browser login.

Optional just-in-time provisioning creates a NativeSSO user only after the
first successful upstream authentication. It refuses to claim an existing
local username. Externally linked users always authenticate through their
source and never fall back to the local placeholder hash.

Administrators can instead link an existing NativeSSO user explicitly. Linking
changes the authoritative password provider to RADIUS, so the previous local
password is no longer accepted. LDAP-synchronized users cannot also be linked
to RADIUS.

## Account recovery from the command line

An operator with database access can recover accounts without the web interface,
using the same environment as the server:

```sh
NATIVESSO_ADMIN_PASSWORD='a long new password' nativesso admin create --username root
echo 'a long new password' | nativesso admin reset-password --username root
nativesso admin disable --username alice
nativesso admin enable --username alice
```

Password resets and disabling a user revoke their sessions and OIDC tokens. The
last active administrator cannot be disabled. Administrators with `users.write`
can also disable, enable and reset passwords from `/admin`.

## Email

Set `NATIVESSO_SMTP_HOST` and `NATIVESSO_SMTP_FROM` (see
`deploy/nativesso.env.example`) to enable email. Messages are written to a
durable database queue and delivered by the `worker` role, so they survive
restarts and relay outages. Failed deliveries retry with exponential backoff
(1 minute doubling to 6 hours) and are marked failed after 8 attempts. Several
workers can share one database safely. STARTTLS or implicit TLS is required
unless the relay is on loopback. Check the setup with
`nativesso admin test-email --to you@example.com` while the worker runs.

### Password recovery

When email is configured, the sign-in page links to `/login/forgot`. Users enter
a username or email address and receive a single-use link that expires after 30
minutes; only the newest link works and requests are limited to one per account
every two minutes. The page answers identically whether or not an account
matches. A reset signs the user out everywhere and revokes their OIDC tokens,
but does not bypass MFA. Accounts synchronized from LDAP or linked to RADIUS are
excluded because their passwords belong to the external system. Without SMTP
the flow is disabled; use `nativesso admin reset-password` instead.

## Scheduled tasks and event notifications

The `worker` role runs recurring maintenance tasks, managed at `/admin/tasks`
(permission `tasks.manage`): `cleanup` (hourly; removes expired sessions, codes,
tokens and delivered messages) and `audit-retention` (disabled by default; deletes
audit events older than the retention period). Several workers can share a
database: each task is claimed with a lease.

Administrators with `notifications.manage` can create rules at
`/admin/notifications` that send matching audit events (an exact name, a prefix
such as `auth.*`, or `*`) to an email address or a webhook. Delivery uses durable
queues with the same retry schedule as other email. Webhooks must use HTTPS
(HTTP only on loopback), never follow redirects, refuse link-local addresses, and
carry an `X-NativeSSO-Signature: sha256=<HMAC>` header when a secret is set. The
secret is stored in the database in clear text, like other connector secrets.

## SAML 2.0 identity provider

Set `NATIVESSO_SAML_ENABLED=true`, then register service providers at
`/admin/saml` and import `/saml/metadata` into each one. The IdP supports Web
Browser SSO with HTTP-Redirect and HTTP-POST AuthnRequests, answers only at the
registered ACS URL, and signs every assertion (RSA-SHA256, exclusive
canonicalization) with a self-signed certificate generated on first use. NameID is
the email address or a persistent user ID; attributes are `uid`, `displayName`,
`email` and `groups`. Single logout (HTTP-Redirect) is supported: a service
provider's signed `LogoutRequest` ends the user's NativeSSO session and is answered
with a signed `LogoutResponse`; other providers are not notified. Per provider you
can register a request-signing certificate (then unsigned or wrongly signed
requests are refused, for redirect and enveloped signatures alike). Not yet
supported: encrypted assertions, `IsPassive` responses (refused with 403), custom
attribute mappings, fan-out logout and a SAML SP source. Authentication policies (MFA step-up) are not yet evaluated for
SAML sign-in.

## SCIM 2.0

**Provider.** Set `NATIVESSO_SCIM_ENABLED=true` and point an identity provider at
`https://<issuer>/scim/v2`. Authenticate with a service-account token (create one
at `/admin/service-accounts`) whose role grants `users.read`, `users.write`,
`groups.read` and `groups.write` as needed. Supported: `Users` and `Groups` with
list, get, create, PUT, PATCH and DELETE; single-equality filters on `userName`,
`externalId`, `id`, `displayName` and `emails.value`; paging; discovery endpoints;
and the PATCH dialects of Azure AD and Okta. Not supported: bulk, sort, ETags,
password changes, compound filters. Provisioned users have no usable password
and are excluded from self-service password recovery. Administrator accounts
cannot be changed over SCIM, and `DELETE` on a user deactivates it (revoking
sessions and tokens) instead of removing it, so audit history stays intact.

**Source.** At `/admin/scim` (permission `scim.manage`) add another SCIM server by
base URL and bearer token. The URL must be HTTPS (HTTP on loopback only); the
client never follows redirects or connects to link-local addresses. The
`scim-sync` scheduled task pulls users and groups hourly, or use "Sync now".
Imported users cannot sign in locally. A user or group whose name clashes with an
existing unlinked one is skipped, never taken over. Users that disappear from the
source are disabled; deleting a source disables everything it imported.

## Social sign-in (external OpenID Connect providers)

At `/admin/social` (permission `social.manage`) add any OpenID Connect provider
that publishes discovery metadata (Google, Microsoft, Keycloak, another
NativeSSO...). Register the shown redirect URI (`<issuer>/login/social/callback/<source id>`, shown per source)
at the provider, then enter its issuer URL, client ID and secret. Active sources
appear as buttons on the sign-in page. The client uses the authorization-code flow
with S256 PKCE, a per-flow nonce and a state bound to the browser by a cookie, and
accepts only RS256 or ES256 ID tokens whose signature, issuer, audience, expiry and
nonce all check out. Providers that do not speak OpenID Connect (for example plain
GitHub OAuth) are not supported.

**Linking is explicit.** A social identity is never attached to an existing local
account by matching a username or email; that would let anyone who controls such
an identity take the account over. Signed-in users link and unlink providers from
Account security. If a source allows account creation, an unknown identity gets a
new non-administrator account with no password (username collisions get a numeric
suffix). Automatic creation requires an explicit domain list and verified email. Local MFA and authentication policies still apply after a social
sign-in. A created account cannot unlink its only provider, since it has no other
way in.

## Forward-auth and reverse-proxy outpost

Protect web applications that have **no sign-in of their own**. NativeSSO decides who may reach an
application (optionally only members of a group, re-checked on every request) and hands the verified
identity to it in HTTP headers. It works with any reverse proxy.

| | Forward auth | Proxy mode |
| --- | --- | --- |
| Traffic carried by | your reverse proxy, which asks NativeSSO *"may it pass?"* | NativeSSO, which forwards to the upstream |
| Proxy needs | an auth-subrequest feature | host-based routing only (works with **every** proxy) |
| Use with | nginx, Traefik, Caddy, Envoy, ingress-nginx | Apache, HAProxy, anything else |

**Setup in three steps**

1. Register the application at `/admin/proxy` (permission `proxy.manage`): external URL exactly as users
   type it, mode, optional required group, session length.
2. On the application's host, route **`/outpost.nativesso/`** to NativeSSO (keep the original `Host`
   header, no authentication on that route). This is where sign-in starts and where the session cookie is set.
3. Add the proxy configuration below.

> **Two traps found while verifying against real proxies:** never let the proxy rewrite NativeSSO's
> redirects (nginx: `proxy_redirect off;`, Apache: no `ProxyPassReverse`), and never trust identity
> headers from the client (the examples overwrite them).

**Identity headers** added to authenticated requests: `X-NativeSSO-User`, `-Email`, `-Name`, `-Uid`,
`-Groups` and the `Remote-User/Email/Name/Groups` equivalents. **Check endpoints:**
`/outpost.nativesso/auth` (200 / 302 for browsers / 401 / 403), `/outpost.nativesso/auth/nginx` (never a
redirect), `/outpost.nativesso/auth/<path>` (Envoy). **Sign out:** `/outpost.nativesso/sign_out`.

<details open><summary><b>nginx</b> — forward auth (verified, nginx 1.30)</summary>

```nginx
upstream nativesso { server 127.0.0.1:8080; }
upstream app       { server 127.0.0.1:3000; }

server {
    listen 443 ssl;
    server_name app.example.com;

    location /outpost.nativesso/ {                    # handshake: served by NativeSSO
        proxy_pass http://nativesso;
        proxy_redirect off;
        proxy_set_header Host              $http_host;
        proxy_set_header X-Forwarded-Host  $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location = /_nativesso_auth {                     # internal check
        internal;
        proxy_pass http://nativesso/outpost.nativesso/auth/nginx;
        proxy_pass_request_body off;
        proxy_set_header Content-Length   "";
        proxy_set_header Host             $http_host;
        proxy_set_header X-Forwarded-Host $http_host;
        proxy_set_header X-Forwarded-Uri  $request_uri;
    }

    location / {                                      # the protected application
        auth_request /_nativesso_auth;
        error_page 401 = @nativesso_signin;
        auth_request_set $nsso_user   $upstream_http_x_nativesso_user;
        auth_request_set $nsso_email  $upstream_http_x_nativesso_email;
        auth_request_set $nsso_name   $upstream_http_x_nativesso_name;
        auth_request_set $nsso_groups $upstream_http_x_nativesso_groups;
        proxy_set_header X-NativeSSO-User   $nsso_user;
        proxy_set_header X-NativeSSO-Email  $nsso_email;
        proxy_set_header X-NativeSSO-Name   $nsso_name;
        proxy_set_header X-NativeSSO-Groups $nsso_groups;
        proxy_set_header X-NativeSSO-Uid    "";
        proxy_set_header Remote-User        "";
        proxy_set_header Remote-Email       "";
        proxy_set_header Remote-Name        "";
        proxy_set_header Remote-Groups      "";
        proxy_set_header Host $http_host;
        proxy_pass http://app;
    }

    location @nativesso_signin {
        return 302 $scheme://$http_host/outpost.nativesso/start?rd_raw=$request_uri;
    }
}
```
</details>

<details open><summary><b>Traefik v3</b> — forward auth (verified, Traefik 3.8)</summary>

```yaml
http:
  middlewares:
    nativesso-auth:
      forwardAuth:
        address: "http://127.0.0.1:8080/outpost.nativesso/auth"
        trustForwardHeader: false
        maxResponseBodySize: 65536
        authResponseHeaders: [X-NativeSSO-User, X-NativeSSO-Email, X-NativeSSO-Name, X-NativeSSO-Uid, X-NativeSSO-Groups, Remote-User, Remote-Email, Remote-Name, Remote-Groups]
  routers:
    app-outpost:                 # handshake: NativeSSO itself, no middleware, higher priority
      rule: "Host(`app.example.com`) && PathPrefix(`/outpost.nativesso/`)"
      entryPoints: [websecure]
      priority: 100
      service: nativesso
      tls: {}
    app:
      rule: "Host(`app.example.com`)"
      entryPoints: [websecure]
      priority: 10
      middlewares: [nativesso-auth]
      service: app
      tls: {}
  services:
    nativesso: { loadBalancer: { servers: [ { url: "http://127.0.0.1:8080" } ] } }
    app:       { loadBalancer: { servers: [ { url: "http://127.0.0.1:3000" } ] } }
```
</details>

<details open><summary><b>Caddy v2</b> — forward auth (verified, Caddy 2.11)</summary>

```caddyfile
app.example.com {
	handle /outpost.nativesso/* {
		reverse_proxy 127.0.0.1:8080
	}
	handle {
		forward_auth 127.0.0.1:8080 {
			uri /outpost.nativesso/auth
			copy_headers X-NativeSSO-User X-NativeSSO-Email X-NativeSSO-Name X-NativeSSO-Uid X-NativeSSO-Groups Remote-User Remote-Email Remote-Name Remote-Groups
		}
		reverse_proxy 127.0.0.1:3000
	}
}
```
</details>

<details><summary><b>Apache httpd</b> and any other proxy — proxy mode (Apache verified, 2.4.72)</summary>

Set the application to *Proxy* mode with its upstream URL, then route the whole host to NativeSSO:

```apache
<VirtualHost *:443>
    ServerName app.example.com
    ProxyPreserveHost On
    RequestHeader set X-Forwarded-Proto "https"
    RewriteEngine On
    RewriteCond %{HTTP:Upgrade} =websocket [NC]
    RewriteRule ^/(.*)$ ws://127.0.0.1:8080/$1 [P,L]
    ProxyPass / http://127.0.0.1:8080/
    # no ProxyPassReverse!
</VirtualHost>
```
nginx proxy mode (with WebSockets), Caddy, Traefik and HAProxy equivalents are in the guide.
</details>

**Full guide** (concepts, sign-in sequence, every proxy including Envoy and ingress-nginx, WebSockets,
troubleshooting, what was verified): [docs/en/reverse-proxy.md](docs/en/reverse-proxy.md) ·
[docs/he/reverse-proxy.md](docs/he/reverse-proxy.md). Ready-to-use files and a smoke-test script:
[`deploy/proxy/`](deploy/proxy/).

Not supported yet: per-path policies, several hostnames per application, header or basic-auth injection
for legacy apps, and single logout from the application.

## RADIUS policy, challenges and sessions

* **Second factor.** Users who have TOTP or passkeys enrolled get a RADIUS
  `Access-Challenge` after the correct password; the network device returns the code
  in a follow-up request carrying the `State` attribute. Each challenge allows one
  attempt and expires after three minutes. If the login policy requires MFA and the
  user has none enrolled, the request is rejected. (Previously a password alone
  was accepted for MFA users.) The device must support challenges, which nearly
  all do; some captive portals do not.
* **Client access.** `/admin/radius/policy` restricts a client to members of a group
  (nested groups count).
* **Reply attributes.** Attach `Filter-Id`, `Class`, `Reply-Message`,
  `Session-Timeout`, `Idle-Timeout`, `Framed-IP-Address`, `Framed-Pool`,
  `Service-Type`, `Acct-Interim-Interval` or a vendor-specific attribute
  (`vendor:type:value`) to Access-Accept for all clients/users, one client, one
  group, or both.
* **Sessions.** Accounting Start/Interim/Stop requests are tracked and shown at
  `/admin/radius/sessions` (active or all), with traffic counters and terminate cause.
* **Not supported:** CHAP, MS-CHAPv2 and EAP. They need a password the server can
  read back (or an NT hash), and NativeSSO stores only Argon2id hashes on purpose.
  Use PAP inside a tunnel (VPN/TLS), or a RADIUS server that holds the secrets.

## Backup, restore and key rotation

```sh
nativesso backup --to /var/backups/nativesso-$(date +%F).db   # safe while the server runs
nativesso backup-verify /var/backups/nativesso-2026-12-14.db   # integrity + schema version
systemctl stop nativesso-server nativesso-worker  # also stop any LDAP and RADIUS roles
nativesso restore --from /var/backups/nativesso-2026-12-14.db --force
```

SQLite backups use the engine's online backup (a consistent snapshot, mode 0600,
verified after writing; existing files are never overwritten). On restore the
current database is kept as `<file>.before-restore`, and a backup from a newer
schema is refused. PostgreSQL backups call `pg_dump`/`pg_restore`. Restore only into a new, empty database. **A backup holds
secrets** (OIDC/SAML private keys, connector credentials, encrypted MFA secrets);
protect it like the database, and store `NATIVESSO_ENCRYPTION_KEY` separately, or
the MFA secrets in a restored backup cannot be decrypted.

* `nativesso admin rotate-signing-key` publishes a new OIDC signing key at once; the
  previous key stays in the JWKS for 24 hours so tokens issued just before keep
  verifying. The `key-rotation` scheduled task (disabled by default) does this
  automatically when the newest key is older than its retention (default 90 days).
* `nativesso admin rotate-encryption-key` requires all roles stopped and re-encrypts the [protected fields](docs/HARDENING.md) under
  `NATIVESSO_NEW_ENCRYPTION_KEY` in one transaction (a wrong current key changes
  nothing). Then switch `NATIVESSO_ENCRYPTION_KEY` everywhere and restart.
* **SAML signing certificate** rotation is two-step (at `/admin/saml`): *stage* a new
  key (its certificate appears in the metadata next to the current one, signing
  unchanged), let each service provider re-import the metadata, then *activate* it.
  The old certificate stays published for 30 days.

## Branding, high availability and login risk controls

**Branding.** `/admin/branding` (permission `branding.manage`) sets the product name,
accent colour, sign-in tagline and footer, per custom domain or as the default.
Point additional domains at NativeSSO and add a profile whose host matches (include
the port if non-standard). This changes appearance only: all domains share one
issuer, directory and session store, so it is not data-isolated multi-tenancy.
Logos are not supported (the content security policy allows only same-origin assets).

**High availability.** The server and worker roles keep no state in memory that
matters: sessions, login states, challenges, tasks, queues and signing keys live in
the database, and scheduled work and outboxes use leases, so any number of server
and worker processes can share one PostgreSQL database behind a load balancer.
Use `/health/ready` (database reachable) for load-balancer checks and
`/health/live` for restart decisions. SQLite is single-node. The LDAP and RADIUS
roles are stateless too (RADIUS challenges are stored in the database).

**Login risk controls.** Password sign-in on the web interface is throttled: 5
failures for one username from one address, 20 for one username from anywhere, or
40 from one address across usernames within 15 minutes block further attempts
(HTTP 429, audited as `auth.login_blocked`); a successful sign-in clears the
per-address counter. A sign-in from a network (IPv4 /24, IPv6 /48) the account has
not used in 90 days is audited as `auth.new_location` and, when email is
configured, the user is notified. The proxy must replace client-supplied forwarding headers. Set `NATIVESSO_TRUSTED_PROXIES` to its exact addresses. LDAP binds, RADIUS access, factor checks and bearer credentials also use failure limits. Apply load and connection limits at the edge.

## Blueprints (configuration as code)

```sh
nativesso blueprint validate platform.yaml
nativesso blueprint apply --dry-run platform.yaml
nativesso blueprint apply platform.yaml
```

A blueprint (YAML or JSON, `version: 1`) declares `groups` (with `members`
and nested `children`), `roles` (with scoped permissions such as
`applications.write@application:Wiki`, assigned to `groups`), OIDC
`applications` (redirect URIs and claim mappings), `saml_providers`,
`proxy_apps` and `notification_rules`. Unknown fields are errors, so typos fail
instead of silently doing nothing. Applying is **idempotent and additive**: it
creates what is missing, reconciles application redirect URIs and claim mappings,
reports (but does not rewrite) existing roles whose permissions differ, and never
deletes anything. Client secrets of newly created confidential applications are
printed once. There is no Terraform provider yet; blueprints cover the
declarative use case without a separate API.

## Air-gapped updates

```sh
nativesso update keygen                                   # once, on a trusted machine
nativesso update sign --binary nativesso --version 1.4.0 --key release.key
# transfer nativesso, nativesso.manifest.json, nativesso.manifest.sig
nativesso update verify --binary nativesso --pubkey release.pub
nativesso update apply  --binary nativesso --pubkey release.pub --target /usr/local/bin/nativesso
# Provide original signed metadata as nativesso.previous.manifest.json and .sig first
nativesso update rollback --pubkey release.pub --target /usr/local/bin/nativesso
```

The manifest (version, OS, architecture, size, SHA-256) is signed with Ed25519; verification
rejects a wrong key, an altered manifest or binary, and a foreign platform.
`apply` refuses downgrades without `--allow-downgrade`, installs by atomic rename
and keeps the old binary as `<target>.previous`. It does not restart services.
Obtain the public key through a channel independent of the bundle.

## Private PKI

A built-in certificate authority at `/admin/pki`, with the work split across four
permissions so no single role can both request and approve:

| Permission | Allows |
| --- | --- |
| `pki.admin` | create CAs, profiles and OIDs; retire CAs; revoke certificates |
| `pki.request` | submit CSRs and see/download one's own certificates |
| `pki.approve` | see all requests, approve (issues) or reject. Never one's own request |
| `pki.read` | read-only view of everything |

* **Hierarchy.** Create a self-signed root, then subordinate CAs below it (path
  length enforced, a child never outlives its parent, retired CAs stop issuing).
  Key storage is *software* (AES-GCM under `NATIVESSO_ENCRYPTION_KEY`, bound to the
  CA's ID) or *file* (a 0600 key file you can keep on removable media for an
  offline root) or *external*: the private key stays in a signing service you run
  (an HSM gateway or KMS proxy; PKCS#11 needs cgo, so front the module with such a
  service). The service must answer `GET {url}/public-key` with a PEM public key or
  certificate and `POST {url}/sign` with `{"hash":"SHA-256","digest":"<base64>"}` →
  `{"signature":"<base64>"}` (ASN.1 DER for ECDSA, PKCS#1 v1.5 for RSA), both with
  `Authorization: Bearer <token>`; the token is stored encrypted. RSA-PSS and Ed25519
  CA keys are not supported externally.
* **Profiles** fix key usage, extended key usage (named or any dotted OID), maximum
  and default validity, allowed SAN types, required SAN/CN, allowed key algorithms
  and minimum RSA size. Only the SANs, subject and public key of a CSR are used;
  anything else in it (such as a request to be a CA) is ignored, and every
  constraint is checked again at approval.
* **OID registry and extensions.** Define names for OIDs in your private enterprise
  arc, pick an ASN.1 value type (UTF8String, PrintableString, IA5String, INTEGER,
  BOOLEAN, OCTET STRING, OID), set a default and critical flag, and attach them to
  profiles; issued certificates carry them.
* **Revocation.** Certificates embed CRL, OCSP and CA-issuer URLs. `/pki/crl/<id>.crl`
  is generated on demand with an increasing CRL number; `/pki/ocsp/<id>` answers
  POST and GET requests (unknown serials get "unknown", never "good").
  `/pki/bundle.pem` is the trust bundle of active roots and `/pki/chain/<id>.pem`
  a CA's chain.
* **Inspect** any pasted chain and see whether it leads to your trust bundle.
* Every step is audited (`pki.*` events). Renewal is a new request (pre-fill the old
  certificate's ID); expiry monitoring and automated enrollment protocols
  (ACME, SCEP, EST) are not implemented. The `pki-expiry` scheduled task (on by
  default, 30 days) raises `pki.certificate_expiring` and `pki.ca_expiring` audit
  events once per certificate, which notification rules can mail.

## SAML 2.0 source (sign in with an external SAML identity provider)

At `/admin/saml/sources` (permission `social.manage`) add an identity provider by
entity ID, single sign-on URL and signing certificate (PEM), and tell it this server
is the service provider: entity ID `<issuer>/saml/sp/<source id>`, ACS URL
`<issuer>/saml/sp/<source id>/acs` (HTTP-POST), metadata at `/saml/sp/<source id>/metadata`.
SP-initiated login only (the sign-in page shows a button per source). A response is
accepted only if its signature verifies against the configured certificate, claims
are read from the signed element (so signature-wrapping fails), `InResponseTo` matches
a pending request of this browser, and issuer, audience, recipient, destination and
validity window all check out; each login attempt works once. Linking and account
creation follow the same rules as social sources: no automatic linking by name or
email, optional creation with domain restriction, local MFA still applies, and
automatic provisioning requires an explicit email domain list and a trusted signed assertion. Attribute names for username, email and display name are
configurable. Over HTTPS the state cookie is `SameSite=None; Secure` (required because
the identity provider returns the user with a cross-site POST); over plain HTTP, which
is for development only, `Lax` is used and the browser binding is weaker. Not
supported: IdP-initiated login, signed AuthnRequests, encrypted assertions, SAML
logout from the source.

## LDAP access policy

At `/admin/ldap` you can restrict **who may bind** to members of a group (nested groups
count; refusals look like bad credentials and are audited as
`ldap.bind_denied_by_policy`) and limit **which attributes anonymous searches can see**.
The attribute limit is applied before filtering, so an anonymous client cannot learn a
hidden value by probing with filters such as `(mail=a*)`. Restart the LDAP service after
changing settings.

## OpenID Connect notes

Authorization requests carrying `request` or `request_uri` are answered with
`request_not_supported` / `request_uri_not_supported`, as the specification requires.
Refreshed ID tokens keep the original `auth_time`. See `docs/CONFORMANCE.md` for what
has and has not been verified, and `docs/HA.md` for running several nodes.

### External RADIUS sources and Access-Challenge

When an external RADIUS source answers a password with an `Access-Challenge` (a token
or push prompt), the web sign-in page shows its `Reply-Message` and asks for the answer,
which is sent back with the server's `State`. Each challenge is held in the database,
works once and expires after three minutes; a wrong answer ends the attempt and counts
as a failed login for throttling; at most three challenge rounds are followed; an
account is provisioned (for just-in-time sources) only after the final Access-Accept.
Logins that cannot ask the user a question (LDAP and RADIUS server roles, APIs) fail
closed for challenge-protected accounts. Proxy routing (forwarding your own RADIUS
server's requests to an external one) and EAP are still not implemented.
