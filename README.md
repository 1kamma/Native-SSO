# NativeSSO

NativeSSO is the foundation for a multi-service SSO platform distributed as one
static Go binary per architecture. One artifact runs `server`, `worker` and
future migration/outpost roles. It targets PostgreSQL or SQLite and systemd without
Docker, an extracted runtime, Python or a Linux root filesystem bundle.

## Current status

This repository contains the platform foundation and the first interactive
identity-management slice: initial administrator setup, password login,
PostgreSQL- or SQLite-backed sessions, user creation, audit events and an
embedded admin interface. The directory supports cycle-safe nested groups,
RBAC roles inherited through group ancestry, service accounts and an audit
event viewer. Milestone 1 also includes an experimental OIDC
authorization-code provider with mandatory S256 PKCE, consent, rotating refresh
tokens, UserInfo, discovery, JWKS and RS256 ID tokens. It remains disabled by
default until conformance and upgrade testing are complete. See
[docs/ROADMAP.md](docs/ROADMAP.md) for the remaining work.

## Development

Go 1.26.10 or newer is required.

```bash
go test ./...
NATIVESSO_DATABASE_URL=postgres://nativesso:password@127.0.0.1/nativesso \
  go run ./cmd/nativesso server
curl http://127.0.0.1:8080/health/ready
```

For PostgreSQL, create the role and database before the first start. SQLite
creates its database file automatically. Then open `http://127.0.0.1:8080/`.
NativeSSO applies its schema and redirects to `/setup`
to create the initial administrator. Later starts redirect unauthenticated users
to the login interface.

Configuration:

```ini
NATIVESSO_LISTEN=127.0.0.1:8080
NATIVESSO_ISSUER=https://sso.example.com
NATIVESSO_DATABASE_DRIVER=postgres
NATIVESSO_DATABASE_URL=postgres://nativesso:password@127.0.0.1/nativesso
NATIVESSO_OIDC_ENABLED=false
```

For a self-contained SQLite installation:

```ini
NATIVESSO_DATABASE_DRIVER=sqlite
NATIVESSO_DATABASE_URL=file:/var/lib/nativesso/nativesso.db
```

SQLite runs in WAL mode with foreign keys enabled and is intended for a single
NativeSSO node. PostgreSQL remains the backend for multiple server/worker nodes.
Both drivers are compiled into the same CGO-free binary.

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

The issuer must use HTTPS except on loopback. Put TLS in a reverse proxy until
native TLS configuration is implemented.

## Release binaries

Push a signed `v*` tag. The release workflow tests the repository, builds with
`CGO_ENABLED=0`, and publishes these assets:

```text
nativesso-linux-amd64
nativesso-linux-amd64.sha256
nativesso-linux-arm64
nativesso-linux-arm64.sha256
```

No runtime archive or filesystem image is included.

The Makefile supports build overrides:

```bash
make test
make build VERSION=v0.1.0
make build GOOS=linux GOARCH=arm64 OUTPUT=dist
make release VERSION=v0.1.0
```

## Native LDAP/LDAPS server

The `ldap` role exposes active users and nested groups as a read-only LDAPv3
directory. It implements LDAPv3 simple bind, anonymous search when explicitly
enabled, Root DSE discovery, base/one-level/subtree search, equality/presence/
AND/OR/NOT filters, and direct LDAPS. Non-loopback listeners require TLS.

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

The directory rejects add, modify and delete operations. StartTLS, SASL binds,
paged results and configurable attribute mappings remain later Milestone 3 work.

Administrators with the `ldap.manage` permission can configure the listener,
base DN, anonymous search policy, TLS file paths and server-side search limit at
`/admin/ldap`. The saved database settings override the LDAP environment
defaults. Restart `nativesso-ldap.service` after a change because the LDAP role
loads its listener and TLS configuration when it starts.

The native listener address is the local address on which NativeSSO accepts
LDAP clients. It is not the address of an existing LDAP server. A non-loopback
native listener therefore requires its own certificate and key.

## External LDAP sources

Open `/admin/sources` to configure an existing LDAP directory. External
connections accept `ldaps://` or `ldap://` with StartTLS. NativeSSO verifies the
server hostname and certificate chain against the operating-system trust store;
an additional PEM CA chain can be stored with the source. Verification cannot
be disabled.

The source supports anonymous search or a bind DN, separate user and group base
DNs, filters and attribute mappings. **Verify and fetch** performs paged user
and group searches and shows counts and samples. **Synchronize** imports users,
groups and direct user memberships using stable source/DN links. Missing users
are disabled; stale groups are retained with empty memberships so existing role
assignments are not destroyed.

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
RADIUS has no enumeration operation. External RADIUS will be supported as an
upstream authentication source using Access-Request/Accept/Reject messages.
