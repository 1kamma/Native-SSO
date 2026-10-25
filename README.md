# NativeSSO

NativeSSO is the foundation for a multi-service SSO platform distributed as one
static Go binary per architecture. One artifact runs `server`, `worker` and
future migration/outpost roles. It targets PostgreSQL or SQLite and systemd without
Docker, an extracted runtime, Python or a Linux root filesystem bundle.

## Current status

This repository contains the platform foundation and the first interactive
identity-management slice: initial administrator setup, password login,
PostgreSQL- or SQLite-backed sessions, user creation, audit events and an embedded admin
interface. It is not yet an OIDC provider. The discovery endpoint returns HTTP
501 so an incomplete service cannot be mistaken for working OIDC. See
[docs/ROADMAP.md](docs/ROADMAP.md) for the implementation order.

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
```

For a self-contained SQLite installation:

```ini
NATIVESSO_DATABASE_DRIVER=sqlite
NATIVESSO_DATABASE_URL=file:/var/lib/nativesso/nativesso.db
```

SQLite runs in WAL mode with foreign keys enabled and is intended for a single
NativeSSO node. PostgreSQL remains the backend for multiple server/worker nodes.
Both drivers are compiled into the same CGO-free binary.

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
