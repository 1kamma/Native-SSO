# NativeSSO

NativeSSO is the foundation for a multi-service SSO platform distributed as one
static Go binary per architecture. One artifact runs `server`, `worker` and
future migration/outpost roles. It targets PostgreSQL and systemd without
Docker, an extracted runtime, Python or a Linux root filesystem bundle.

## Current status

This repository contains **milestone 0**, the buildable platform foundation.
It is intentionally not yet an identity provider. The discovery endpoint
returns HTTP 501 so an incomplete service cannot be mistaken for working OIDC.
See [docs/ROADMAP.md](docs/ROADMAP.md) for the implementation order.

## Development

Go 1.26.10 or newer is required.

```bash
go test ./...
go run ./cmd/nativesso version
go run ./cmd/nativesso server
curl http://127.0.0.1:8080/health/ready
```

Configuration:

```ini
NATIVESSO_LISTEN=127.0.0.1:8080
NATIVESSO_ISSUER=https://sso.example.com
NATIVESSO_DATABASE_URL=postgres://nativesso:password@127.0.0.1/nativesso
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
