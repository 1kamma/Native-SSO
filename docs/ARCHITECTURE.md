# Architecture

NativeSSO is designed as one statically linked Go executable with role
subcommands. The same artifact runs the HTTP server, background worker,
migrations and future remote outposts. PostgreSQL and SQLite are supported
storage backends; no Redis service is planned. SQLite is limited to one
NativeSSO node, while PostgreSQL supports multi-node deployments.

The security boundary separates protocol handling, authentication factors,
policy evaluation and persistence. The current narrow OIDC provider uses Go's
standard cryptographic library and remains opt-in while protocol conformance is
tested. Broader OAuth features will be added only with maintained protocol
components and explicit interoperability tests. The WebAuthn slice validates
the ceremony, authenticator data and the limited COSE algorithms advertised by
NativeSSO; interoperability and independent security review remain release
gates.

The server owns browser sessions, OIDC endpoints, self-service pages and the
administration API. The worker claims durable PostgreSQL jobs for LDAP sync,
mail, cleanup and notifications. Both roles can run more than once. Outposts
will authenticate to the core with rotated, scoped credentials.

Authentication policy rules are persisted and evaluated against the current
user, RBAC permissions and request context. Session assurance is stored beside
the opaque session hash, including the authentication method and last MFA time,
so any server node can enforce the same step-up maximum age.

The same executable also has `ldap` and `radius` roles. The LDAP role presents
a generated, read-only virtual directory over TCP or direct TLS and reads a
fresh database snapshot for each search. The RADIUS role accepts UDP packets
only from its configured CIDR, authenticates PAP credentials against the same
Argon2id user store, and records access decisions in the audit log. These roles
use separate systemd units so operators can expose only the protocols needed.

Static administration assets will be embedded with `go:embed`. Uploaded icons,
reports and custom themes remain external data because administrators change
them after compilation.

RBAC permissions are attached to reusable roles. A user receives direct roles
and roles attached to every ancestor of each group membership. Group insertion
checks the complete descendant graph before accepting an edge, so cycles are
rejected. Service accounts use high-entropy bearer tokens whose SHA-256 digests
are stored in the database; the clear token is returned once at creation.

## Security rules

- Keep protocol discovery disabled by default until conformance testing passes.
- Require HTTPS for every non-loopback issuer.
- Store signing keys outside ordinary configuration values.
- Hash passwords with Argon2id and encrypt recoverable connector credentials.
- Use authorization-code flow with PKCE by default.
- Record administrative and authentication decisions in an append-only audit log.
- Run conformance, migration and rollback tests before a release is published.
