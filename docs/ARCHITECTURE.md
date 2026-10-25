# Architecture

NativeSSO is designed as one statically linked Go executable with role
subcommands. The same artifact runs the HTTP server, background worker,
migrations and future remote outposts. PostgreSQL and SQLite are supported
storage backends; no Redis service is planned. SQLite is limited to one
NativeSSO node, while PostgreSQL supports multi-node deployments.

The security boundary separates protocol handling, authentication factors,
policy evaluation and persistence. OIDC will use a reviewed provider library
instead of a new OAuth implementation. WebAuthn, password hashing and LDAP
will likewise use maintained protocol or cryptographic libraries.

The server owns browser sessions, OIDC endpoints, self-service pages and the
administration API. The worker claims durable PostgreSQL jobs for LDAP sync,
mail, cleanup and notifications. Both roles can run more than once. Outposts
will authenticate to the core with rotated, scoped credentials.

Static administration assets will be embedded with `go:embed`. Uploaded icons,
reports and custom themes remain external data because administrators change
them after compilation.

## Security rules

- Never advertise protocol discovery until the implementation is complete.
- Require HTTPS for every non-loopback issuer.
- Store signing keys outside ordinary configuration values.
- Hash passwords with Argon2id and encrypt recoverable connector credentials.
- Use authorization-code flow with PKCE by default.
- Record administrative and authentication decisions in an append-only audit log.
- Run conformance, migration and rollback tests before a release is published.
