# Operations guide

## Upgrade to schema 54

Read the [offline migration and release checklist](../HARDENING.md). Stop all roles, verify a backup, preserve the original encryption key separately and run `nativesso admin protect-secrets` once with that key. Restore PostgreSQL to a new empty database. Enroll an administrator factor, review access assignments and schedule service token replacement before the 90-day expiry.


## 1. Roles and services

One binary, several commands (see `deploy/*.service` for hardened systemd units):

| Command | Purpose |
| --- | --- |
| `nativesso server` | Web UI, OIDC/SAML/SCIM/PKI endpoints, outpost. Behind TLS in production |
| `nativesso worker` | Sends email and webhooks, runs scheduled tasks and directory syncs |
| `nativesso ldap` | LDAP/LDAPS listener |
| `nativesso radius` | RADIUS UDP listener |
| `nativesso setup` | Loopback, token-protected guided installation page |

Run at least `server` and `worker`. `ldap` and `radius` are optional.

## 2. Installation
1. Download the release binary for your architecture and verify it (see section 8).
2. Run `nativesso setup` on the server; it initializes the database, generates secrets and an
   environment file, installs the binary and writes hardened systemd units. Open the printed
   loopback URL, apply, then run `nativesso admin create --username admin` locally with the service environment.
3. For PostgreSQL create the role and database first; SQLite needs nothing.
4. Put a TLS-terminating reverse proxy in front of `server` (or use your own certificates). Keep the original `Host` header and do not let the proxy rewrite redirects (nginx `proxy_redirect off`, Apache no `ProxyPassReverse`); see [reverse-proxy.md](reverse-proxy.md) section 6.

## 3. Configuration (environment variables)

| Variable | Meaning | Default |
| --- | --- | --- |
| `NATIVESSO_LISTEN` | Server listen address | `127.0.0.1:8080` |
| `NATIVESSO_ISSUER` | Public URL (must be HTTPS except loopback) | `http://127.0.0.1:8080` |
| `NATIVESSO_DATABASE_DRIVER` | `postgres` or `sqlite` | `postgres` |
| `NATIVESSO_DATABASE_URL` | Connection string | required (`file:nativesso.db` for SQLite) |
| `NATIVESSO_ENCRYPTION_KEY` | Required 32-byte key in base64 for all protected fields. **Same on all nodes, backed up separately** | unset |
| `NATIVESSO_OIDC_ENABLED` | Enable the (experimental) OIDC provider | `false` |
| `NATIVESSO_SAML_ENABLED` | Enable the SAML IdP and sources | `false` |
| `NATIVESSO_SCIM_ENABLED` | Enable the SCIM provider | `false` |
| `NATIVESSO_ALLOW_PRIVATE_EGRESS` | Let webhooks, identity providers, SCIM sources and signing services reach loopback and private networks (link-local/metadata stay blocked) | `false` |
| `NATIVESSO_HTTP_EGRESS_CIDRS` | Comma-separated prefixes: outbound calls, and LDAP/RADIUS/SMTP connections, may reach only these | unset |
| `NATIVESSO_PKI_KEY_DIR` | Directory where new file-backend CA keys may be written; unset disables the file backend for new CAs | unset |
| `NATIVESSO_DATABASE_ALLOW_INSECURE` | Accept an unencrypted PostgreSQL connection to another host (otherwise `sslmode` must be `verify-ca` or `verify-full`; `require` does not authenticate the server) | `false` |
| `NATIVESSO_TIMING_FLOOR_MS` | Least time (0 to 5000 ms) a password check and a password-reset request take, so the time does not show whether an account exists or is backed by a directory. A directory that answers slower than this still shows. 0 turns it off. | `500` |
| `NATIVESSO_LDAP_ENABLED` | Allow `nativesso ldap` (the built-in LDAP server) to start; when `false` it logs a message and exits with status 0 | `false` |
| `NATIVESSO_RADIUS_ENABLED` | Allow `nativesso radius` (the built-in RADIUS server) to start; same behaviour | `false` |
| `NATIVESSO_SMTP_HOST/PORT/TLS/USERNAME/PASSWORD/FROM` | Outgoing email (`TLS`: `starttls`, `tls`, `none`=loopback only) | disabled |
| `NATIVESSO_LDAP_LISTEN/BASE_DN/ALLOW_ANONYMOUS/SEARCH_LIMIT/TLS_MODE/TLS_CERT/TLS_KEY` | LDAP defaults (database settings override) | loopback, plain |
| `NATIVESSO_RADIUS_LISTEN/ALLOWED_NETWORK/SECRET` | RADIUS defaults (clients in the UI override) | loopback |

**Upgrading.** A release may need settings an older environment file does not have. `nativesso migrate-env [--env-file PATH]` adds the missing ones, with values that keep the installation working as it was, and never changes a variable the file already sets. It runs by itself before each service starts (`ExecStartPre=-+`, as root) and after `nativesso update apply`. What it adds: `NATIVESSO_LDAP_ENABLED` / `NATIVESSO_RADIUS_ENABLED` (`true` if that role's systemd unit is installed, else `false`), `NATIVESSO_ALLOW_PRIVATE_EGRESS=false`. It never adds `NATIVESSO_DATABASE_ALLOW_INSECURE`: if your PostgreSQL URL to another host lacks verified TLS it prints an error and the server refuses to start until you fix the URL. Each addition is commented in the file. Units installed before this release need the `ExecStartPre` line (copy it from `deploy/`), or run the command by hand. If the setting is still missing, `nativesso ldap` / `nativesso radius` start anyway (with a warning) when that role's systemd unit exists, and `update apply` fails with instructions when it cannot update the file.

Generate a key with `openssl rand -base64 32`. Treat the environment file like a secret.

**Running commands from a shell.** The systemd units load `/etc/nativesso/nativesso.env` themselves, but a command typed in a shell (`admin`, `backup`, `blueprint`, …) only sees your shell's environment. NativeSSO therefore reads `/etc/nativesso/nativesso.env` automatically when the database is not already configured; variables you export always win. Use `nativesso --env-file PATH <command>` (or `NATIVESSO_ENV_FILE=PATH`) for another file. The file is normally readable only by the service user, so run e.g. `sudo -u nativesso nativesso admin ...`; if it exists but cannot be read, the error says so.

## 4. Command-line reference

```
nativesso admin create --username U [--email E] [--display-name N]   (password from NATIVESSO_ADMIN_PASSWORD or stdin)
nativesso admin reset-password|enable|disable --username U
nativesso admin test-email --to ADDRESS
nativesso admin rotate-signing-key
nativesso admin rotate-encryption-key          (needs NATIVESSO_ENCRYPTION_KEY and NATIVESSO_NEW_ENCRYPTION_KEY)
nativesso backup --to FILE | backup-verify FILE | restore --from FILE [--force]
nativesso blueprint validate|apply [--dry-run] FILE
nativesso update keygen|sign|verify|apply|rollback ...
nativesso version
```

## 5. Backup and restore
* `nativesso backup --to /var/backups/x.db` works while the server runs (SQLite online backup;
  PostgreSQL uses `pg_dump`, which must be installed). Files are created `0600`, never overwritten,
  and verified.
* `nativesso backup-verify FILE` checks integrity and schema version.
* Restore: stop all roles, `nativesso restore --from FILE --force`, start them. The old file is
  kept as `<db>.before-restore`. A backup from a newer schema is refused.
* **A backup contains secrets** (signing keys, connector credentials, encrypted MFA data). Protect it like
  the database and keep `NATIVESSO_ENCRYPTION_KEY` in a *different* place. **Test restores regularly.**

## 6. Key rotation
* OIDC signing key: `admin rotate-signing-key`, or enable the `key-rotation` task. Old keys stay in the
  JWKS 24 hours.
* Encryption key: set `NATIVESSO_NEW_ENCRYPTION_KEY`, run `admin rotate-encryption-key`, then switch
  `NATIVESSO_ENCRYPTION_KEY` on every node and restart. A wrong current key changes nothing.
* SAML signing certificate: stage → re-import metadata at providers → activate (admin UI).
* CA keys, connector secrets and shared secrets are rotated by re-creating/editing them in their pages.

## 7. High availability
See `docs/HA.md`. In short: PostgreSQL, ≥2 `server` and ≥2 `worker`, load balancer on `/health/ready`,
identical encryption key and issuer everywhere. NativeSSO does not provide database failover.
Configuration caches (hosts, branding) refresh within ~5 seconds. Stop all roles for this upgrade.

## 8. Releases, updates, rollback
* Verify downloaded binaries with the release checksums.
* Offline sites: `nativesso update sign|verify|apply` with an Ed25519 key; `apply` keeps the previous
  binary as `<target>.previous`, refuses downgrades without `--allow-downgrade`, and does not restart
  services (restart them yourself). `update rollback --pubkey release.pub` requires the previous signed manifest and signature.
* For rollback across schema 53 restore the matching pre-upgrade snapshot, key, and binary together.

## 9. Monitoring and logs
* `GET /health/live` (process alive), `GET /health/ready` (database reachable → 200, else 503).
* Logs go to standard error: with the systemd units from `nativesso setup`, read them with
  `journalctl -u nativesso-server -f` (one unit per role: `nativesso-worker`, `nativesso-ldap`,
  `nativesso-radius`); in a container, with the runtime's log command. Reading the system journal needs root or
  membership of the `systemd-journal` or `adm` group; without it `journalctl` shows nothing.
* `NATIVESSO_LOG_LEVEL` (`debug`, `info`, `warn`, `error`; default `info`) and `NATIVESSO_LOG_FORMAT` (`text` or
  `json`; default `text`) can be set in the environment file. A bad value stops the start with a message.
* Every request that NativeSSO refuses on a protocol endpoint (`/saml/`, `/oauth2/`, `/scim/`, `/api/`, the
  `/outpost.nativesso/` endpoints and the key server) is one `request rejected` line with the method, the path, the
  status, the client address and the start of the error text. The query string is never logged, because it carries
  SAML requests, authorization codes and state. At most twenty such lines a minute are written per client address.
  An unknown SAML provider shows the `Issuer` that was received: register an enabled SAML application with exactly
  that Entity ID.
* Security-relevant events are in the audit log
  (`/admin/audit`): `auth.login_blocked`, `auth.new_location`, `ldap.bind_denied_by_policy`,
  `pki.certificate_expiring`, `*.created/deleted`, …
* Use notification rules to mail or webhook events you care about.
* The email outbox and webhook outbox retry with backoff (1 min doubling to 6 h, 8 attempts).

## 10. Troubleshooting

| Symptom | Check |
| --- | --- |
| Users cannot enable MFA / CA creation fails | `NATIVESSO_ENCRYPTION_KEY` missing or not 32 bytes |
| No emails | *Email* page (`/admin/email`: settings in use, *Send a test message*) or `NATIVESSO_SMTP_*`, worker running, `nativesso admin test-email`, outbox errors in logs |
| SCIM/SAML/OIDC paths return 404 | The matching `NATIVESSO_*_ENABLED=true` is not set on that node |
| Outpost loops to sign-in | `/outpost.nativesso/` not routed to NativeSSO on the app host; cookies blocked; clock skew |
| "unknown or disabled service provider" at the SAML sign-in | The `request rejected` log line and the error show the `Issuer` that was received; the application's Entity ID must be exactly that (port, trailing slash and case count) and the application must be enabled |
| The service restarts in a loop with `NATIVESSO_DATABASE_URL is required` | The unit's `EnvironmentFile=` line has quotes around the path (units written by an older `nativesso setup`): remove them, `systemctl daemon-reload`, restart |
| SAML source "social_failed" | Check logs for the exact reason (signature, audience, time); clocks within a minute |
| LDAP bind fails for a valid user | Bind-group policy; TLS mode (StartTLS required before bind) |
| RADIUS device cannot log in with MFA | Device does not support Access-Challenge; use a different method |
| Everyone blocked after attacks | Throttle windows are 15 minutes; behind a proxy all users share its address |
| Restore refused | Backup schema newer than the binary: use a newer release |

## 11. Production hardening checklist (short)
HTTPS issuer; encryption key set and backed up separately; backups scheduled and restore-tested;
two or more nodes on PostgreSQL; SMTP configured; admin accounts have MFA; unused protocols left
disabled; service-account tokens stored in a secret manager; review audit events and notification rules.
