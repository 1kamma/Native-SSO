# Hardening and offline upgrade guide

This is the checklist the other documents link to. It covers the offline secret conversion and the settings that
matter before real use.

## Offline upgrade and secret conversion

1. Stop every NativeSSO role (server, worker, LDAP, RADIUS).
2. Take a verified backup (`nativesso backup`, then `nativesso backup-verify`) and keep the matching
   `NATIVESSO_ENCRYPTION_KEY` in a separate protected place.
3. Run `nativesso admin protect-secrets` once with that key. It seals every legacy plain-text secret.
4. Start the roles again. `nativesso migrate-env` (run by the systemd units before each start) adds the settings a
   release needs; it never enables `NATIVESSO_DATABASE_ALLOW_INSECURE`.
5. A rollback across this boundary needs the old binary, the old database and the old key together.

Rotate the encryption key offline with `nativesso admin rotate-encryption-key` (all roles stopped,
`NATIVESSO_NEW_ENCRYPTION_KEY` set). Webhook URLs and queued email bodies written by very old releases are sealed
automatically at the next start.

## Settings to check

- PostgreSQL to another host: use `sslmode=verify-full` (or `verify-ca`). `require` encrypts but does not authenticate
  the server. `NATIVESSO_DATABASE_ALLOW_INSECURE=true` logs a warning at every start.
- Run behind a TLS reverse proxy using the samples in `deploy/proxy/`; they overwrite `X-Forwarded-For`,
  `X-Forwarded-Host` and `X-Original-URL` so a client cannot choose them.
- Keep the SQLite file, its `-wal`/`-shm` files and the environment file readable by the service account only.
- After a signing-key compromise, run `nativesso admin rotate-signing-key --compromised` (drops the old OIDC keys and
  retired SAML certificates at once), then stage and activate a new SAML key in the admin UI.
- A compromised subordinate CA is revoked from the PKI page (Revoke); its issuer's CRL and OCSP then report it.
  A root CA must be removed from trust stores by hand.
- Self-update: official release builds have the release key fingerprint built in. A build without it refuses
  `nativesso update` unless `--trust-local-key` is given.

## Reporting a vulnerability

See [SECURITY.md](../SECURITY.md).
