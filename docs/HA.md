# High availability

NativeSSO's `server`, `worker`, `ldap` and `radius` roles keep nothing in process
memory that must survive: sessions, login/SAML/social states, MFA and RADIUS
challenges, scheduled-task leases, the email/webhook outboxes, signing keys and the
PKI all live in the database. Scheduled work and outboxes are claimed with leases, so
any number of processes can run side by side against one **PostgreSQL** database.
(SQLite is a single-node engine: do not share a file between hosts.)

## Reference topology

```
            clients
               |
        load balancer  -- health: GET /health/ready (HTTP 200 only while the DB answers)
        /      |      \
   server-1  server-2  server-3        (role: server, behind TLS)
   worker-1  worker-2                  (role: worker; 2+ for redundancy)
   ldap-1/2, radius-1/2                (optional roles, UDP/TCP load-balanced)
        \      |      /
      PostgreSQL primary  --streaming replication--> standby(s)
```

* Run at least two `server` and two `worker` processes. Leases mean a crashed worker's
  task or message is picked up by another after its lease (minutes) expires.
* Give every process the same `NATIVESSO_ENCRYPTION_KEY` and `NATIVESSO_ISSUER`.
* Use `/health/live` for restart decisions and `/health/ready` for load-balancer
  membership. A node that lost the database leaves rotation without being killed.
* Configuration changes take up to about five seconds to reach other processes (host
  and brand caches).
* The login throttle and new-location checks use the connection address, so terminate
  TLS at NativeSSO, or accept that all users share the proxy's address.

## Database failover (not provided by NativeSSO)

NativeSSO does not manage PostgreSQL failover. Use the tooling you already trust
(Patroni, repmgr, a managed service such as RDS/Cloud SQL) and point
`NATIVESSO_DATABASE_URL` at the writable endpoint (a virtual IP, proxy, or multi-host
URL with `target_session_attrs=read-write`). During a failover, requests that need the
database fail with 5xx until the new primary accepts connections; the processes
reconnect on their own and need no restart. Take regular `nativesso backup`s and test
`nativesso restore` on a scratch instance: replication copies mistakes too.

## Coordinated offline upgrade

Stop every writer and reader before [secret conversion](HARDENING.md). Keep one verified pre-upgrade backup and its matching key. The new stored representation requires every process to move together. A rollback across this boundary requires the old binary, database and key together. Rehearse database failover and worker lease recovery before enabling traffic.
