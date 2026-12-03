# PostgreSQL

- PostgreSQL 18 adds `ssl_groups`; its default is classical only. To prefer hybrid (server built
  with OpenSSL 3.5+): `ssl_groups = 'X25519MLKEM768:X25519:prime256v1'`.
- Earlier versions cannot be configured this way. On managed hosting you may not control it: ask the provider.
- Clients should use `sslmode=verify-full` where the certificate allows it.
- Use `scram-sha-256`, not `md5`.
- `--db` reads settings and column definitions in a read-only session. It reports only its own
  connection's encryption, not the application's.
