# Library versions

Checked on 3 December 2026. Each row says where the threshold comes from, so you can re-check it.
These are readiness thresholds, not defects: a library below its threshold still works today.

| Library | Threshold | Severity | Why | Evidence |
|---|---|---|---|---|
| `psycopg2-binary` | 2.9.11 | MEDIUM | 2.9.10 and earlier bundle OpenSSL 1.1.1 (1.1.1w in 2.9.9 and 2.9.10), which is end of life and has no post-quantum TLS. 2.9.11 bundles 3.5.4. | Wheel inspection (see below) |
| `psycopg-binary` (also `psycopg[binary]`) | 3.2.8 | MEDIUM | 3.2.7 bundles OpenSSL 3.4.1; 3.2.8 bundles 3.5.0, the first with hybrid post-quantum TLS groups. | Wheel inspection |
| `cryptography` | 45.0.1 | MEDIUM | First release whose wheels bundle OpenSSL 3.5 (3.5.0). Matters when TLS goes through the bundled OpenSSL, for example via pyOpenSSL. | [Changelog](https://github.com/pyca/cryptography/blob/main/CHANGELOG.rst), 45.0.1, 2025-05-17 |
| `cryptography` | 48.0.0 | INFO | First release exposing ML-KEM and ML-DSA to users of the wheels. | Changelog, 48.0.0, 2026-05-04 |
| `asyncssh` | 2.18.0 | LOW | ML-KEM SSH key exchange (needs liboqs). From 2.24.0 it can use ML-KEM from `cryptography` instead. | [Changes](https://github.com/ronf/asyncssh/blob/develop/docs/changes.rst), 2.18.0, 26 Oct 2024 and 2.24.0, 27 Jun 2026 |
| `paramiko` | 5.1.0 | LOW | `mlkem768x25519-sha256` SSH key exchange. Needs a `cryptography` that exposes ML-KEM (48.0.0 or later with OpenSSL 3.5+). | Wheel inspection: `kex_mlkem` is in 5.1.0 (2026-10-18) and not in 5.0.1 |
| `jose` (npm) | 6.1.0 | LOW | ML-DSA algorithm identifiers for JOSE. Whether it works at run time also depends on the JavaScript runtime. | [Changelog](https://github.com/panva/jose/blob/main/CHANGELOG.md), 6.1.0, 2025-08-27 |
| `PyJWT` | none | INFO | No released version supports post-quantum signatures (changelog checked to 2.15.1, 2026-09-28). The pull request "Add support for ML-DSA" was still open on 3 December 2026: <https://github.com/jpadilla/pyjwt/pull/1256>. | Changelog has no such entry |

Reported as `library-version`. How a version is found, most reliable first: a lock file (installed
version), an exact pin (`==`), then a lower bound (`>=`, `~=`, `^`, `~`), which can only say that older
versions are still allowed. Within one folder the most reliable source wins, so a lock file replaces a
manifest's lower bound. A lower bound is reported as LOW at most.

Not a library check: Node and Go runtimes are covered by `.nvmrc`, `go.mod` and Dockerfile checks. Node
releases that bundle OpenSSL 3.5 or later start at 22.20.0, 24.5.0, 25.0.0 and 26.0.0 (from
<https://nodejs.org/dist/index.json>); Node 20 and earlier never do. Go enables `X25519MLKEM768` by
default from 1.24 (<https://go.dev/doc/go1.24>).

## What is read

`requirements*.txt`, `pyproject.toml` (PEP 621, PEP 735 dependency groups and Poetry), `Pipfile`,
`Pipfile.lock`, `poetry.lock`, `uv.lock`, `package.json` and `package-lock.json`. Not read, and listed
under "Not checked" when present: `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, `Cargo.lock`, `pom.xml`,
`build.gradle`, `composer.lock`, `Gemfile.lock`. Java (JDK, Bouncy Castle), Rust (rustls), .NET, PHP and
Ruby libraries have no thresholds yet.

## How the wheel rows were checked

For `psycopg-binary` and `psycopg2-binary` the changelogs do not say which OpenSSL a wheel bundles, so
the published Linux x86_64 (`manylinux2014`, CPython 3.12) wheel of each release was downloaded with
`pip download --no-deps`, and the `OpenSSL x.y.z` string was read from the bundled `libssl` as data,
without installing or running anything. Windows, macOS and musl (Alpine) wheels were not inspected and
may differ. Results: `psycopg2-binary` 2.9.9 and 2.9.10 1.1.1w (the changelog says 1.1.1 up to 2.9.7, and no 2.9.8 wheel could be inspected), 2.9.11 3.5.4, 2.9.12 3.5.6, 2.9.13 3.5.8;
`psycopg-binary` 3.2.4 3.4.0, 3.2.5 to 3.2.7 3.4.1, 3.2.8 to 3.2.10 3.5.0, 3.2.11 onwards 3.5.4 or
later (3.3.9 3.5.9). For `paramiko` the wheel contents of 5.0.0, 5.0.1 and 5.1.0 were listed for
`kex_mlkem`.

To refresh the thresholds, repeat these checks against the current releases, update `LIBRARIES` in
`scripts/deps.py`, this table and `FACTS_DATE` in `scripts/pq_check.py`.
