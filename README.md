# pq-stack-check

Detects what a project is built with, then runs read-only checks for post-quantum readiness and
common security faults. Works as a Claude skill or as a plain command-line script.

It is a pattern-based first pass, **not a security audit**. It will miss things and raise false alarms.

## What it looks for

- Public-key cryptography to record and plan to replace
- Token and key columns too small for post-quantum sizes
- TLS and database connection settings
- Hard-coded secrets, committed env files and private keys, including ones added in earlier commits
  (optional `--history` scan)
- Disabled certificate or token verification, weak hashing and randomness
- Dependencies and runtimes (see "Known limits" for what this does not cover):
  - dependencies in `requirements*.txt` that are not pinned to an exact version
  - versions of a short list of libraries (`psycopg`, `psycopg2-binary`, `cryptography`, `paramiko`, `asyncssh`, `jose`, `PyJWT`) against sourced post-quantum thresholds, read from `requirements*.txt`, `pyproject.toml`, `Pipfile`, `Pipfile.lock`, `poetry.lock`, `uv.lock`, `package.json` and `package-lock.json` (thresholds and sources in `references/dependencies.md`)
  - binary packages such as `psycopg` that bundle their own OpenSSL, so a base-image update does not reach them
  - base images and pinned runtime versions (Python and Node images, `go.mod`, `.nvmrc`) that predate hybrid post-quantum TLS
  - with the optional `--deps` check, known vulnerabilities reported by `pip-audit` and `npm audit`

## Requirements

- Python 3.9 or later (standard library only). The 1.0 tests passed on 3.9, 3.11 and 3.13 on Linux.
  The full suite has been run on Python 3.14 on Windows 11 and on Ubuntu (WSL). A colleague has also
  run the tool on macOS with no problems (the macOS and Python versions were not recorded).
- Optional: `git` (committed `.env` check and `--history`), the `openssl` command at 3.5 or later (`--host`; the
  tool runs the `openssl` program, not Python's `ssl` module, so on Windows it must be on `PATH`),
  `psql` (`--db`), `pip-audit` and `npm` (`--deps`).

## Download and install

Download [pq-stack-check-1.3.1.zip](https://github.com/SLSoftware-UK/pq-stack-check/releases/download/v1.3.1/pq-stack-check-1.3.1.zip)
from the [latest release](https://github.com/SLSoftware-UK/pq-stack-check/releases/latest). The
release notes give its SHA-256 checksum.

To use it as a Claude Code skill, unzip it into `~/.claude/skills/` so that you end up with
`~/.claude/skills/pq-stack-check/SKILL.md`. On Windows that folder is `%USERPROFILE%\.claude\skills\`.

More information: <https://www.slsoftware.co.uk/pq-stack-check/>

## Use

Or run the script directly:

```bash
python3 pq-stack-check/scripts/pq_check.py /path/to/project --detect-only
python3 pq-stack-check/scripts/pq_check.py /path/to/project
```

On Windows use `python` in place of `python3`.

To also scan every commit for secrets that were added and later removed (offline, read-only):

```bash
python3 pq-stack-check/scripts/pq_check.py /path/to/project --history
```

It reads only added lines and reports the file, the kind of secret and the commits, never the value.
Each finding says whether the secret is **still in the current files** or has been removed, because a
secret that is still there needs fixing now, and one that was removed still needs rotating if the
repository was ever shared. It checks the fixed secret patterns used for the current files, committed
`.env` and private-key files, and one entropy-based guess: a long random-looking quoted value assigned
to a secret-like name (`token`, `password`, `api_key`, ...). The guess is reported as MEDIUM, not HIGH,
and skips placeholders, template variables, URLs, paths, short or repetitive values and example files.
It covers up to 5,000 commits, 200 MB of history and 180 seconds, and says so under "Not checked" if it
stops early or the clone is shallow.

In CI (exit code 1 when a finding meets the threshold, 2 for a usage error):

```bash
python3 pq-stack-check/scripts/pq_check.py . --fail-on high --exclude tests/fixtures
```

## Coverage

| Level | Stacks |
|---|---|
| Deep | Django, PostgreSQL |
| Basic | Python, Flask, FastAPI, JavaScript/TypeScript, Node, React, Next.js, Vue, Angular, Svelte, React Native, PHP, Laravel, Ruby, Rails, Go, Java/Kotlin, Android, .NET, Rust, B4X, Docker, Nginx |
| Generic only | MySQL, SQLite, MongoDB, Redis, Apache, Railway, Cloudflare, Vercel, Netlify, GitHub Actions, Terraform |

Detection uses manifests, file names and a few content patterns. Correct it with `--stack` or `--exclude`.

## Privacy and safety

- The default scan is offline, writes nothing (except `--report`) and does not run project code.
  `--history` is also offline. It runs `git log` with `--no-ext-diff --no-textconv` so a repository's
  own git config cannot make git run programs.
- Matched secret values are never printed. File paths and some identifiers are, so treat reports as private.
- `--host` and `--db` connect to systems: only use them on ones you are authorised to test.
- `--deps` contacts package services and can run build code: trusted projects only.
- Symlinks, files over 1 MB and common build and dependency folders are skipped.

## Known limits

- Line-based rules miss values split over several lines, and cannot follow variables.
- Dependency checking is limited. Versions are checked for seven libraries only (see
  `references/dependencies.md`); other libraries, `pyOpenSSL` and every Java, Rust, .NET, PHP and Ruby
  library are not checked, and `yarn.lock` and `pnpm-lock.yaml` are not read. A lower bound such as
  `>=2.9` is reported as LOW because it only says older versions are allowed; a lock file or exact pin
  gives the real version. Thresholds are a snapshot dated 3 December 2026. The bundled-OpenSSL
  thresholds come from inspecting the Linux x86_64 wheels only. Pure pattern reading: it does not
  resolve ranges, extras or environment markers, so a library pulled in indirectly with no lock file is
  not seen. Known-vulnerability checks run only with `--deps`, and only for Python and npm. Other
  ecosystems are listed under "Not checked" with the command to run.
- `--history` is a first pass. It has fixed patterns plus one entropy-based guess, no live
  verification, and it cannot tell whether a secret was rotated. The guess only looks at quoted values
  next to a secret-like name, so it misses secrets in other shapes (and can still raise false alarms).
  Run on three of the author's own repositories (830 commits) it found nothing, and an independent
  `grep` over the same diffs agreed, so its false-alarm rate on real code is not well measured.
  Use gitleaks or trufflehog for a thorough scan. Merge-commit diffs are not read (the commits they
  merge are).
- Some findings are context-blind. A hard-coded `SECRET_KEY` is reported HIGH even when it is a
  development fallback behind `if DEBUG:` that production refuses to use. Range pins such as
  `django>=6.1,<6.2` are reported as "not pinned" (LOW).
- `--host`: tested on Windows with OpenSSL 3.5.7 and on Ubuntu (WSL) with OpenSSL 3.5.5. It negotiated
  `X25519MLKEM768` against a real site (the result matched a direct `openssl s_client` call), and it
  was run against a local `openssl s_server` for the hybrid, classical-only and closed-port cases. Three
  environment cases are tested automatically: OpenSSL missing, OpenSSL older than 3.5 and LibreSSL.
  Each is listed under "Not checked" and never reported as a pass. Not compared with a browser's
  developer tools. Not run by the author on macOS (see below).
  - Needs OpenSSL 3.5 or later as `openssl` on `PATH`. Check with `openssl version`: it must say
    `OpenSSL 3.5` or higher. Many Linux releases ship 3.0 to 3.2, and macOS's `/usr/bin/openssl` is
    LibreSSL, so neither works as it is.
  - Windows: the one included with Git for Windows is 3.5.x. Linux: use a distribution release that
    ships 3.5 or later. macOS: install a current OpenSSL with Homebrew and put it first on `PATH`; a
    colleague did this and `--host` worked (the macOS, Python and OpenSSL versions were not recorded).
    The Windows and Linux routes were checked only on the author's machines, and only the version check
    was tested on other setups.
- `--deps`: run for real with `pip-audit` 2.10.1 and `npm` 11 on Windows, for both a vulnerable and a
  clean project. A tool that fails to run (for example no network) is listed under "Not checked" and is
  no longer reported as a finding. Composer, Bundler, Go, Cargo, .NET and Java audits are not run.
- `--db`: tested against a throwaway PostgreSQL 18.7 container, with TLS off, then with TLS on,
  `ssl_groups = X25519MLKEM768:X25519` and `password_encryption = md5`, and against an unreachable
  server. Not tested: PostgreSQL before 18 (it has no `ssl_groups` setting, so that check stays
  silent), poolers such as PgBouncer, or a remote server with a real certificate.
- macOS: a colleague reports the scan works and that `--host` worked with Homebrew's OpenSSL first on `PATH`. The author has not run it on macOS, and the macOS, Python and OpenSSL versions were not recorded.
- Version and library advice is dated 3 December 2026.

## Support

If it saved you some time, a coffee helps me keep improving it:
[Buy me a coffee](https://buymeacoffee.com/ed.marsh)

## Licence

[MIT](LICENSE), copyright 2026 SLSoftware.

## Contributing

Add detection in `scripts/detect.py`, rules in `scripts/rules.py`, and a test for each, including a
case that should not match. Run:

```bash
python3 -m unittest discover -s tests
```

Three groups of tests are opt-in because they need a network, real tools or a database:

```bash
# real pip-audit and npm against known-vulnerable and clean projects (network)
PQ_CHECK_NETWORK_TESTS=1 python3 -m unittest discover -s tests
# --db: point the usual PG* variables at a throwaway database you can write to (it creates and drops one table)
PQ_CHECK_PG_TESTS=1 python3 -m unittest discover -s tests
```

The `--host` tests start a local `openssl s_server` and are skipped unless `openssl` 3.5+ is on `PATH`.
