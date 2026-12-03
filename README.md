# pq-stack-check

Detects what a project is built with, then runs read-only checks for post-quantum readiness and
common security faults. Works as a Claude skill or as a plain command-line script.

It is a pattern-based first pass, **not a security audit**. It will miss things and raise false alarms.

## Requirements

- Python 3.9 or later (standard library only). Tests pass on 3.9, 3.11 and 3.13 on Linux, and on
  3.14 on Windows 11. macOS is untested.
- Optional: `git` (committed `.env` check), the `openssl` command at 3.5 or later (`--host`; the
  tool runs the `openssl` program, not Python's `ssl` module, so on Windows it must be on `PATH`),
  `psql` (`--db`), `pip-audit` and `npm` (`--deps`).

## Download and install

Download [pq-stack-check-1.0.0.zip](https://github.com/SLSoftware-UK/pq-stack-check/releases/download/v1.0.0/pq-stack-check-1.0.0.zip)
from the [latest release](https://github.com/SLSoftware-UK/pq-stack-check/releases/latest). The
release notes give its SHA-256 checksum.

To use it as a Claude Code skill, unzip it into `~/.claude/skills/` so that you end up with
`~/.claude/skills/pq-stack-check/SKILL.md`. On Windows that folder is `%USERPROFILE%\.claude\skills\`.

More information: <https://slsoftware.co.uk/pq-stack-check/>

## Use

Or run the script directly:

```bash
python3 pq-stack-check/scripts/pq_check.py /path/to/project --detect-only
python3 pq-stack-check/scripts/pq_check.py /path/to/project
```

On Windows use `python` in place of `python3`.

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
- Matched secret values are never printed. File paths and some identifiers are, so treat reports as private.
- `--host` and `--db` connect to systems: only use them on ones you are authorised to test.
- `--deps` contacts package services and can run build code: trusted projects only.
- Symlinks, files over 1 MB and common build and dependency folders are skipped.

## Known limits

- Line-based rules miss values split over several lines, and cannot follow variables.
- Git history is not scanned.
- Some findings are context-blind. A hard-coded `SECRET_KEY` is reported HIGH even when it is a
  development fallback behind `if DEBUG:` that production refuses to use. Range pins such as
  `django>=6.1,<6.2` are reported as "not pinned" (LOW).
- `--host`: tested once, against a site served over TLS 1.3 that negotiated `X25519MLKEM768`,
  using OpenSSL 3.5.7 on Windows. The result matched a direct `openssl s_client` call. It was not
  compared with a browser's developer tools, and the failure and fallback paths are less tested.
  It needs `openssl` on `PATH`; without it the probe is skipped and listed under "Not checked".
- `--deps`: `pip-audit` 2.10.1 (clean result) and `npm audit` (vulnerabilities found) have been run
  for real on Windows. An `npm audit` finding can mean "issues found" or "the tool failed to run", so
  run it directly to see which. The clean-project case for `npm` was not confirmed.
- `--db` has not been tested against a live database.
- `test_hostile_names_are_neutralised` is skipped on Windows (the file name is not allowed there).
- macOS is untested.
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
