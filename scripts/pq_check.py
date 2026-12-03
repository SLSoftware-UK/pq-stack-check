#!/usr/bin/env python3
"""pq_check: detect a project's stack, then run read-only post-quantum and security checks.

Standard library only. Never imports or runs project code (except what pip-audit
may do with --deps) and never prints the value of a secret.
"""
import argparse
import ast
import datetime
import fnmatch
import json
import math
import os
import re
import shutil
import ssl
import subprocess
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
import deps  # noqa: E402  (sibling modules)
import rules  # noqa: E402
from detect import STACKS, detect, manual_checks  # noqa: E402

FACTS_DATE = datetime.date(2026, 12, 3)  # when version and library statements were checked

SEVERITIES = ["HIGH", "MEDIUM", "LOW", "INFO"]
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "env", "dist", "build",
             "staticfiles", "__pycache__", "coverage", ".next", "site-packages",
             ".tox", ".claude",
             "vendor", "target", "obj", ".gradle", ".terraform", ".mypy_cache", ".pytest_cache"}
MAX_BYTES = 1_000_000
ROOT = Path(".")

findings, not_checked = [], []
excluded = []


def clean(value):
    """Project-controlled text must not smuggle control characters or markup into the report."""
    return "".join(c if c.isprintable() and c != "`" else "?" for c in str(value))[:400]


def add(sev, check, where, msg):
    item = {"severity": sev, "check": check, "where": clean(where), "message": clean(msg)}
    if item not in findings:
        findings.append(item)


def is_excluded(rel, patterns):
    return any(fnmatch.fnmatch(rel, g) or rel.startswith(g.rstrip("/") + "/") for g in patterns)


def walk(root, patterns=()):
    for base, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS
                         and not Path(base, d, "pyvenv.cfg").exists())
        for name in sorted(files):
            p = Path(base, name)
            rel = p.relative_to(root).as_posix()
            try:
                if p.is_symlink() or not p.is_file():
                    continue
                if is_excluded(rel, patterns):
                    excluded.append(rel)
                    continue
                if p.stat().st_size > MAX_BYTES and not (p.name.lower() in deps.LOCK_NAMES
                                                         and p.stat().st_size <= deps.MAX_LOCK_BYTES):
                    if p.suffix in rules.BY_EXTENSION:
                        not_checked.append(clean(f"{rel}: over {MAX_BYTES} bytes, skipped"))
                    continue
            except OSError:
                continue
            yield rel, p


def read(p):
    try:
        return p.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        not_checked.append(clean(f"Could not read {p}"))
        return ""


# ---------------------------------------------------------------- Python / Django

SIGNED_NAMES = re.compile(r"jwt|signature|public_?key|certificate|cert_pem|assertion|session_(data|payload)|id_token", re.I)
OPAQUE_NAMES = re.compile(r"token|api_?key|secret|credential", re.I)
IGNORE_NAMES = re.compile(r"(_at|_id|_type|_name|_hash|_digest|_prefix|_expiry|_expires|_count|_url)$|password", re.I)
QV_ALG = re.compile(r"^(RS|ES|PS)(256|384|512)K?$|^EdDSA$|^Ed25519$")
WEAK_HASHERS = ("MD5", "SHA1", "Unsalted", "Crypt")


def dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{dotted(node.value)}.{node.attr}"
    return ""


def const(node):
    return node.value if isinstance(node, ast.Constant) else None


def strings_in(node):
    return [n.value for n in ast.walk(node)
            if isinstance(n, ast.Constant) and isinstance(n.value, str)]


def check_models(tree, rel):
    for cls in (n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)):
        for st in cls.body:
            if isinstance(st, ast.Assign):
                target = st.targets[0]
            elif isinstance(st, ast.AnnAssign):
                target = st.target
            else:
                continue
            call = st.value
            if not (isinstance(target, ast.Name) and isinstance(call, ast.Call)):
                continue
            if dotted(call.func).split(".")[-1] not in ("CharField", "SlugField"):
                continue
            name = target.id
            if IGNORE_NAMES.search(name):
                continue
            length = next((const(k.value) for k in call.keywords if k.arg == "max_length"), None)
            if not isinstance(length, int) or length >= 8000:
                continue
            where = f"{rel}:{st.lineno}"
            label = f"{cls.name}.{name} is CharField(max_length={length})."
            if SIGNED_NAMES.search(name):
                add("MEDIUM", "column-size", where,
                    label + " If it holds a signed token, public key or certificate, "
                    "post-quantum values will not fit: use TextField.")
            elif OPAQUE_NAMES.search(name):
                add("LOW", "column-size", where,
                    label + " Fine for a random opaque value; too small if it holds a JWT or key. "
                    "Check which, and whether it should be stored hashed.")


def check_settings(tree, rel, seen):
    devfile = bool(re.search(r"(dev|local|test)", Path(rel).name, re.I))
    for st in tree.body:
        for node in ast.walk(st):
            if not (isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)):
                continue
            name, val, where = node.targets[0].id, node.value, f"{rel}:{node.lineno}"
            seen.setdefault(name, (val, where))
            if name == "SECRET_KEY":
                v = const(val)
                if isinstance(v, str):
                    short = " It is also under 50 characters." if len(v) < 50 else ""
                    add("LOW" if devfile else "HIGH", "secret-key", where,
                        "SECRET_KEY is hard-coded. Move it to an environment variable and rotate it." + short)
                elif isinstance(val, ast.Call) and len(val.args) > 1 and const(val.args[1]):
                    add("MEDIUM", "secret-key", where,
                        "SECRET_KEY has a literal fallback. A missing variable would silently use it.")
                elif isinstance(val, ast.Call) and any(k.arg == "default" and const(k.value) for k in val.keywords):
                    add("MEDIUM", "secret-key", where, "SECRET_KEY has a literal default.")
            elif name == "DEBUG" and const(val) is True and not devfile:
                add("HIGH", "debug", where, "DEBUG = True. Confirm production cannot load this.")
            elif name == "ALLOWED_HOSTS" and "*" in strings_in(val):
                add("MEDIUM", "allowed-hosts", where, "ALLOWED_HOSTS contains '*'.")
            elif name == "PASSWORD_HASHERS":
                hashers = strings_in(val)
                weak = [h.split(".")[-1] for h in hashers if any(w in h for w in WEAK_HASHERS)]
                if weak:
                    add("HIGH" if any(w in hashers[0] for w in WEAK_HASHERS) else "MEDIUM",
                        "password-hasher", where, "Weak hashers enabled: " + ", ".join(weak))
            elif name == "SIMPLE_JWT" and isinstance(val, ast.Dict):
                conf = {const(k): v for k, v in zip(val.keys, val.values) if k is not None}
                alg = const(conf.get("ALGORITHM"))
                if "ALGORITHM" in conf and alg is None:
                    not_checked.append(f"{where}: SIMPLE_JWT ALGORITHM is not a literal")
                elif alg and QV_ALG.match(alg):
                    add("MEDIUM", "jwt-algorithm", where,
                        f"JWTs signed with {alg}, which a quantum computer could break. "
                        "If only this app verifies them, move to HS256.")
                else:
                    add("INFO", "jwt-algorithm", where, f"JWT algorithm: {alg or 'HS256 (default)'}.")
                key = conf.get("SIGNING_KEY")
                if (not alg or alg.startswith("HS")) and (key is None or dotted(key).endswith("SECRET_KEY")):
                    add("LOW", "jwt-signing-key", where,
                        "JWT signing shares SECRET_KEY. Prefer a separate random SIGNING_KEY of 32+ bytes.")
            elif name == "SESSION_ENGINE" and "signed_cookies" in str(const(val)):
                add("LOW", "session-engine", where,
                    "Signed-cookie sessions: data is readable by the client and limited by cookie size.")


def check_python(tree, rel):
    for node in ast.walk(tree):
        where = f"{rel}:{getattr(node, 'lineno', 0)}"
        if isinstance(node, ast.Call):
            fn = dotted(node.func)
            kw = {k.arg: k.value for k in node.keywords}
            if fn.endswith("jwt.decode") or fn == "jwt.decode":
                if const(kw.get("verify")) is False or (
                        "options" in kw and isinstance(kw["options"], ast.Dict)
                        and any(const(k) == "verify_signature" and const(v) is False
                                for k, v in zip(kw["options"].keys, kw["options"].values))):
                    add("HIGH", "jwt-verify", where, "JWT decoded without signature verification.")
                if "algorithms" in kw and "none" in [s.lower() for s in strings_in(kw["algorithms"])]:
                    add("HIGH", "jwt-verify", where, "JWT decode allows the 'none' algorithm.")
            if re.match(r"(requests|httpx)\.", fn) and const(kw.get("verify")) is False:
                add("HIGH", "tls-verify", where, "Outbound TLS verification is disabled.")
            if fn in ("hashlib.md5", "hashlib.sha1"):
                add("LOW", "weak-hash", where, f"{fn} used. Fine for cache keys, not for security.")
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.AST):
            names = " ".join(dotted(t) for t in node.targets)
            if re.search(r"token|secret|otp|passw|api_?key|nonce", names, re.I) and any(
                    isinstance(c, ast.Call) and dotted(c.func).startswith("random.")
                    for c in ast.walk(node.value)):
                add("MEDIUM", "weak-random", where,
                    "Security value built with 'random'. Use the 'secrets' module.")
        mods = []
        if isinstance(node, ast.ImportFrom) and node.module:
            mods = [f"{node.module}.{a.name}" for a in node.names]
        elif isinstance(node, ast.Import):
            mods = [a.name for a in node.names]
        for m in mods:
            if re.search(r"asymmetric\.(rsa|ec|ed25519|ed448|x25519|x448|dh|dsa)\b|^(paramiko|rsa|ecdsa|nacl|Crypto\.PublicKey)\b", m):
                add("MEDIUM", "crypto-inventory", where,
                    f"Imports {m}: record what it protects and for how long (public-key use).")


# ---------------------------------------------------------------- everything else

def version_tuple(text):
    m = re.match(r"v?(\d+)(?:\.(\d+))?", text.strip())
    return (int(m[1]), int(m[2]) if m[2] else None) if m else None


def node_too_old(version):
    major, minor = version
    if major < 22:
        return True
    return minor is not None and ((major == 22 and minor < 20) or (major == 24 and minor < 5))


def check_dockerfile(text, rel):
    for i, line in enumerate(text.splitlines(), 1):
        m = re.match(r"\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", line, re.I)
        if not m:
            continue
        image, where = m.group(1), f"{rel}:{i}"
        name, _, tag = image.split("@")[0].rpartition("/")[2].partition(":")
        version = version_tuple(tag)
        if name == "node":
            if version and node_too_old(version):
                add("MEDIUM", "base-image", where, f"{image}: Node needs 22.20+ or 24.5+ for hybrid PQ TLS.")
        elif name == "golang":
            if version and version[1] is not None and version < (1, 24):
                add("MEDIUM", "base-image", where, f"{image}: Go needs 1.24+ for hybrid PQ TLS.")
        elif name in ("eclipse-temurin", "openjdk", "amazoncorretto"):
            if version and version[0] < 27:
                add("LOW", "base-image", where, f"{image}: the JDK enables hybrid PQ TLS from 27 (matters if Java terminates or opens TLS).")
        elif re.search(r"bullseye|buster|bookworm", tag):
            add("MEDIUM", "base-image", where,
                f"{image}: this Debian release ships OpenSSL older than 3.5, so no built-in ML-KEM. Move to trixie.")
        elif name in ("python", "nginx", "postgres", "php", "ruby", "httpd"):
            add("INFO", "base-image", where, f"{image}: confirm OpenSSL is 3.5+ inside the built image.")


def check_versions(text, rel):
    name = rel.rsplit("/", 1)[-1]
    if name == "go.mod":
        m = re.search(r"(?m)^go\s+(\S+)", text)
        v = version_tuple(m[1]) if m else None
        if v and (v[0], v[1] or 0) < (1, 24):
            add("MEDIUM", "tls-groups", rel, f"go.mod declares Go {m[1]}: hybrid PQ TLS is on by default from 1.24.")
    elif name in (".nvmrc", ".node-version"):
        v = version_tuple(text)
        if v and node_too_old(v):
            add("MEDIUM", "runtime", rel, "Pinned Node version predates hybrid PQ TLS (22.20+ or 24.5+).")


def check_requirements(text, rel):
    for i, line in enumerate(text.splitlines(), 1):
        line = line.split("#")[0].strip()
        if not line or line.startswith("-"):
            continue
        where = f"{rel}:{i}"
        if re.match(r"(psycopg2-binary|psycopg\[[^\]]*binary)", line, re.I):
            add("INFO", "bundled-openssl", where,
                "Binary psycopg bundles its own libpq/OpenSSL. Updating the base image does not update these.")
        if "==" not in line and "@" not in line:
            add("LOW", "unpinned", where, "Dependency is not pinned to an exact version.")


def check_library_versions(files):
    names = [rel.rsplit("/", 1)[-1] for rel, _ in files]
    for sev, where, msg in deps.evaluate(deps.find_entries(files)):
        add(sev, "library-version", where, msg)
    parsed = [n for n in names if any(match(n.lower()) for match, _ in deps.PARSERS)]
    unread = sorted({n for n in names if n in deps.READ_BUT_NOT_PARSED})
    if parsed:
        not_checked.append("Library versions are checked for a short list of libraries only (see references/dependencies.md)")
    if unread:
        not_checked.append(clean("Library versions not read from: " + ", ".join(unread)
                                 + " (only requirements*.txt, pyproject.toml, Pipfile, Pipfile.lock, poetry.lock, uv.lock, "
                                 "package.json and package-lock.json are read)"))
    if deps.tomllib is None and any(n.lower() in ("pyproject.toml", "pipfile", "poetry.lock", "uv.lock") for n in names):
        not_checked.append("This Python has no tomllib (3.11+): TOML files were read with a simplified parser")


def check_nginx(text, rel):
    for i, line in enumerate(text.splitlines(), 1):
        line = line.split("#")[0]
        where = f"{rel}:{i}"
        if "ssl_protocols" in line and re.search(r"TLSv1(\.1)?(?![\.\d])", line):
            add("MEDIUM", "tls-version", where, "TLS 1.0/1.1 enabled.")
        if "ssl_protocols" in line and "TLSv1.3" not in line:
            add("MEDIUM", "tls-version", where, "TLS 1.3 not enabled; post-quantum key exchange needs it.")
        if "ssl_ecdh_curve" in line and "MLKEM" not in line:
            add("MEDIUM", "tls-groups", where, "ssl_ecdh_curve excludes X25519MLKEM768.")


def check_lines(text, rel, stacks):
    name = rel.rsplit("/", 1)[-1].lower()
    suffix = Path(name).suffix
    envfile = name.startswith(".env")
    example = bool(re.search(r"example|sample|template", name))
    active = list(rules.BY_EXTENSION.get(suffix, []))
    schemas = [rx for pattern, rx in rules.SCHEMAS if re.search(pattern, rel)
               and not (suffix == ".py" and not ({"flask", "fastapi"} & set(stacks)))]
    for i, line in enumerate(text.splitlines(), 1):
        if len(line) > 2000:
            continue
        where = f"{rel}:{i}"
        for check, sev, rx, msg in active:
            if rx.search(line):
                add(sev, check, where, msg)
        if (envfile or suffix in rules.BY_EXTENSION) and not example and rules.PUBLIC_ENV.search(line):
            add("HIGH", "frontend-secret", where, "Secret-named public build variable: its value ships to every client.")
        for sev, rx, label in rules.SECRETS:
            if rx.search(line):
                if envfile:
                    add("INFO", "local-secret", where, f"{label} in an env file. Expected only if never committed.")
                else:
                    add(sev, "hardcoded-secret", where, f"Looks like a {label}. If real, remove and rotate it.")
        for m in rules.DB_URL.finditer(line):
            if rules.PLACEHOLDER.search(m[2]):
                continue
            local = m[3].lower() in rules.LOCAL_HOSTS
            add("INFO" if envfile else "LOW" if local else "HIGH",
                "local-secret" if envfile else "hardcoded-secret", where,
                f"{m[1]} URL with an embedded password" + (" (local or compose host)." if local else "."))
        for rx in schemas:
            m = rx.search(line)
            if not m or IGNORE_NAMES.search(m[1]):
                continue
            length = int(m[2]) if m[2] else 255
            if length >= 8000:
                continue
            if SIGNED_NAMES.search(m[1]):
                add("MEDIUM", "column-size", where, f"Column {m[1]} is limited to {length} characters: post-quantum values will not fit.")
            elif OPAQUE_NAMES.search(m[1]):
                add("LOW", "column-size", where, f"Column {m[1]} is limited to {length} characters. Fine for opaque tokens, not JWTs or keys.")


def check_files(files, stacks):
    """files: list of (relative path, text). Framework checks run only if that framework was detected."""
    seen, settings_found, jwt_pkg = {}, False, None
    django = "django" in stacks
    names = {rel for rel, _ in files}
    for rel, text in files:
        name = rel.rsplit("/", 1)[-1]
        low, suffix = name.lower(), Path(name.lower()).suffix
        if re.search(r"-----BEGIN (RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY( BLOCK)?-----\s*\n[A-Za-z0-9+/=\n\r:]", text):
            add("HIGH", "private-key", rel, "Private key material in the project tree.")
        if "\0" not in text and not low.endswith((".min.js", ".lock", "-lock.json", "-lock.yaml")):
            check_lines(text, rel, stacks)
        if suffix == ".py" and "migrations" not in rel.split("/"):
            try:
                tree = ast.parse(text)
                check_python(tree, rel)
                if django:
                    check_models(tree, rel)
                    if (("settings" in rel or re.search(r"(?m)^INSTALLED_APPS[ \t]*=", text))
                            and not re.search(r"pydantic_settings|\bBaseSettings\b", text)):
                        settings_found = True
                        check_settings(tree, rel, seen)
                        if "rest_framework_simplejwt" in text:
                            jwt_pkg = rel
                        for m in re.finditer(r"""sslmode['"]?\s*[:=]\s*['"]?([a-z-]+)""", text):
                            mode, line = m.group(1), text[:m.start()].count("\n") + 1
                            if mode in ("disable", "allow", "prefer"):
                                add("MEDIUM", "db-tls", f"{rel}:{line}", f"Postgres sslmode={mode} permits unencrypted connections.")
                            elif mode in ("require", "verify-ca"):
                                add("LOW", "db-tls", f"{rel}:{line}", f"sslmode={mode} does not check the hostname; verify-full does.")
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                not_checked.append(clean(f"{rel}: could not parse (syntax newer than this Python?)"))
        elif low.startswith("dockerfile") or low.endswith(".dockerfile"):
            check_dockerfile(text, rel)
        elif re.match(r"requirements.*\.txt$", low):
            check_requirements(text, rel)
        elif suffix == ".conf" or "nginx" in low:
            check_nginx(text, rel)
        check_versions(text, rel)
        if low == "package.json":
            folder = rel[: -len(name)]
            locks = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb", "npm-shrinkwrap.json")
            if not any(folder + f in names or (ROOT / folder / f).exists() for f in locks):
                add("LOW", "lockfile", rel, "No JavaScript lock file beside package.json (workspace roots may hold it).")

    if jwt_pkg and "SIMPLE_JWT" not in seen:
        add("LOW", "jwt-signing-key", jwt_pkg,
            "simplejwt with no SIMPLE_JWT block: defaults to HS256 signed with SECRET_KEY.")
    if not django:
        return
    if not settings_found:
        not_checked.append("Django detected but no settings module found: settings checks did not run")
        return
    for name, why in (("SESSION_COOKIE_SECURE", "session cookie may travel over HTTP"),
                      ("CSRF_COOKIE_SECURE", "CSRF cookie may travel over HTTP"),
                      ("SECURE_HSTS_SECONDS", "no HSTS from Django"),
                      ("SECURE_SSL_REDIRECT", "no HTTPS redirect from Django")):
        if name not in seen:
            add("LOW", "transport", "settings", f"{name} not set: {why} (your proxy may already cover this).")
        elif const(seen[name][0]) in (False, 0):
            add("LOW", "transport", seen[name][1], f"{name} is off: {why}.")


MAX_HISTORY_COMMITS = 5000
MAX_HISTORY_BYTES = 200_000_000
MAX_HISTORY_SECONDS = 180
MAX_HEAD_FILE_BYTES = 2_000_000
EXAMPLE_NAME = re.compile(r"example|sample|template", re.I)
KEY_FILES = re.compile(r"(^|/)(id_(rsa|dsa|ecdsa|ed25519)|[^/]+\.(p12|pfx|jks|keystore))$", re.I)
PRIVATE_KEY = re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY")
# A secret-like name assigned a long quoted literal. Only reported when the value also looks random.
GENERIC_SECRET = re.compile(
    r"""(?i)(?:secret|token|passw(?:or)?d|passwd|pwd|api[_-]?key|private[_-]?key|auth[_-]?key|access[_-]?key)"""
    r"""[\w-]*["']?\s*[:=]\s*["']([^"'\s]{20,})["']""")
NOT_A_SECRET_VALUE = re.compile(r"\$\{|\{\{|<|%\(|%s|os\.environ|process\.env|getenv|://[^@]*$|^[./~]|\.(com|org|net|io)\b", re.I)


def entropy(value):
    """Shannon entropy in bits per character."""
    counts = {c: value.count(c) for c in set(value)}
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values())


def looks_random(value):
    return (len(value) >= 20 and entropy(value) >= 3.5 and any(c.isdigit() for c in value)
            and any(c.isalpha() for c in value) and not NOT_A_SECRET_VALUE.search(value)
            and not rules.PLACEHOLDER.search(value))


def history_line_hits(text):
    """Yield (check, kind) for each secret-like thing on one line. Values are never returned."""
    if PRIVATE_KEY.search(text):
        yield "history-secret", "private key"
    for _sev, rx, label in rules.SECRETS:
        if rx.search(text):
            yield "history-secret", label
    for m in rules.DB_URL.finditer(text):
        if not rules.PLACEHOLDER.search(m[2]) and m[3].lower() not in rules.LOCAL_HOSTS:
            yield "history-secret", f"{m[1]} URL with an embedded password"
    m = GENERIC_SECRET.search(text)
    if m and looks_random(m[1]):
        yield "history-generic", "long random-looking value assigned to a secret-like name"


def still_in_checkout(git, check, kind, where):
    """True if the same kind of thing is in the current checkout; None if that cannot be told."""
    if subprocess.run(git + ["rev-parse", "--verify", "-q", "HEAD"], capture_output=True).returncode:
        return None
    if check in ("history-env", "history-keyfile"):
        return subprocess.run(git + ["cat-file", "-e", f"HEAD:{where}"], capture_output=True).returncode == 0
    r = subprocess.run(git + ["show", f"HEAD:{where}"], capture_output=True)
    if r.returncode:
        return False  # the file is gone
    if len(r.stdout) > MAX_HEAD_FILE_BYTES:
        return None
    for line in r.stdout.decode("utf-8", errors="replace").splitlines():
        if len(line) <= 2000 and any(k == kind for _c, k in history_line_hits(line)):
            return True
    return False


def check_history(root, patterns):
    # Scan lines ever added in any commit. Only added lines are read. Matched values are never
    # stored or printed: a finding keeps a file, a kind of secret and the commits it appeared in.
    if not shutil.which("git"):
        not_checked.append("git not installed: history scan skipped")
        return
    git = ["git", "-c", "core.fsmonitor=false", "-c", "core.quotepath=off", "-C", str(root)]
    shallow = subprocess.run(git + ["rev-parse", "--is-shallow-repository"], capture_output=True, text=True)
    if shallow.returncode:
        not_checked.append("Not a git repository (or git refused it): history scan skipped")
        return
    if shallow.stdout.strip() == "true":
        not_checked.append("This is a shallow clone: older history is missing from the history scan")
    cmd = git + ["log", "--all", "-p", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames",
                 f"--max-count={MAX_HISTORY_COMMITS}", "--format=%x01%h"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
    hits = {}  # (check, kind, path) -> {"count", "newest", "oldest"}; git log lists newest first
    commit, path, in_header, ignore = "", "", False, True
    commits = size = 0
    started, stopped = time.monotonic(), ""

    def record(check, kind, where):
        entry = hits.setdefault((check, kind, where), {"count": 0, "newest": commit, "oldest": commit})
        if entry["oldest"] != commit or entry["count"] == 0:
            entry["count"] += 1
            entry["oldest"] = commit

    for raw in proc.stdout:
        size += len(raw)
        if size > MAX_HISTORY_BYTES:
            stopped = f"stopped after {MAX_HISTORY_BYTES // 1_000_000} MB of history"
        elif time.monotonic() - started > MAX_HISTORY_SECONDS:
            stopped = f"stopped after {MAX_HISTORY_SECONDS} seconds"
        if stopped:
            proc.kill()
            break
        line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
        if line.startswith("\x01"):
            commit, commits = line[1:], commits + 1
            continue
        if line.startswith("diff --git "):
            in_header, path, ignore = True, "", True
            continue
        if in_header:
            if line.startswith("+++ "):
                target = line[4:].split("\t")[0]
                path = target[2:] if target.startswith("b/") else ""
                parts = path.split("/")
                ignore = (not path or is_excluded(path, patterns) or any(d in SKIP_DIRS for d in parts[:-1]))
                if not ignore:
                    name = parts[-1]
                    if name.lower().startswith(".env") and not EXAMPLE_NAME.search(name):
                        record("history-env", "environment file", path)
                    elif KEY_FILES.search(path):
                        record("history-keyfile", "private key file", path)
            elif line.startswith("@@"):
                in_header = False
            continue
        if ignore or not line.startswith("+") or len(line) > 2000 or EXAMPLE_NAME.search(path.rsplit("/", 1)[-1]):
            continue
        for check, kind in history_line_hits(line[1:]):
            record(check, kind, path)
    proc.stdout.close()
    proc.wait()
    if proc.returncode not in (0, None) and not stopped:
        not_checked.append("git log failed: history scan incomplete")
    for (check, kind, where), e in hits.items():
        span = (f"commit {e['newest']}" if e["count"] == 1
                else f"{e['count']} commits, newest {e['newest']}, oldest {e['oldest']}")
        present = still_in_checkout(git, check, kind, where)
        now = {True: " Still in the current files.", False: " No longer in the current files.", None: ""}[present]
        if check == "history-secret":
            msg = f"Looks like a {kind}, added in {span}.{now} It stays in history after removal: if this repository was ever pushed or shared, rotate it."
        elif check == "history-generic":
            msg = f"A {kind}, added in {span}.{now} Pattern-based guess with some false alarms: check it, and rotate it if it is real and the repository was ever shared."
        else:
            msg = f"A {kind} was committed in {span}.{now} It stays in history after removal: check it for secrets and rotate them."
        add("MEDIUM" if check == "history-generic" else "HIGH", check, where, msg)
    if commits >= MAX_HISTORY_COMMITS:
        not_checked.append(f"History scan covered only the newest {MAX_HISTORY_COMMITS} commits")
    if stopped:
        not_checked.append(f"History scan {stopped}: results are partial")
    not_checked.append("History scan uses fixed secret patterns plus one entropy-based guess, and cannot tell whether a "
                       "secret was rotated (use gitleaks or trufflehog for a thorough scan)")


def check_git(root, patterns, history=False):
    if not shutil.which("git"):
        not_checked.append("git not installed: committed .env check skipped")
        return
    r = subprocess.run(["git", "-c", "core.fsmonitor=false", "-C", str(root), "ls-files", "-z"],
                       capture_output=True, text=True, errors="replace")
    if r.returncode:
        not_checked.append("Not a git repository (or git refused it): committed .env check skipped")
        return
    for f in filter(None, r.stdout.split("\0")):
        n = f.rsplit("/", 1)[-1]
        if n.startswith(".env") and not re.search(r"example|sample|template", n) and not is_excluded(f, patterns):
            add("HIGH", "committed-env", f, "Environment file is tracked by git. Check it for secrets, remove it and rotate them.")
    if not history:
        not_checked.append("Git history was not scanned for old secrets (use --history, or gitleaks or trufflehog)")


# ---------------------------------------------------------------- optional live checks

def run(cmd, **kw):
    # Resolve the program first: on Windows "npm" is npm.cmd, which subprocess cannot find by bare name.
    exe = shutil.which(cmd[0])
    if exe:
        cmd = [exe, *cmd[1:]]
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=kw.pop("timeout", 60),
                              stdin=subprocess.DEVNULL, **kw)
    except (OSError, subprocess.TimeoutExpired) as e:
        return subprocess.CompletedProcess(cmd, 1, "", str(e))


def check_host(host):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*(:\d{1,5})?", host):
        not_checked.append(f"Invalid host: {host!r}")
        return
    name, _, port = host.partition(":")
    target = f"{name}:{port or 443}"
    if not shutil.which("openssl"):
        not_checked.append("openssl not installed: TLS probe skipped")
        return
    version = run(["openssl", "version"]).stdout
    m = re.match(r"OpenSSL (\d+)\.(\d+)", version)
    if not m or (int(m[1]), int(m[2])) < (3, 5):
        not_checked.append(f"TLS probe of {host} needs OpenSSL 3.5+ locally (found: {version.strip()})")
        return
    base = ["openssl", "s_client", "-connect", target, "-servername", name]
    plain = run(base, timeout=20)
    if "BEGIN CERTIFICATE" not in plain.stdout:
        not_checked.append(f"Could not connect to {target}: TLS not tested")
        return
    pq = run(base + ["-tls1_3", "-groups", "X25519MLKEM768"], timeout=20)
    if re.search(r"Negotiated TLS1\.3 group:\s*X25519MLKEM768", pq.stdout):
        add("INFO", "pq-tls", host, "Accepts hybrid post-quantum key exchange (X25519MLKEM768).")
    else:
        add("MEDIUM", "pq-tls", host,
            "Did not negotiate X25519MLKEM768: traffic recorded now could be decrypted later.")
    cert = subprocess.run(
        ["openssl", "x509", "-noout", "-text"], input=plain.stdout, capture_output=True, text=True)
    sig = re.search(r"Signature Algorithm:\s*(\S+)", cert.stdout)
    if sig:
        add("INFO", "certificate", host, f"Certificate signed with {sig[1]}. Record it in your inventory.")


DB_SQL = r"""
SELECT 'setting', name, setting FROM pg_settings
 WHERE name IN ('server_version','ssl','ssl_groups','ssl_min_protocol_version','password_encryption');
SELECT 'conn', coalesce(ssl::text,''), coalesce(version,'') FROM pg_stat_ssl WHERE pid = pg_backend_pid();
SELECT 'column', table_schema||'.'||table_name||'.'||column_name, character_maximum_length::text
  FROM information_schema.columns
 WHERE data_type IN ('character varying','character')
   AND character_maximum_length < 8000
   AND table_schema NOT IN ('pg_catalog','information_schema')
   AND column_name ~* '(token|jwt|signature|public_?key|api_?key|secret|certificate|session_data)'
   AND column_name !~* '(_at|_id|_type|_hash|_digest|_prefix)$';
"""


def check_db():
    if not shutil.which("psql"):
        not_checked.append("psql not installed: database checks skipped")
        return
    env = dict(os.environ, PGOPTIONS="-c default_transaction_read_only=on", PGCONNECT_TIMEOUT="10")
    cmd = ["psql", "-X", "-w", "-q", "-A", "-t", "-F", "\t", "-v", "ON_ERROR_STOP=1"]
    for query in filter(str.strip, DB_SQL.split(";")):
        cmd += ["-c", query]
    r = run(cmd, env=env)
    if r.returncode:
        not_checked.append("psql failed (set PGHOST, PGUSER, PGDATABASE, PGPASSWORD): " + r.stderr.strip()[:200])
        return
    for line in r.stdout.splitlines():
        kind, a, b = (line.split("\t") + ["", ""])[:3]
        if kind == "setting":
            if a == "password_encryption" and b == "md5":
                add("MEDIUM", "db-auth", "postgres", "password_encryption=md5. Use scram-sha-256.")
            elif a == "ssl" and b == "off":
                add("MEDIUM", "db-tls", "postgres", "Server TLS is off (acceptable only on a trusted private link).")
            elif a == "ssl_groups" and "MLKEM" not in b:
                add("MEDIUM", "db-tls", "postgres", f"ssl_groups={b} has no post-quantum group.")
            else:
                add("INFO", "db-setting", "postgres", f"{a}={b}")
        elif kind == "conn" and a in ("f", "false"):
            add("MEDIUM", "db-tls", "postgres", "This connection is not encrypted.")
        elif kind == "column":
            add("MEDIUM", "column-size", a, f"Database column limited to {b} characters. Check what it stores.")


OTHER_AUDITS = {"php": "composer audit", "ruby": "bundle-audit check", "go": "govulncheck ./...",
                "rust": "cargo audit", "dotnet": "dotnet list package --vulnerable",
                "java": "your build tool's dependency-check plugin"}


def check_deps(root, files, stacks):
    rels = [rel for rel, _ in files]
    reqs = [r for r in rels if re.match(r"requirements.*\.txt$", r.rsplit("/", 1)[-1])]
    locks = [r for r in rels if r.rsplit("/", 1)[-1] == "package-lock.json"]
    # Lock files over the size limit are not in the file list, so look beside each package.json too.
    for r in rels:
        if r.rsplit("/", 1)[-1] == "package.json":
            lock = r[: -len("package.json")] + "package-lock.json"
            if (root / lock).is_file() and lock not in locks:
                locks.append(lock)
    if "python" in stacks:
        if reqs and shutil.which("pip-audit"):
            for rel in reqs:
                r = run(["pip-audit", "-r", str(root / rel)], timeout=600)
                if r.returncode == 0:
                    continue
                if re.search(r"Found \d+ known vulnerabilit", r.stdout + r.stderr):
                    add("MEDIUM", "pip-audit", rel, "pip-audit found known vulnerabilities. Run it directly for details.")
                else:
                    not_checked.append(clean(f"pip-audit did not complete for {rel}: {(r.stderr or r.stdout).strip()[:150]}"))
        else:
            not_checked.append("Python audit skipped (needs requirements*.txt and pip-audit)")
    if "javascript" in stacks:
        if locks and shutil.which("npm"):
            for rel in locks:
                r = run(["npm", "audit", "--omit=dev", "--audit-level=high"], cwd=(root / rel).parent, timeout=600)
                if r.returncode == 0:
                    continue
                if re.search(r"# npm audit report|\d+ [\w ]*vulnerabilit", r.stdout):
                    add("MEDIUM", "npm-audit", rel, "npm audit found high-severity issues. Run it directly for details.")
                else:
                    not_checked.append(clean(f"npm audit did not complete for {rel}: {(r.stderr or r.stdout).strip()[:150]}"))
        else:
            not_checked.append("npm audit skipped (needs package-lock.json and npm); use your package manager's audit")
    for stack, command in OTHER_AUDITS.items():
        if stack in stacks:
            not_checked.append(f"{STACKS[stack][0]} dependencies not audited by this script: run {command}")


# ---------------------------------------------------------------- report

def stack_lines(stacks):
    if not stacks:
        return ["- No recognised stack: only generic checks (secrets, keys, env files) apply."]
    return [f"- {STACKS[s][0]}: {STACKS[s][1]} coverage (seen in {clean(stacks[s])})"
            for s in STACKS if s in stacks]


def references(stacks):
    return sorted({"general", "dependencies"} | {STACKS[s][2] for s in stacks})


def render(stacks):
    findings.sort(key=lambda f: (SEVERITIES.index(f["severity"]), f["check"], f["where"]))
    out = ["# Post-quantum and security check", "", "## Detected stack"] + stack_lines(stacks)
    out += ["", ", ".join(f"{s}: {sum(f['severity'] == s for f in findings)}" for s in SEVERITIES)]
    for s in SEVERITIES:
        group = [f for f in findings if f["severity"] == s]
        if group:
            out += ["", f"## {s}"]
            out += [f"- [{f['check']}] `{f['where']}` {f['message']}" for f in group]
    out += ["", "## Not checked (do not read as passed)"]
    out += [f"- {n}" for n in not_checked]
    out += ["", "## Manual checks for this stack"] + [f"- [ ] {m}" for m in manual_checks(stacks)]
    out += ["", "Guidance: " + ", ".join(f"references/{r}.md" for r in references(stacks))]
    return "\n".join(out) + "\n"


def main():
    global ROOT
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--detect-only", action="store_true", help="show the detected stack and stop")
    ap.add_argument("--stack", action="append", default=[], choices=sorted(STACKS), metavar="ID",
                    help="treat a technology as present if detection misses it (repeatable)")
    ap.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                    help="skip matching relative paths or folders (repeatable)")
    ap.add_argument("--host", action="append", default=[], help="live TLS probe of a host you control")
    ap.add_argument("--db", action="store_true", help="read-only Postgres catalogue queries via psql and PG* variables")
    ap.add_argument("--deps", action="store_true", help="run pip-audit and npm audit (network; trusted projects only)")
    ap.add_argument("--history", action="store_true",
                    help="also scan lines added in every commit for the same secrets (offline, read-only)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--report", help="also write the output to this file")
    ap.add_argument("--fail-on", choices=["high", "medium", "low", "none"], default="high")
    a = ap.parse_args()
    root = ROOT = Path(a.path).resolve()
    if not root.is_dir():
        ap.error(f"not a directory: {root}")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")  # Windows consoles with limited code pages

    files = [(rel, read(p)) for rel, p in walk(root, a.exclude)]
    stacks = detect(files)
    for s in a.stack:
        stacks.setdefault(s, "--stack option")

    if a.detect_only:
        if a.json:
            print(json.dumps({"stacks": {k: clean(v) for k, v in stacks.items()}}, indent=2))
        else:
            print("\n".join(["Detected stack:"] + stack_lines(stacks)))
        return 0

    check_files(files, stacks)
    check_library_versions(files)
    check_git(root, a.exclude, a.history)
    if a.history:
        check_history(root, a.exclude)
    if excluded:
        not_checked.append(f"{len(excluded)} file(s) skipped by --exclude")
    not_checked.append("Folders skipped by default: " + ", ".join(sorted(SKIP_DIRS)))
    for h in a.host:
        check_host(h)
    if not a.host:
        not_checked.append("Live TLS not probed (use --host)")
    if a.db:
        check_db()
    elif "postgres" in stacks:
        not_checked.append("Live database not queried (use --db)")
    if a.deps:
        check_deps(root, files, stacks)
    else:
        not_checked.append("Dependency vulnerabilities not audited (use --deps)")
    if "python" in stacks:
        not_checked.append(f"Production OpenSSL unknown; this machine's Python uses {ssl.OPENSSL_VERSION}")
    if (datetime.date.today() - FACTS_DATE).days > 90:
        not_checked.append(f"Version and library advice dates from {FACTS_DATE}: re-verify it or update this tool")

    text = render(stacks)
    if a.json:
        text = json.dumps({"stacks": {k: clean(v) for k, v in stacks.items()}, "findings": findings, "not_checked": not_checked,
                           "manual_checks": manual_checks(stacks), "references": references(stacks)},
                          indent=2) + "\n"
    sys.stdout.write(text)
    if a.report:
        Path(a.report).write_text(text, encoding="utf-8")
    if a.fail_on != "none":
        limit = SEVERITIES.index(a.fail_on.upper())
        if any(SEVERITIES.index(f["severity"]) <= limit for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
