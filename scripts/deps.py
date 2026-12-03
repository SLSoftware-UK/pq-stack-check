"""Read dependency manifests and lock files, and compare library versions with post-quantum thresholds.

Standard library only. Nothing here runs project code or touches the network.
The thresholds live in LIBRARIES; every one is explained and sourced in references/dependencies.md.
"""
import json
import re

try:  # Python 3.11+
    import tomllib
except ImportError:  # pragma: no cover - exercised through parse_toml_subset in the tests
    tomllib = None

# Lock files can be much bigger than ordinary source files.
LOCK_NAMES = {"package-lock.json", "poetry.lock", "uv.lock", "pipfile.lock"}
MAX_LOCK_BYTES = 25_000_000

# ---------------------------------------------------------------- thresholds
# (ecosystem, name) -> tiers in ascending order of version. A version below a tier's "below"
# value gets that tier's finding; only the first (lowest) tier it falls under is reported.
# "none" entries apply to every version: no release has the capability yet.
LIBRARIES = {
    ("pypi", "psycopg2-binary"): [
        ("2.9.11", "MEDIUM", "the bundled OpenSSL is 1.1.1, which is end of life and has no post-quantum TLS"),
    ],
    ("pypi", "psycopg-binary"): [
        ("3.2.8", "MEDIUM", "the bundled OpenSSL (Linux wheel) is older than 3.5, so hybrid post-quantum TLS is not available from it"),
    ],
    ("pypi", "cryptography"): [
        ("45.0.1", "MEDIUM", "the bundled OpenSSL is older than 3.5, so hybrid post-quantum TLS groups are not available from it"),
        ("48.0.0", "INFO", "ML-KEM and ML-DSA are not exposed by the wheels (added in 48.0.0)"),
    ],
    ("pypi", "asyncssh"): [
        ("2.18.0", "LOW", "there is no ML-KEM post-quantum SSH key exchange (added in 2.18.0)"),
    ],
    ("pypi", "paramiko"): [
        ("5.1.0", "LOW", "there is no mlkem768x25519 post-quantum SSH key exchange (added in 5.1.0)"),
    ],
    ("npm", "jose"): [
        ("6.1.0", "LOW", "there are no ML-DSA algorithm identifiers (added in 6.1.0)"),
    ],
}
NO_RELEASE_YET = {
    ("pypi", "pyjwt"): "No released PyJWT version supports post-quantum signature algorithms (checked to 2.15.1). "
                       "Keep it behind a wrapper so it can be swapped when one does.",
}


# ---------------------------------------------------------------- versions

def normalise(name):
    """PEP 503 name normalisation for Python packages (also fine for npm names)."""
    return re.sub(r"[-_.]+", "-", name).lower()


def vkey(text):
    """Sort key for a version string, or None if it has no leading number.

    Pre-releases (1.2.0rc1, 1.2.0-beta) sort just below the release.
    """
    m = re.match(r"v?(\d+(?:\.\d+)*)(.*)", text.strip())
    if not m:
        return None
    nums = [int(x) for x in m[1].split(".")]
    nums += [0] * (6 - len(nums))
    pre = bool(re.match(r"[-.]?(a|b|c|rc|alpha|beta|pre|dev)", m[2], re.I))
    return tuple(nums[:6]) + (0 if pre else 1,)


def below(version, minimum):
    a, b = vkey(version), vkey(minimum)
    return bool(a and b and a < b)


# ---------------------------------------------------------------- specifiers

def python_spec(spec):
    """Reduce a requirement specifier to ("exact", v), ("lower", v) or ("any", None)."""
    spec = spec.split(";")[0].strip()
    lower = None
    for part in (p.strip() for p in spec.split(",") if p.strip()):
        m = re.match(r"(===|==|~=|>=|>|<=|<|!=)\s*v?([0-9][A-Za-z0-9.+!*_-]*)", part)
        if not m:
            continue
        op, v = m[1], m[2]
        if op in ("==", "===") and "*" not in v:
            return "exact", v
        if op in ("==", "~=", ">=", ">"):
            v = v.replace(".*", ".0")
            if lower is None or (vkey(v) and vkey(lower) and vkey(v) > vkey(lower)):
                lower = v
    return ("lower", lower) if lower else ("any", None)


def npm_spec(spec):
    spec = spec.strip()
    if not spec or spec in ("*", "latest", "next") or re.match(r"(git|http|file|link|npm|workspace|github)", spec):
        return "any", None
    alternatives = [a.strip() for a in spec.split("||")]
    lows = []
    for alt in alternatives:
        m = re.match(r"^(?P<op>[\^~]|>=|>|=)?\s*v?(?P<v>\d+(?:\.(?:\d+|x|\*)){0,2})(?P<rest>.*)$", alt, re.I)
        if not m:
            return "any", None
        v = re.sub(r"\.(x|\*)", ".0", m["v"], flags=re.I)
        if not m["op"] and re.fullmatch(r"\d+\.\d+\.\d+", m["v"]) and not m["rest"].strip():
            if len(alternatives) == 1:
                return "exact", v
        lows.append(v)
    lows = [v for v in lows if vkey(v)]
    return ("lower", min(lows, key=vkey)) if lows else ("any", None)


# ---------------------------------------------------------------- TOML

def _strip_comment(line):
    out, quote, i = [], None, 0
    while i < len(line):
        c = line[i]
        if quote:
            out.append(c)
            if c == "\\" and quote == '"' and i + 1 < len(line):
                out.append(line[i + 1])
                i += 1
            elif c == quote:
                quote = None
        elif c in "\"'":
            quote = c
            out.append(c)
        elif c == "#":
            break
        else:
            out.append(c)
        i += 1
    return "".join(out)


def _value(tok):
    tok = tok.strip()
    if tok[:1] == '"' and tok[-1:] == '"' and len(tok) >= 2:
        return bytes(tok[1:-1], "utf-8").decode("unicode_escape") if "\\" in tok else tok[1:-1]
    if tok[:1] == "'" and tok[-1:] == "'" and len(tok) >= 2:
        return tok[1:-1]
    if tok[:1] == "[" and tok[-1:] == "]":
        return [_value(x) for x in _split_top(tok[1:-1])]
    if tok[:1] == "{" and tok[-1:] == "}":
        out = {}
        for item in _split_top(tok[1:-1]):
            k, _, v = item.partition("=")
            if k.strip():
                out[k.strip().strip("\"'")] = _value(v)
        return out
    return tok


def _split_top(text):
    parts, depth, quote, cur, i = [], 0, None, [], 0
    while i < len(text):
        c = text[i]
        if quote:
            cur.append(c)
            if c == "\\" and quote == '"' and i + 1 < len(text):
                cur.append(text[i + 1])
                i += 1
            elif c == quote:
                quote = None
        elif c in "\"'":
            quote = c
            cur.append(c)
        elif c in "[{":
            depth += 1
            cur.append(c)
        elif c in "]}":
            depth -= 1
            cur.append(c)
        elif c == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    if "".join(cur).strip():
        parts.append("".join(cur))
    return [p for p in (x.strip() for x in parts) if p]


def _depth(text):
    """How many brackets or braces are still open, ignoring any inside quoted strings."""
    depth, quote, i = 0, None, 0
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\" and quote == '"':
                i += 1
            elif c == quote:
                quote = None
        elif c in "\"'":
            quote = c
        elif c in "[{":
            depth += 1
        elif c in "]}":
            depth -= 1
        i += 1
    return depth


def _table_keys(header):
    return [k.strip().strip("\"'") for k in re.split(r"\.(?=(?:[^\"']*[\"'][^\"']*[\"'])*[^\"']*$)", header)]


def _descend(root, keys):
    """Walk to a (possibly new) table. When a key holds an array of tables, use its last element."""
    node = root
    for k in keys:
        nxt = node.setdefault(k, {})
        node = nxt[-1] if isinstance(nxt, list) and nxt else nxt
    return node


def parse_toml_subset(text):
    """A small TOML reader for manifests on Python before 3.11: tables, arrays of tables,
    strings, arrays (also over several lines) and inline tables. It is not a full TOML parser."""
    root, current = {}, None
    current = root
    pending_key, pending = None, []
    for raw in text.splitlines():
        line = _strip_comment(raw).strip()
        if pending_key is not None:
            pending.append(line)
            joined = " ".join(pending)
            if _depth(joined) <= 0:
                current[pending_key] = _value(joined)
                pending_key, pending = None, []
            continue
        if not line:
            continue
        m = re.match(r"^\[\[\s*([^\]]+?)\s*\]\]$", line)
        if m:
            keys = _table_keys(m[1])
            node = _descend(root, keys[:-1])
            node.setdefault(keys[-1], []).append({})
            current = node[keys[-1]][-1]
            continue
        m = re.match(r"^\[\s*([^\]]+?)\s*\]$", line)
        if m:
            current = _descend(root, _table_keys(m[1]))
            continue
        k, eq, v = line.partition("=")
        if not eq:
            continue
        k, v = k.strip().strip("\"'"), v.strip()
        if _depth(v) > 0:
            pending_key, pending = k, [v]
        else:
            current[k] = _value(v)
    return root


def load_toml(text):
    if tomllib is not None:
        try:
            return tomllib.loads(text), True
        except Exception:
            pass
    try:
        return parse_toml_subset(text), tomllib is not None
    except Exception:
        return {}, False


# ---------------------------------------------------------------- manifests
# Each parser returns [(ecosystem, name, kind, version, line)] where kind is
# "locked" (installed version from a lock file), "exact", "lower" or "any".

def _py_requirement(req):
    """'psycopg[binary]>=3.1; python_version>"3"' -> list of (name, spec)."""
    req = req.split(";")[0].strip()
    m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$", req)
    if not m or m[3].startswith("@"):
        return []
    name, extras, rest = normalise(m[1]), m[2] or "", m[3].strip().strip("()")
    out = [(name, rest)]
    if name == "psycopg" and re.search(r"\bbinary\b", extras):
        out.append(("psycopg-binary", rest))  # psycopg[binary] installs psycopg-binary at the same version
    return out


def parse_requirements(text):
    found = []
    for i, line in enumerate(text.splitlines(), 1):
        line = line.split(" #")[0].strip() if " #" in line else line.strip()
        if not line or line.startswith(("#", "-", "http", "git+", ".", "/")):
            continue
        line = re.sub(r"\s--hash=\S+", "", line).rstrip("\\ ").strip()
        for name, spec in _py_requirement(line):
            kind, v = python_spec(spec)
            found.append(("pypi", name, kind, v, i))
    return found


def _poetry_spec(value):
    spec = value.get("version", "") if isinstance(value, dict) else value
    if not isinstance(spec, str):
        return "any", None
    spec = spec.strip()
    m = re.match(r"^[\^~]\s*v?(\d+(?:\.\d+)*)", spec)
    if m:
        return "lower", m[1]
    return python_spec(spec) if re.match(r"^[=<>!~]", spec) else (("exact", spec) if re.fullmatch(r"\d+(\.\d+)*", spec) else ("any", None))


def parse_pyproject(text):
    data, _ = load_toml(text)
    found, reqs = [], []
    project = data.get("project", {}) if isinstance(data.get("project"), dict) else {}
    reqs += [r for r in project.get("dependencies", []) if isinstance(r, str)]
    for group in (project.get("optional-dependencies") or {}).values():
        reqs += [r for r in group if isinstance(r, str)]
    for group in (data.get("dependency-groups") or {}).values():
        reqs += [r for r in group if isinstance(r, str)]
    for r in reqs:
        for name, spec in _py_requirement(r):
            kind, v = python_spec(spec)
            found.append(("pypi", name, kind, v, 0))
    poetry = (data.get("tool") or {}).get("poetry") or {}
    tables = [poetry.get("dependencies"), poetry.get("dev-dependencies")]
    tables += [g.get("dependencies") for g in (poetry.get("group") or {}).values() if isinstance(g, dict)]
    for table in tables:
        for name, value in (table or {}).items():
            kind, v = _poetry_spec(value)
            found.append(("pypi", normalise(name), kind, v, 0))
    return found


def parse_pipfile(text):
    data, _ = load_toml(text)
    found = []
    for section in ("packages", "dev-packages"):
        for name, value in (data.get(section) or {}).items():
            spec = value.get("version", "*") if isinstance(value, dict) else value
            kind, v = python_spec(spec) if isinstance(spec, str) and spec.strip() not in ("", "*") else ("any", None)
            found.append(("pypi", normalise(name), kind, v, 0))
    return found


def parse_pipfile_lock(text):
    try:
        data = json.loads(text)
    except ValueError:
        return []
    found = []
    if not isinstance(data, dict):
        return found
    for section in ("default", "develop"):
        for name, value in (data.get(section) or {}).items():
            v = value.get("version", "") if isinstance(value, dict) else ""
            if isinstance(v, str) and v.startswith("=="):
                found.append(("pypi", normalise(name), "locked", v[2:], 0))
    return found


def parse_toml_lock(text):
    """poetry.lock and uv.lock: [[package]] blocks with name and version."""
    data, _ = load_toml(text)
    return [("pypi", normalise(p["name"]), "locked", p["version"], 0)
            for p in data.get("package", []) if isinstance(p, dict) and isinstance(p.get("name"), str)
            and isinstance(p.get("version"), str)]


def parse_package_json(text):
    try:
        data = json.loads(text)
    except ValueError:
        return []
    found = []
    if not isinstance(data, dict):
        return found
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        deps = data.get(section)
        for name, spec in (deps.items() if isinstance(deps, dict) else []):
            if isinstance(spec, str):
                kind, v = npm_spec(spec)
                found.append(("npm", name.lower(), kind, v, 0))
    return found


def parse_package_lock(text):
    try:
        data = json.loads(text)
    except ValueError:
        return []
    found = []
    if not isinstance(data, dict):
        return found
    for path, info in (data.get("packages") or {}).items():
        if path and isinstance(info, dict) and isinstance(info.get("version"), str):
            found.append(("npm", path.rsplit("node_modules/", 1)[-1].lower(), "locked", info["version"], 0))

    def walk(deps):
        for name, info in (deps or {}).items():
            if isinstance(info, dict):
                if isinstance(info.get("version"), str):
                    found.append(("npm", name.lower(), "locked", info["version"], 0))
                walk(info.get("dependencies"))
    walk(data.get("dependencies"))
    return found


PARSERS = [
    (lambda n: re.match(r"requirements.*\.txt$", n), parse_requirements),
    (lambda n: n == "pyproject.toml", parse_pyproject),
    (lambda n: n == "pipfile", parse_pipfile),
    (lambda n: n == "pipfile.lock", parse_pipfile_lock),
    (lambda n: n in ("poetry.lock", "uv.lock"), parse_toml_lock),
    (lambda n: n == "package.json", parse_package_json),
    (lambda n: n == "package-lock.json", parse_package_lock),
]
READ_BUT_NOT_PARSED = ("yarn.lock", "pnpm-lock.yaml", "bun.lock", "Cargo.lock", "pom.xml", "build.gradle", "composer.lock", "Gemfile.lock")


# ---------------------------------------------------------------- evaluation

RANK = {"locked": 3, "exact": 2, "lower": 1, "any": 0}


def evaluate(entries):
    """entries: [(rel, ecosystem, name, kind, version, line)] -> [(severity, where, message)].

    Within one folder and package the most reliable source wins: a lock file beats an exact pin,
    which beats a lower bound.
    """
    best = {}
    for rel, eco, name, kind, version, line in entries:
        if (eco, name) not in LIBRARIES and (eco, name) not in NO_RELEASE_YET:
            continue
        folder = rel.rsplit("/", 1)[0] if "/" in rel else ""
        key = (folder, eco, name)
        best.setdefault(key, []).append((RANK[kind], rel, kind, version, line))
    out = []
    for (folder, eco, name), options in best.items():
        top = max(o[0] for o in options)
        for rank, rel, kind, version, line in sorted(set(o for o in options if o[0] == top), key=lambda o: o[1]):
            where = f"{rel}:{line}" if line else rel
            if (eco, name) in NO_RELEASE_YET:
                out.append(("INFO", where, NO_RELEASE_YET[(eco, name)] + " See references/dependencies.md."))
                continue
            if kind == "any" or not version:
                continue
            for minimum, severity, why in LIBRARIES[(eco, name)]:
                if below(version, minimum):
                    if kind in ("locked", "exact"):
                        how = "installed" if kind == "locked" else "pinned"
                        msg = f"{name} {version} ({how}): {why}. Use {minimum} or later."
                    else:
                        if severity != "INFO":
                            severity = "LOW"
                        msg = (f"{name} >= {version} still allows versions below {minimum}, where {why}. "
                               f"Set a minimum of {minimum}.")
                    out.append((severity, where, msg + " See references/dependencies.md."))
                    break
    return out


def find_entries(files):
    """files: [(rel, text)] -> entries for evaluate()."""
    entries = []
    for rel, text in files:
        name = rel.rsplit("/", 1)[-1].lower()
        for matches, parser in PARSERS:
            if matches(name):
                try:
                    parsed = parser(text)
                except Exception:  # a strange file must never stop the scan
                    parsed = []
                for eco, pkg, kind, version, line in parsed:
                    entries.append((rel, eco, pkg, kind, version, line))
                break
    return entries
