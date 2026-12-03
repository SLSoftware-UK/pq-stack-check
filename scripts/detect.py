"""Work out which technologies a project uses, from manifests and file contents."""
import json
import re

DEEP, BASIC, GENERIC = "deep", "basic", "generic only"

# id: (label, coverage, reference file)
STACKS = {
    "python": ("Python", BASIC, "general"),
    "django": ("Django", DEEP, "django"),
    "flask": ("Flask", BASIC, "general"),
    "fastapi": ("FastAPI", BASIC, "general"),
    "javascript": ("JavaScript/TypeScript", BASIC, "javascript"),
    "node": ("Node.js server", BASIC, "javascript"),
    "react": ("React", BASIC, "javascript"),
    "nextjs": ("Next.js", BASIC, "javascript"),
    "vue": ("Vue/Nuxt", BASIC, "javascript"),
    "angular": ("Angular", BASIC, "javascript"),
    "svelte": ("Svelte", BASIC, "javascript"),
    "react-native": ("React Native/Expo", BASIC, "javascript"),
    "php": ("PHP", BASIC, "runtimes"),
    "laravel": ("Laravel", BASIC, "runtimes"),
    "ruby": ("Ruby", BASIC, "runtimes"),
    "rails": ("Rails", BASIC, "runtimes"),
    "go": ("Go", BASIC, "runtimes"),
    "java": ("Java/Kotlin", BASIC, "runtimes"),
    "android": ("Android", BASIC, "runtimes"),
    "dotnet": (".NET", BASIC, "runtimes"),
    "rust": ("Rust", BASIC, "runtimes"),
    "b4x": ("B4X", BASIC, "runtimes"),
    "postgres": ("PostgreSQL", DEEP, "postgres"),
    "mysql": ("MySQL/MariaDB", GENERIC, "general"),
    "sqlite": ("SQLite", GENERIC, "general"),
    "mongodb": ("MongoDB", GENERIC, "general"),
    "redis": ("Redis", GENERIC, "general"),
    "docker": ("Docker", BASIC, "general"),
    "nginx": ("Nginx", BASIC, "general"),
    "apache": ("Apache", GENERIC, "general"),
    "railway": ("Railway", GENERIC, "general"),
    "cloudflare": ("Cloudflare Workers", GENERIC, "general"),
    "vercel": ("Vercel", GENERIC, "general"),
    "netlify": ("Netlify", GENERIC, "general"),
    "github-actions": ("GitHub Actions", GENERIC, "general"),
    "terraform": ("Terraform", GENERIC, "general"),
}

EXTENSIONS = {
    ".py": "python", ".js": "javascript", ".jsx": "javascript", ".ts": "javascript",
    ".tsx": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".vue": "vue",
    ".svelte": "svelte", ".php": "php", ".rb": "ruby", ".go": "go", ".java": "java",
    ".kt": "java", ".cs": "dotnet", ".csproj": "dotnet", ".rs": "rust", ".b4a": "b4x",
    ".b4j": "b4x", ".b4i": "b4x", ".tf": "terraform",
}

NPM = {
    "react": "react", "next": "nextjs", "vue": "vue", "nuxt": "vue", "@angular/core": "angular",
    "svelte": "svelte", "react-native": "react-native", "expo": "react-native",
    "express": "node", "fastify": "node", "koa": "node", "@nestjs/core": "node", "hono": "node",
    "pg": "postgres", "postgres": "postgres", "mysql": "mysql", "mysql2": "mysql",
    "mariadb": "mysql", "better-sqlite3": "sqlite", "sqlite3": "sqlite", "mongodb": "mongodb",
    "mongoose": "mongodb", "redis": "redis", "ioredis": "redis",
}

PYPI = {
    "django": "django", "flask": "flask", "fastapi": "fastapi", "psycopg": "postgres",
    "psycopg2": "postgres", "psycopg2-binary": "postgres", "asyncpg": "postgres",
    "mysqlclient": "mysql", "pymysql": "mysql", "pymongo": "mongodb", "redis": "redis",
}

# Searched in other manifests: (filename pattern, content pattern, stack)
MANIFEST_TEXT = [
    (r"composer\.json$", r'"laravel/framework"', "laravel"),
    (r"gemfile$", r"""gem\s+['"]rails['"]""", "rails"),
    (r"gemfile$", r"""gem\s+['"]pg['"]""", "postgres"),
    (r"gemfile$", r"""gem\s+['"]mysql2['"]""", "mysql"),
    (r"go\.mod$", r"jackc/pgx|lib/pq", "postgres"),
    (r"go\.mod$", r"go-sql-driver/mysql", "mysql"),
    (r"(pom\.xml|\.gradle(\.kts)?)$", r"com\.android\.(application|library)", "android"),
    (r"(pom\.xml|\.gradle(\.kts)?)$", r"org\.postgresql", "postgres"),
    (r"\.csproj$", r"Npgsql", "postgres"),
]

CONTENT = [
    (r"\.py$", r"(?m)^[ \t]*(from|import)[ \t]+django\b|^INSTALLED_APPS[ \t]*=", "django"),
    (r"\.py$", r"(?m)^[ \t]*(from|import)[ \t]+flask\b", "flask"),
    (r"\.py$", r"(?m)^[ \t]*(from|import)[ \t]+fastapi\b", "fastapi"),
    (r"\.py$", r"django\.db\.backends\.postgresql", "postgres"),
    (r"\.py$", r"django\.db\.backends\.mysql", "mysql"),
    (r"\.py$", r"django\.db\.backends\.sqlite3|(?m:^[ \t]*import sqlite3\b)", "sqlite"),
    (r"schema\.prisma$", r'provider\s*=\s*"postgresql"', "postgres"),
    (r"schema\.prisma$", r'provider\s*=\s*"mysql"', "mysql"),
    (r"(\.env[\w.]*|\.ya?ml|\.toml|\.py|\.js|\.ts|\.php|\.rb|\.go)$", r"\bpostgres(ql)?://", "postgres"),
    (r"(\.env[\w.]*|\.ya?ml|\.toml)$", r"\bmysql://", "mysql"),
    (r"(\.env[\w.]*|\.ya?ml|\.toml)$", r"\bmongodb(\+srv)?://", "mongodb"),
    (r"(\.env[\w.]*|\.ya?ml|\.toml)$", r"\brediss?://", "redis"),
    (r"(compose[\w.-]*\.ya?ml|dockerfile[\w.-]*)$", r"(?m)(image:|^FROM)\s*['\"]?(postgres|postgis/)", "postgres"),
    (r"(compose[\w.-]*\.ya?ml|dockerfile[\w.-]*)$", r"(?m)(image:|^FROM)\s*['\"]?(mysql|mariadb)", "mysql"),
    (r"(compose[\w.-]*\.ya?ml|dockerfile[\w.-]*)$", r"(?m)(image:|^FROM)\s*['\"]?redis", "redis"),
    (r"(compose[\w.-]*\.ya?ml|dockerfile[\w.-]*)$", r"(?m)(image:|^FROM)\s*['\"]?mongo", "mongodb"),
    (r"(compose[\w.-]*\.ya?ml|dockerfile[\w.-]*)$", r"(?m)(image:|^FROM)\s*['\"]?nginx", "nginx"),
]

FILENAMES = [
    (r"^manage\.py$", "django"), (r"^composer\.json$", "php"), (r"^artisan$", "laravel"),
    (r"^gemfile$", "ruby"), (r"^go\.mod$", "go"), (r"^cargo\.toml$", "rust"),
    (r"^(pom\.xml|build\.gradle(\.kts)?)$", "java"), (r"^androidmanifest\.xml$", "android"),
    (r"^(dockerfile.*|.*\.dockerfile|(docker-)?compose[\w.-]*\.ya?ml)$", "docker"),
    (r"nginx.*\.conf(\.template)?$|^nginx\.conf$", "nginx"), (r"^(\.htaccess|httpd\.conf)$", "apache"),
    (r"^railway\.(json|toml)$", "railway"), (r"^wrangler\.(toml|jsonc?)$", "cloudflare"),
    (r"^vercel\.json$", "vercel"), (r"^netlify\.toml$", "netlify"),
]


def package_json_deps(text):
    try:
        data = json.loads(text)
        names = set()
        for key in ("dependencies", "devDependencies", "peerDependencies"):
            names.update(data.get(key) or {})
        return names
    except (ValueError, TypeError, AttributeError, RecursionError):
        return set()


def python_deps(name, text):
    found = set()
    for pkg in PYPI:
        if name.startswith("requirements"):
            pattern = rf"(?mi)^[ \t]*{re.escape(pkg)}[ \t]*(\[[^\]\n]*\])?[ \t\r]*([<>=~!;@#]|$)"
        else:  # pyproject.toml, Pipfile, setup.py, setup.cfg
            pattern = (rf"""(?mi)(["']{re.escape(pkg)}[ \t]*(\[[^\]\n]*\])?[ \t]*([<>=~!;(@]|["'])"""
                       rf"""|^[ \t]*["']?{re.escape(pkg)}["']?[ \t]*=)""")
        if re.search(pattern, text):
            found.add(pkg)
    return found


def detect(files):
    """files: iterable of (relative_posix_path, text). Returns {stack: first evidence}."""
    found = {}

    def hit(stack, rel):
        found.setdefault(stack, rel)

    for rel, text in files:
        name = rel.rsplit("/", 1)[-1].lower()
        ext = "." + name.rsplit(".", 1)[-1] if "." in name else ""
        if ext in EXTENSIONS:
            hit(EXTENSIONS[ext], rel)
        for pattern, stack in FILENAMES:
            if re.search(pattern, name):
                hit(stack, rel)
        if rel.startswith(".github/workflows/"):
            hit("github-actions", rel)
        if name == "package.json":
            hit("javascript", rel)
            for dep in package_json_deps(text):
                if dep in NPM:
                    hit(NPM[dep], rel)
        if re.match(r"(requirements.*\.txt|pyproject\.toml|pipfile|setup\.(py|cfg))$", name):
            hit("python", rel)
            for dep in python_deps(name, text):
                hit(PYPI[dep], rel)
        for file_pattern, content_pattern, stack in MANIFEST_TEXT + CONTENT:
            if stack not in found and re.search(file_pattern, name) and re.search(content_pattern, text):
                hit(stack, rel)

    for child, parent in (("django", "python"), ("flask", "python"), ("fastapi", "python"),
                          ("laravel", "php"), ("rails", "ruby"), ("android", "java"),
                          ("react", "javascript"), ("nextjs", "javascript"), ("vue", "javascript"),
                          ("angular", "javascript"), ("svelte", "javascript"),
                          ("node", "javascript"), ("react-native", "javascript")):
        if child in found:
            hit(parent, found[child])
    return found


BASE_MANUAL = [
    "Inventory every use of public-key cryptography, what it protects and for how long.",
    "Check backups and archives encrypted with GPG, age or RSA keys.",
    "Check SSH versions and key exchange (look for mlkem768), plus deploy and signing keys.",
    "Ask third parties (sign-in, payments, email, storage) for their post-quantum plans.",
    "Find certificate pinning or hard-coded algorithm names that would block a later swap.",
    "Confirm MFA on registrar, DNS, hosting and source control.",
    "Scan git history for secrets (gitleaks or trufflehog).",
]


def manual_checks(stacks):
    items = list(BASE_MANUAL)
    has = lambda *s: any(x in stacks for x in s)
    if has("django", "flask", "fastapi", "node", "nextjs", "laravel", "rails", "go", "java", "dotnet"):
        items.append("Check login and password-reset rate limits, CORS allow-list and default authorisation.")
    if has("django"):
        items.append("Run manage.py check --deploy with production settings; check DRF default permissions.")
    if has("react", "vue", "angular", "svelte", "nextjs"):
        items.append("Check the Content-Security-Policy and which environment variables reach the browser bundle.")
    if has("postgres", "mysql", "mongodb", "redis", "sqlite"):
        items.append("Restore a database backup, and confirm the database is not reachable publicly.")
    if has("redis", "mongodb", "mysql"):
        items.append("No live check exists here for MySQL, MongoDB or Redis: verify TLS and authentication by hand.")
    if has("android", "b4x", "react-native"):
        items.append("Check app signing keys, secrets inside the shipped app and network security settings.")
    if has("docker", "terraform", "github-actions"):
        items.append("Check CI secrets, action and image pinning, and that containers do not run as root.")
    if has("railway", "cloudflare", "vercel", "netlify", "nginx", "apache"):
        items.append("Test each TLS leg separately: browser to edge, edge to origin, application to database.")
    return items
