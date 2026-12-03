"""Line-based rules. Each rule: (check, severity, compiled pattern, message)."""
import re


def rule(check, severity, pattern, message, flags=0):
    return (check, severity, re.compile(pattern, flags), message)


INVENTORY = "Public-key cryptography: record what it protects and for how long."
NO_VERIFY = "TLS certificate verification is disabled."

JS = [
    rule("tls-verify", "HIGH", r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\W{1,6}0", NO_VERIFY),
    rule("jwt-verify", "HIGH", r"""algorithms?\s*:\s*\[?[^\]\n]*['"]none['"]""", "The 'none' JWT algorithm is allowed.", re.I),
    rule("jwt-verify", "MEDIUM", r"ignoreExpiration\s*:\s*true", "JWT expiry is ignored."),
    rule("secret-key", "HIGH", r"""jwt\.sign\([^)\n]*,\s*['"][^'"\n]+['"]""", "JWT signed with a hard-coded secret."),
    rule("secret-key", "MEDIUM", r"""\b(secret|secretOrKey|clientSecret)\s*:\s*['"][^'"\n]{6,}['"]""", "Secret written as a literal."),
    rule("cors", "LOW", r"""\borigin\s*:\s*['"]\*['"]""", "CORS allows any origin."),
    rule("weak-random", "MEDIUM", r"(token|secret|otp|nonce|passw)\w*\s*=.*Math\.random\(", "Security value from Math.random; use crypto.", re.I),
    rule("token-storage", "MEDIUM", r"(local|session)Storage\.setItem\(\s*[^,]*(token|jwt|refresh|access)",
         "Token kept in web storage, readable by any XSS. Prefer an HttpOnly cookie for refresh tokens.", re.I),
    rule("xss", "LOW", r"dangerouslySetInnerHTML|\bv-html=|\[innerHTML\]=|\{@html\s", "Raw HTML rendering: confirm the input is sanitised."),
    rule("tls-groups", "MEDIUM", r"""ecdhCurve\s*:\s*['"](?![^'"]*MLKEM)(?!auto)""", "ecdhCurve excludes X25519MLKEM768."),
    rule("crypto-inventory", "MEDIUM",
         r"""['"](RS|ES|PS)(256|384|512)['"]|['"]EdDSA['"]|RSA-OAEP|RSASSA|ECDSA|ECDH|createDiffieHellman|"""
         r"""generateKeyPair(Sync)?\(\s*['"](rsa|ec|ed25519|x25519|dsa|dh)|from\s+['"](node-forge|jsrsasign|elliptic)['"]""",
         INVENTORY),
]

PYTHON = [
    rule("debug", "HIGH", r"\.run\([^)\n]*\bdebug\s*=\s*True", "Debug server enabled in code."),
    rule("secret-key", "HIGH", r"""config\[\s*['"](SECRET_KEY|JWT_SECRET_KEY)['"]\s*\]\s*=\s*['"]""", "Secret key is hard-coded."),
    rule("cors", "LOW", r"""allow_origins\s*=\s*\[\s*['"]\*['"]""", "CORS allows any origin."),
    rule("tls-verify", "HIGH", r"ssl\._create_unverified_context|verify_mode\s*=\s*ssl\.CERT_NONE", NO_VERIFY),
]

BY_EXTENSION = {
    ".php": [
        rule("tls-verify", "HIGH", r"""CURLOPT_SSL_VERIFY(PEER|HOST)\s*(,|=>)\s*(false|0)\b|['"]verify['"]\s*=>\s*false""", NO_VERIFY, re.I),
        rule("weak-hash", "MEDIUM", r"\b(md5|sha1)\s*\(\s*\$\w*pass", "Password hashed with MD5/SHA-1; use password_hash.", re.I),
        rule("deserialise", "HIGH", r"unserialize\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)", "Unserialising user input."),
        rule("crypto-inventory", "MEDIUM", r"openssl_(pkey_new|sign|verify|public_encrypt|private_decrypt)", INVENTORY),
    ],
    ".rb": [
        rule("tls-verify", "HIGH", r"VERIFY_NONE", NO_VERIFY),
        rule("crypto-inventory", "MEDIUM", r"OpenSSL::PKey", INVENTORY),
    ],
    ".go": [
        rule("tls-verify", "HIGH", r"InsecureSkipVerify\s*:\s*true", NO_VERIFY),
        rule("tls-groups", "LOW", r"CurvePreferences", "CurvePreferences set: confirm it includes X25519MLKEM768."),
        rule("crypto-inventory", "MEDIUM", r'"crypto/(rsa|ecdsa|ed25519|ecdh)"', INVENTORY),
    ],
    ".java": [
        rule("tls-verify", "HIGH", r"TrustAllCerts|ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|TrustAllStrategy", NO_VERIFY),
        rule("crypto-inventory", "MEDIUM", r"""getInstance\(\s*"(RSA|EC|DSA|DH|Ed25519|X25519)\b|with(RSA|ECDSA)\b""", INVENTORY),
    ],
    ".cs": [
        rule("tls-verify", "HIGH", r"DangerousAcceptAnyServerCertificateValidator|ServerCertificate\w*ValidationCallback[^;\n]*=>\s*true", NO_VERIFY),
        rule("crypto-inventory", "MEDIUM", r"\b(RSA|ECDsa|ECDiffieHellman)\.Create\b|RSACryptoServiceProvider", INVENTORY),
    ],
    ".rs": [
        rule("tls-verify", "HIGH", r"danger_accept_invalid_(certs|hostnames)\(\s*true", NO_VERIFY),
        rule("crypto-inventory", "MEDIUM", r"\buse\s+(rsa|ed25519_dalek|x25519_dalek|p256|p384|k256)\b", INVENTORY),
    ],
    ".bas": [
        rule("tls-verify", "HIGH", r"\.InitializeAcceptAll\b", NO_VERIFY, re.I),
        rule("crypto-inventory", "MEDIUM", r"KeyPairGenerator", INVENTORY, re.I),
    ],
    ".xml": [
        rule("cleartext", "MEDIUM", r"""(usesCleartextTraffic|cleartextTrafficPermitted)\s*=\s*"true\"""", "Cleartext traffic is allowed."),
        rule("debug", "HIGH", r'android:debuggable\s*=\s*"true"', "Android app is marked debuggable."),
    ],
}
BY_EXTENSION[".kt"] = BY_EXTENSION[".java"]
for _ext in (".b4a", ".b4j", ".b4i"):
    BY_EXTENSION[_ext] = BY_EXTENSION[".bas"]
for _ext in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".html"):
    BY_EXTENSION[_ext] = JS
BY_EXTENSION[".py"] = PYTHON

# Applied to every text file. Matched values are never printed.
SECRETS = [
    ("HIGH", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key ID"),
    ("HIGH", re.compile(r"\b(sk|rk)_live_[0-9A-Za-z]{16,}"), "Stripe live key"),
    ("HIGH", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36}\b|\bgithub_pat_\w{60,}"), "GitHub token"),
    ("HIGH", re.compile(r"\bxox[abprs]-[0-9A-Za-z-]{20,}"), "Slack token"),
    ("HIGH", re.compile(r"\bsk-(?=[A-Za-z0-9_-]*[0-9])(?=[A-Za-z0-9_-]*[A-Z])(ant-|proj-)?[A-Za-z0-9_-]{32,}"), "AI provider API key"),
    ("MEDIUM", re.compile(r"\bAIza[0-9A-Za-z_-]{35}"), "Google API key (check its restrictions)"),
]
DB_URL = re.compile(r"""\b(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?)://[^:/\s'"@]*:([^@/\s'"]+)@([^/\s:'"?]+)""")
PLACEHOLDER = re.compile(r"^(pass(word)?|secret|changeme|example|x+|\*+|postgres|root)$|[${}<>%]", re.I)
LOCAL_HOSTS = {"localhost", "127.0.0.1", "db", "database", "postgres", "mysql", "redis", "mongo", "host.docker.internal"}

# Token-like columns in schema files: (filename pattern, regex giving name and optional length)
SCHEMAS = [
    (r"\.sql$", re.compile(r"""["`]?\b(\w+)\b["`]?\s+(?:var)?char(?:acter(?:\s+varying)?)?\s*\(\s*(\d+)""", re.I)),
    (r"\.prisma$", re.compile(r"^\s*(\w+)\s+String\b.*@db\.(?:Var)?Char\((\d+)\)")),
    (r"(^|/)migrations?/.*\.php$", re.compile(r"""->(?:string|char)\(\s*['"](\w+)['"](?:\s*,\s*(\d+))?""")),
    (r"schema\.rb$|db/migrate/.*\.rb$", re.compile(r"""t\.string\s+['":](\w+)['"]?.*?limit:\s*(\d+)""")),
    (r"\.py$", re.compile(r"""^\s*(\w+)\b.*?(?:Column|mapped_column)\(.*?\bString\(\s*(\d+)""")),
]

PUBLIC_ENV = re.compile(r"\b(REACT_APP|VITE|NEXT_PUBLIC|NUXT_PUBLIC|VUE_APP|EXPO_PUBLIC|PUBLIC)_\w*(SECRET|PRIVATE|PASSWORD)")
