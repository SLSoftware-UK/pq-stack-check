"""Run with: python3 -m unittest discover -s tests
Fixtures are generated at run time. Fake secrets are assembled from pieces so scanners ignore this file."""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "pq_check.py"
MARK = "SENTINEL" + "VALUE"


def scan(files, *args, env=None):
    with tempfile.TemporaryDirectory() as d:
        for name, body in files.items():
            p = Path(d, name)
            p.parent.mkdir(parents=True, exist_ok=True)
            # newline="\n": keep LF on Windows too, so file sizes match Linux
            with open(p, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(body)
        r = subprocess.run([sys.executable, str(SCRIPT), d, "--json", *args], capture_output=True, text=True, env=env)
    if r.returncode not in (0, 1):
        raise AssertionError(r.stderr)
    return json.loads(r.stdout), r


def checks(result):
    return {(f["check"], f["where"].split(":")[0]) for f in result["findings"]}


class Detection(unittest.TestCase):
    def test_django_react_postgres(self):
        out, _ = scan({"requirements.txt": "Django==5.2\npsycopg[binary]==3.2\n",
                       "web/package.json": '{"dependencies":{"react":"19"}}'}, "--detect-only")
        self.assertLessEqual({"python", "django", "postgres", "react", "javascript"}, set(out["stacks"]))

    def test_similar_package_names_do_not_count(self):
        out, _ = scan({"requirements.txt": "flask-like-thing==1\nredis-om-extra==1\n"}, "--detect-only")
        self.assertEqual(set(out["stacks"]), {"python"})

    def test_other_ecosystems(self):
        out, _ = scan({"composer.json": '{"require":{"laravel/framework":"^11"}}', "go.mod": "module x\ngo 1.25\n",
                       "Gemfile": "gem 'rails'\n", "pom.xml": "<project/>", "App.csproj": "<Project/>",
                       "Cargo.toml": "[package]", "App.b4a": "x", "railway.toml": ""}, "--detect-only")
        self.assertLessEqual({"php", "laravel", "go", "ruby", "rails", "java", "dotnet", "rust", "b4x", "railway"},
                             set(out["stacks"]))

    def test_empty_project(self):
        out, r = scan({"notes.txt": "hello"})
        self.assertEqual(out["stacks"], {})
        self.assertEqual(r.returncode, 0)

    def test_forced_stack(self):
        out, _ = scan({"a.txt": "x"}, "--stack", "django", "--detect-only")
        self.assertIn("django", out["stacks"])


class Gating(unittest.TestCase):
    def test_fastapi_settings_are_not_treated_as_django(self):
        out, _ = scan({"requirements.txt": "fastapi==1.0\n", "app/settings.py": "DEBUG = True\nSECRET_KEY = 'x'\n"})
        self.assertFalse({c for c, _ in checks(out)} & {"debug", "secret-key", "transport"})
        self.assertFalse(any("manage.py" in m for m in out["manual_checks"]))

    def test_node_on_bookworm_is_fine_but_python_is_not(self):
        out, _ = scan({"a/Dockerfile": "FROM node:24-bookworm\n", "b/Dockerfile": "FROM python:3.13-bookworm\n",
                       "c/Dockerfile": "FROM node:20-alpine\n"})
        flagged = {w for c, w in checks(out) if c == "base-image"}
        self.assertEqual(flagged, {"b/Dockerfile", "c/Dockerfile"})


class StackRules(unittest.TestCase):
    def test_each_language(self):
        files = {
            "n/package.json": '{"dependencies":{"express":"5"}}', "n/s.js": "const a={rejectUnauthorized: false}\n",
            "p/i.php": "<?php curl_setopt($c, CURLOPT_SSL_VERIFYPEER, false);\n",
            "r/a.rb": "x = OpenSSL::SSL::VERIFY_NONE\n", "g/a.go": "c := &tls.Config{InsecureSkipVerify: true}\n",
            "j/A.java": "new NoopHostnameVerifier();\n", "c/A.cs": "h = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;\n",
            "u/a.rs": "b.danger_accept_invalid_certs(true);\n", "b/a.bas": "hc.InitializeAcceptAll\n",
        }
        out, _ = scan(files)
        flagged = {w for c, w in checks(out) if c == "tls-verify"}
        self.assertEqual(flagged, {"n/s.js", "p/i.php", "r/a.rb", "g/a.go", "j/A.java", "c/A.cs", "u/a.rs", "b/a.bas"})

    def test_schema_columns(self):
        out, _ = scan({"s.sql": "CREATE TABLE t (jwt_token varchar(255), token_hash varchar(64));\n",
                       "schema.prisma": "model A {\n  idToken String @db.VarChar(500)\n  id_token String @db.VarChar(500)\n}\n",
                       "database/migrations/m.php": "<?php $table->string('public_key');\n",
                       "app/C.php": "<?php $request->string('token');\n"})
        found = {w for c, w in checks(out) if c == "column-size"}
        self.assertEqual(found, {"s.sql", "schema.prisma", "database/migrations/m.php"})


class Secrets(unittest.TestCase):
    def test_found_but_never_printed(self):
        files = {"a.js": "const k = '" + "sk_" + "live_" + MARK + "1234567890'\n",
                 "c.yml": "url: postgres://app:" + MARK + "@db.example.com/x\n",
                 ".env": "AWS=" + "AKIA" + "ABCDEFGHIJKLMNOP" + "\n"}
        out, r = scan(files)
        self.assertIn(("hardcoded-secret", "a.js"), checks(out))
        self.assertIn(("hardcoded-secret", "c.yml"), checks(out))
        self.assertIn(("local-secret", ".env"), checks(out))
        self.assertNotIn(MARK, r.stdout + r.stderr)
        self.assertNotIn("ABCDEFGHIJKLMNOP", r.stdout)
        self.assertEqual(r.returncode, 1)


class Safety(unittest.TestCase):
    def test_mentioning_django_is_not_using_it(self):
        out, _ = scan({"tool.py": "x = 'INSTALLED_APPS'\n"}, "--detect-only")
        self.assertNotIn("django", out["stacks"])

    def test_many_blank_lines_do_not_hang(self):
        out, _ = scan({"a.py": "\n" * 900_000, "requirements.txt": "\n" * 900_000})
        self.assertIn("python", out["stacks"])

    def test_exclude(self):
        files = {"fixtures/a.go": "InsecureSkipVerify: true\n"}
        out, r = scan(files, "--exclude", "fixtures")
        self.assertEqual(out["findings"], [])
        self.assertTrue(any("--exclude" in n for n in out["not_checked"]))

    def test_hostile_names_are_neutralised(self):
        if sys.platform == "win32":
            self.skipTest("file name not allowed on Windows")
        out, _ = scan({"bad\nname`x.go": "InsecureSkipVerify: true\n"})
        for f in out["findings"]:
            self.assertNotIn("\n", f["where"])
            self.assertNotIn("`", f["where"])




# ---------------------------------------------------------------- git history

GIT = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
FAKE_GH_TOKEN = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"  # assembled so scanners ignore this file


def git(cwd, *args):
    r = subprocess.run([*GIT, *args], cwd=cwd, capture_output=True, text=True)
    if r.returncode:
        raise AssertionError(r.stderr)
    return r.stdout


def make_repo(d, steps):
    """steps: list of dicts {path: content or None (delete)}; one commit each."""
    git(d, "init", "-q", "-b", "main")
    for step in steps:
        for name, body in step.items():
            p = Path(d, name)
            if body is None:
                p.unlink()
                continue
            p.parent.mkdir(parents=True, exist_ok=True)
            with open(p, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(body)
        git(d, "add", "-A")
        git(d, "commit", "-q", "-m", "step")


def run_history(d, *args):
    r = subprocess.run([sys.executable, str(SCRIPT), d, "--json", "--history", *args], capture_output=True, text=True)
    if r.returncode not in (0, 1):
        raise AssertionError(r.stderr)
    return json.loads(r.stdout), r


@unittest.skipUnless(shutil.which("git"), "git not installed")
class History(unittest.TestCase):
    def test_secret_removed_from_files_is_still_found_in_history(self):
        with tempfile.TemporaryDirectory() as d:
            make_repo(d, [{"app.py": f"TOKEN = '{FAKE_GH_TOKEN}'\n"}, {"app.py": "TOKEN = None\n"}])
            out, r = run_history(d)
            hits = [f for f in out["findings"] if f["check"] == "history-secret"]
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["severity"], "HIGH")
            self.assertEqual(hits[0]["where"], "app.py")
            self.assertIn("GitHub token", hits[0]["message"])
            self.assertNotIn(FAKE_GH_TOKEN, r.stdout)  # the value is never printed
            self.assertFalse([f for f in out["findings"] if f["check"] == "hardcoded-secret"])  # not in current files

    def test_history_is_off_by_default_and_says_so(self):
        with tempfile.TemporaryDirectory() as d:
            make_repo(d, [{"app.py": f"TOKEN = '{FAKE_GH_TOKEN}'\n"}, {"app.py": "TOKEN = None\n"}])
            r = subprocess.run([sys.executable, str(SCRIPT), d, "--json"], capture_output=True, text=True)
            out = json.loads(r.stdout)
            self.assertFalse([f for f in out["findings"] if f["check"].startswith("history")])
            self.assertTrue(any("--history" in n for n in out["not_checked"]))

    def test_same_secret_in_many_commits_is_one_finding_with_a_count(self):
        with tempfile.TemporaryDirectory() as d:
            # The token line itself changes each time, so git records it as added in three commits.
            make_repo(d, [{"a.py": f"T = '{FAKE_GH_TOKEN}'  # 1\n"}, {"a.py": f"T = '{FAKE_GH_TOKEN}'  # 2\n"},
                          {"a.py": f"T = '{FAKE_GH_TOKEN}'  # 3\n"}])
            out, _ = run_history(d)
            hits = [f for f in out["findings"] if f["check"] == "history-secret"]
            self.assertEqual(len(hits), 1)
            self.assertIn("commits", hits[0]["message"])

    def test_committed_then_removed_env_file(self):
        with tempfile.TemporaryDirectory() as d:
            make_repo(d, [{".env": "A=1\n"}, {".env": None, "x.txt": "x\n"}])
            out, _ = run_history(d)
            self.assertIn((".env", "history-env"), {(f["where"], f["check"]) for f in out["findings"]})

    def test_example_files_excluded_paths_and_dependency_folders_are_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            body = f"T = '{FAKE_GH_TOKEN}'\n"
            make_repo(d, [{".env.example": "A=1\n", "settings.example.py": body, "fixtures/a.py": body,
                           "node_modules/pkg/i.js": body}])
            out, _ = run_history(d, "--exclude", "fixtures")
            self.assertFalse([f for f in out["findings"] if f["check"].startswith("history")])

    def test_private_key_header_and_database_url_in_history(self):
        with tempfile.TemporaryDirectory() as d:
            key = "-----BEGIN " + "RSA PRIVATE KEY-----"
            url = "postgres://app:" + "s3cretvalue9" + "@db.example.net/app"
            make_repo(d, [{"k.txt": key + "\n", "c.py": f"URL = '{url}'\n"}])
            out, r = run_history(d)
            kinds = " ".join(f["message"] for f in out["findings"] if f["check"] == "history-secret")
            self.assertIn("private key", kinds)
            self.assertIn("postgres URL", kinds)
            self.assertNotIn("s3cretvalue9", r.stdout)

    def test_only_added_lines_count(self):
        with tempfile.TemporaryDirectory() as d:
            # The secret is only ever deleted by the second commit's diff, never added in it.
            make_repo(d, [{"a.py": "x = 1\n"}, {"a.py": "x = 1\n# plain\n"}])
            out, _ = run_history(d)
            self.assertFalse([f for f in out["findings"] if f["check"].startswith("history")])

    def test_shallow_clone_is_reported(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as c:
            make_repo(d, [{"a.txt": "1\n"}, {"a.txt": "2\n"}])
            clone = Path(c, "clone")
            subprocess.run(["git", "clone", "-q", "--depth", "1", Path(d).as_uri(), str(clone)],
                           capture_output=True, check=True)
            out, _ = run_history(str(clone))
            self.assertTrue(any("shallow" in n for n in out["not_checked"]))

    def test_not_a_git_repository(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "a.txt").write_text("x", encoding="utf-8")
            out, _ = run_history(d)
            self.assertTrue(any("history scan skipped" in n for n in out["not_checked"]))

    def test_message_says_whether_the_secret_is_still_in_the_current_files(self):
        with tempfile.TemporaryDirectory() as d:
            make_repo(d, [{"gone.py": f"T = '{FAKE_GH_TOKEN}'\n", "kept.py": f"T = '{FAKE_GH_TOKEN}'\n"}, {"gone.py": "T = None\n"}])
            out, _ = run_history(d)
            by_file = {f["where"]: f["message"] for f in out["findings"] if f["check"] == "history-secret"}
            self.assertIn("No longer in the current files", by_file["gone.py"])
            self.assertIn("Still in the current files", by_file["kept.py"])

    def test_env_file_status_is_reported(self):
        with tempfile.TemporaryDirectory() as d:
            make_repo(d, [{".env": "A=1\n", "sub/.env": "B=2\n"}, {"sub/.env": None, "x.txt": "x\n"}])
            out, _ = run_history(d)
            by_file = {f["where"]: f["message"] for f in out["findings"] if f["check"] == "history-env"}
            self.assertIn("Still in the current files", by_file[".env"])
            self.assertIn("No longer in the current files", by_file["sub/.env"])

    def test_random_looking_value_in_a_secret_named_variable_is_a_medium_guess(self):
        value = "k8Jd92" + "LmQp0x" + "Zr4TyU" + "w71VbN" + "c3Hs"  # random-looking, assembled so scanners ignore this file
        with tempfile.TemporaryDirectory() as d:
            make_repo(d, [{"cfg.py": f'API_TOKEN = "{value}"\n'}, {"cfg.py": "API_TOKEN = None\n"}])
            out, r = run_history(d)
            hits = [f for f in out["findings"] if f["check"] == "history-generic"]
            self.assertEqual([(f["severity"], f["where"]) for f in hits], [("MEDIUM", "cfg.py")])
            self.assertIn("No longer in the current files", hits[0]["message"])
            self.assertNotIn(value, r.stdout)

    def test_values_that_are_not_secrets_are_not_guessed_at(self):
        lines = [
            'password = "changeme-changeme-changeme"',            # placeholder
            'token = "${SOME_TOKEN_VALUE_12345678}"',              # template
            'secret = "abc123"',                                   # short
            'api_key = "aaaaaaaaaaaaaaaaaaaaaaaa1"',               # low entropy
            'api_key = "https://example.com/api/v1/endpoint1"',    # URL
            'token = "../relative/path/to/the/token/file1"',       # path
            'secret_key = os.environ["SOME_LONG_VARIABLE_NAME_9"]',  # reads the environment
            'DEBUG = "k8Jd92LmQp0xZr4TyUw71VbNc3Hs"',              # not a secret-like name
        ]
        with tempfile.TemporaryDirectory() as d:
            make_repo(d, [{"cfg.py": "\n".join(lines) + "\n"}])
            out, _ = run_history(d)
            self.assertFalse([f for f in out["findings"] if f["check"].startswith("history")], out["findings"])

    def test_random_guess_skips_example_files(self):
        value = "k8Jd92" + "LmQp0x" + "Zr4TyU" + "w71VbN" + "c3Hs"
        with tempfile.TemporaryDirectory() as d:
            make_repo(d, [{"settings.example.py": f'API_TOKEN = "{value}"\n'}])
            out, _ = run_history(d)
            self.assertFalse([f for f in out["findings"] if f["check"].startswith("history")])

    def hostile_repo(self, d, marker):
        """A repo whose own config would run a program when git shows a diff (textconv)."""
        make_repo(d, [{"a.txt": "1\n", ".gitattributes": "*.txt diff=evil\n"}, {"a.txt": "2\n"}])
        # Forward slashes: git runs this through sh, which would eat Windows backslashes.
        git(d, "config", "diff.evil.textconv",
            f'"{Path(sys.executable).as_posix()}" -c "open(\'{Path(marker).as_posix()}\',\'w\')"')

    def test_hostile_repo_config_does_not_run(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as m:
            marker = Path(m, "RAN.txt")
            self.hostile_repo(d, marker)
            # Control: plain git does run it, so the check below can fail.
            subprocess.run(["git", "-C", d, "log", "-p"], capture_output=True)
            self.assertTrue(marker.exists(), "control failed: the hostile setting did nothing, so this test proves nothing")
            marker.unlink()
            run_history(d)
            self.assertFalse(marker.exists())


# ---------------------------------------------------------------- --host against a local server

def find_openssl():
    exe = shutil.which("openssl")
    if not exe:
        return None
    out = subprocess.run([exe, "version"], capture_output=True, text=True).stdout
    import re
    m = re.match(r"OpenSSL (\d+)\.(\d+)", out)
    return exe if m and (int(m[1]), int(m[2])) >= (3, 5) else None


@unittest.skipUnless(find_openssl(), "needs the openssl command at 3.5 or later on PATH")
class HostProbe(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.key, cls.crt = str(Path(cls.tmp.name, "k.pem")), str(Path(cls.tmp.name, "c.pem"))
        r = subprocess.run([find_openssl(), "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                            "-nodes", "-keyout", cls.key, "-out", cls.crt, "-subj", "/CN=localhost", "-days", "1"],
                           capture_output=True, text=True)
        if r.returncode:
            raise unittest.SkipTest("could not create a test certificate: " + r.stderr[:200])

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def serve(self, *extra):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        proc = subprocess.Popen([find_openssl(), "s_server", "-accept", str(port), "-cert", self.crt, "-key", self.key,
                                 "-www", "-tls1_3", *extra], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                stdin=subprocess.DEVNULL)
        self.addCleanup(lambda: (proc.kill(), proc.wait()))
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                return port
            except OSError:
                time.sleep(0.1)
        self.fail("test server did not start")

    def host_findings(self, port):
        out, _ = scan({"a.txt": "x\n"}, "--host", f"localhost:{port}")
        return out, [f for f in out["findings"] if f["check"] == "pq-tls"]

    def test_hybrid_group_is_reported_as_accepted(self):
        out, hits = self.host_findings(self.serve("-groups", "X25519MLKEM768:X25519"))
        self.assertEqual([(f["severity"]) for f in hits], ["INFO"])

    def test_classical_only_server_is_a_medium_finding(self):
        out, hits = self.host_findings(self.serve("-groups", "X25519"))
        self.assertEqual([(f["severity"]) for f in hits], ["MEDIUM"])

    def test_closed_port_is_not_checked_rather_than_passed(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        out, hits = self.host_findings(port)
        self.assertFalse(hits)
        self.assertTrue(any("Could not connect" in n for n in out["not_checked"]))


class HostProbeEnvironment(unittest.TestCase):
    def fake_openssl(self, d, banner):
        if sys.platform == "win32":
            Path(d, "openssl.cmd").write_text(f"@echo {banner}\r\n", encoding="utf-8")
        else:
            p = Path(d, "openssl")
            p.write_text(f"#!/bin/sh\necho '{banner}'\n", encoding="utf-8")
            p.chmod(0o755)

    def test_old_openssl_is_reported_not_silently_passed(self):
        with tempfile.TemporaryDirectory() as d:
            self.fake_openssl(d, "OpenSSL 3.0.13 30 Jan 2024")
            env = dict(os.environ, PATH=d + os.pathsep + os.environ.get("PATH", ""))
            out, _ = scan({"a.txt": "x\n"}, "--host", "example.invalid", env=env)
            self.assertTrue(any("needs OpenSSL 3.5+" in n for n in out["not_checked"]))
            self.assertFalse([f for f in out["findings"] if f["check"] == "pq-tls"])

    def test_missing_openssl_is_reported(self):
        with tempfile.TemporaryDirectory() as d:
            env = dict(os.environ, PATH=d)
            out, _ = scan({"a.txt": "x\n"}, "--host", "example.invalid", env=env)
            self.assertTrue(any("openssl not installed" in n for n in out["not_checked"]))

    def test_invalid_host_is_rejected(self):
        out, _ = scan({"a.txt": "x\n"}, "--host", "bad host;rm -rf")
        self.assertTrue(any("Invalid host" in n for n in out["not_checked"]))


# ---------------------------------------------------------------- --db against a throwaway Postgres
# Point the usual PG* variables at a database you can write to and throw away, then:
#   PQ_CHECK_PG_TESTS=1 python -m unittest discover -s tests
# The test creates and drops one small table there. Never point it at a real database.

def psql(*args):
    return subprocess.run(["psql", "-X", "-w", "-q", "-v", "ON_ERROR_STOP=1", *args], capture_output=True, text=True)


@unittest.skipUnless(os.environ.get("PQ_CHECK_PG_TESTS") == "1" and shutil.which("psql"),
                     "set PQ_CHECK_PG_TESTS=1 (and PG* variables for a throwaway database) to run")
class DbLive(unittest.TestCase):
    def setUp(self):
        r = psql("-c", "CREATE TABLE pqcheck_test (jwt_token varchar(255), api_key varchar(64), note varchar(100), created_at varchar(20))")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.addCleanup(psql, "-c", "DROP TABLE IF EXISTS pqcheck_test")

    def test_columns_settings_and_connection_are_reported(self):
        out, _ = scan({"a.txt": "x\n"}, "--db")
        columns = {f["where"] for f in out["findings"] if f["check"] == "column-size"}
        self.assertIn("public.pqcheck_test.jwt_token", columns)
        self.assertIn("public.pqcheck_test.api_key", columns)
        self.assertNotIn("public.pqcheck_test.note", columns)
        self.assertNotIn("public.pqcheck_test.created_at", columns)
        self.assertTrue([f for f in out["findings"] if f["check"] == "db-setting"], "no settings were read")
        self.assertFalse([n for n in out["not_checked"] if "psql failed" in n])

    def test_every_statement_sent_is_a_select(self):
        sys.path.insert(0, str(SCRIPT.parent))
        try:
            import pq_check
        finally:
            sys.path.remove(str(SCRIPT.parent))
        statements = [q.strip() for q in pq_check.DB_SQL.split(";") if q.strip()]
        self.assertTrue(statements)
        for q in statements:
            self.assertTrue(q.upper().startswith("SELECT"), q[:60])

    def test_unreachable_database_is_not_checked_rather_than_passed(self):
        out, _ = scan({"a.txt": "x\n"}, "--db", env=dict(os.environ, PGPORT="1", PGCONNECT_TIMEOUT="2"))
        self.assertTrue(any("psql failed" in n for n in out["not_checked"]))


# ---------------------------------------------------------------- --deps against the real audit tools
# These need the network and the real tools, so they only run when you ask:
#   PQ_CHECK_NETWORK_TESTS=1 python -m unittest discover -s tests

@unittest.skipUnless(os.environ.get("PQ_CHECK_NETWORK_TESTS") == "1", "set PQ_CHECK_NETWORK_TESTS=1 to run")
class DepsLive(unittest.TestCase):
    @unittest.skipUnless(shutil.which("pip-audit"), "pip-audit not installed")
    def test_pip_audit_vulnerable_and_clean(self):
        out, _ = scan({"manage.py": "x\n", "requirements.txt": "requests==2.19.0\n"}, "--deps", "--stack", "python")
        self.assertIn("pip-audit", {f["check"] for f in out["findings"]})
        out, _ = scan({"manage.py": "x\n", "requirements.txt": "requests==2.33.0\n"}, "--deps", "--stack", "python")
        self.assertNotIn("pip-audit", {f["check"] for f in out["findings"]})

    @unittest.skipUnless(shutil.which("npm"), "npm not installed")
    def test_npm_audit_vulnerable_and_clean(self):
        def project(deps):
            d = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, d, True)
            Path(d, "package.json").write_text(json.dumps({"name": "t", "version": "1.0.0", "dependencies": deps}), encoding="utf-8")
            r = subprocess.run([shutil.which("npm"), "install", "--package-lock-only", "--ignore-scripts", "--silent"],
                               cwd=d, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            out = subprocess.run([sys.executable, str(SCRIPT), d, "--json", "--deps"], capture_output=True, text=True)
            return json.loads(out.stdout)
        self.assertIn("npm-audit", {f["check"] for f in project({"lodash": "4.17.15"})["findings"]})
        clean_run = project({})
        self.assertNotIn("npm-audit", {f["check"] for f in clean_run["findings"]})
        self.assertFalse([n for n in clean_run["not_checked"] if "did not complete" in n])


if __name__ == "__main__":
    unittest.main()
