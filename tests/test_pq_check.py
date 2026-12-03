"""Run with: python3 -m unittest discover -s tests
Fixtures are generated at run time. Fake secrets are assembled from pieces so scanners ignore this file."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "pq_check.py"
MARK = "SENTINEL" + "VALUE"


def scan(files, *args):
    with tempfile.TemporaryDirectory() as d:
        for name, body in files.items():
            p = Path(d, name)
            p.parent.mkdir(parents=True, exist_ok=True)
            # newline="\n": keep LF on Windows too, so file sizes match Linux
            with open(p, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(body)
        r = subprocess.run([sys.executable, str(SCRIPT), d, "--json", *args], capture_output=True, text=True)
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


if __name__ == "__main__":
    unittest.main()
