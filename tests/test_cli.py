import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from mailward.cli import main
from mailward.rules import RULES

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "examples" / "example.com.snapshot.json"


def run_cli(args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(args)
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_module_version(self):
        env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
        proc = subprocess.run(
            [sys.executable, "-m", "mailward", "--version"],
            capture_output=True, text=True, encoding="utf-8", env=env, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "mailward 1.0.0 (llnzfr)")

    def test_lint_example_text(self):
        code, out, err = run_cli(["lint", str(SAMPLE)])
        self.assertEqual(code, 0, err)
        self.assertIn("mailward 1.0.0 (llnzfr)", out)
        self.assertIn("verdict: OK", out)
        self.assertIn("profile: bis (RFC 9989 (DMARCbis))", out)
        self.assertIn("NOTE: Offline static lint only", out)
        self.assertEqual(err, "")

    def test_lint_example_json(self):
        code, out, err = run_cli(["lint", str(SAMPLE), "--format", "json"])
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["watermark"], "llnzfr")
        self.assertEqual(data["verdict"], "OK")
        self.assertEqual(data["domain"], "example.com")
        self.assertTrue(data["digest"].startswith("sha256:"))
        self.assertEqual(data["findings"], [])

    def test_lint_example_markdown(self):
        code, out, _ = run_cli(["lint", str(SAMPLE), "--format", "markdown"])
        self.assertEqual(code, 0)
        self.assertIn("# mailward report: example.com", out)
        self.assertIn("No findings.", out)
        self.assertIn("Snapshot digest", out)

    def write_snapshot(self, tmp, payload):
        path = Path(tmp) / "snap.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        return str(path)

    def test_exit_one_on_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_snapshot(tmp, {"domain": "example.com", "records": {"example.com": ["v=spf1 +all"]}})
            code, out, _ = run_cli(["lint", path, "--format", "json"])
            self.assertEqual(code, 1)
            report = json.loads(out)
            self.assertEqual(report["verdict"], "FAIL")
            self.assertIn("SPF007", [f["rule"] for f in report["findings"]])

    def test_fail_on_none_never_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_snapshot(tmp, {"domain": "example.com", "records": {"example.com": ["v=spf1 +all"]}})
            code, _, _ = run_cli(["lint", path, "--fail-on", "none"])
            self.assertEqual(code, 0)
            code, _, _ = run_cli(["lint", path, "--fail-on", "warning"])
            self.assertEqual(code, 1)

    def test_fail_on_warning_with_warn_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            payload = {
                "domain": "example.com",
                "records": {
                    "example.com": ["v=spf1 ip4:192.0.2.1 -all"],
                    "_dmarc.example.com": ["v=DMARC1; p=none; rua=mailto:d@example.com"],
                },
            }
            path = self.write_snapshot(tmp, payload)
            code, _, _ = run_cli(["lint", path, "--fail-on", "error"])
            self.assertEqual(code, 0)
            code, _, _ = run_cli(["lint", path, "--fail-on", "warning"])
            self.assertEqual(code, 1)

    def test_legacy_profile_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            payload = {
                "domain": "example.com",
                "records": {
                    "example.com": ["v=spf1 ip4:192.0.2.1 -all"],
                    "_dmarc.example.com": ["v=DMARC1; rua=mailto:d@example.com"],
                },
            }
            path = self.write_snapshot(tmp, payload)
            code, out, _ = run_cli(["lint", path, "--profile", "legacy", "--format", "json"])
            self.assertEqual(code, 1)
            self.assertEqual(json.loads(out)["profile"], "legacy")
            code, out, _ = run_cli(["lint", path, "--profile", "bis", "--format", "json"])
            self.assertEqual(json.loads(out)["verdict"], "WARN")

    def test_out_writes_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "reports" / "out.json"
            code, out, _ = run_cli(["lint", str(SAMPLE), "--format", "json", "--out", str(out_path)])
            self.assertEqual(code, 0)
            self.assertEqual(out, "")
            self.assertEqual(json.loads(out_path.read_text(encoding="utf-8"))["verdict"], "OK")

    def test_invalid_snapshot_returns_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text("{not json", encoding="utf-8")
            code, _, err = run_cli(["lint", str(path)])
            self.assertEqual(code, 2)
            self.assertIn("mailward: error:", err)

    def test_unknown_snapshot_key_returns_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_snapshot(tmp, {"domain": "example.com", "records": {}, "surprise": 1})
            code, _, err = run_cli(["lint", path])
            self.assertEqual(code, 2)
            self.assertIn("unknown snapshot keys", err)

    def test_missing_snapshot_returns_two(self):
        code, _, err = run_cli(["lint", "does-not-exist.json"])
        self.assertEqual(code, 2)
        self.assertIn("cannot read snapshot", err)

    def test_rules_text(self):
        code, out, _ = run_cli(["rules"])
        self.assertEqual(code, 0)
        for rule_id in ("SPF005", "DMARC007", "DKIM006"):
            self.assertIn(f"[{rule_id}]", out)
        self.assertIn("fix:", out)

    def test_rules_json(self):
        code, out, _ = run_cli(["rules", "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(len(payload), len(RULES))
        sample = {item["id"]: item for item in payload}["DMARC007"]
        self.assertIn("RFC 9989", sample["reference"])
        self.assertTrue(sample["description"])
        self.assertTrue(sample["fix"])

    def test_init_and_lint_template(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "starter.json"
            code, out, _ = run_cli(["init", "--out", str(target)])
            self.assertEqual(code, 0)
            self.assertIn("wrote", out)
            code, out, _ = run_cli(["lint", str(target), "--format", "json"])
            self.assertEqual(code, 0)
            report = json.loads(out)
            self.assertEqual(report["verdict"], "OK")
            code, _, err = run_cli(["init", "--out", str(target)])
            self.assertEqual(code, 2)
            self.assertIn("already exists", err)
            code, _, _ = run_cli(["init", "--out", str(target), "--force"])
            self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
