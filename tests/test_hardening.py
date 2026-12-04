"""Hardening tests: redaction, env loading, risk scan, CLI smoke."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from memebot.hardening import load_dotenv, redact, risk_scan, write_summary


class HardeningTests(unittest.TestCase):
    def test_redact_common_secret_shapes(self):
        text = ("Authorization: Bearer abc.def-ghi sk-1234567890 "
                "ghp_abcdefghi github_pat_abcdefghij")
        out = redact(text)
        self.assertNotIn("abc.def-ghi", out)
        self.assertNotIn("sk-1234567890", out)
        self.assertNotIn("ghp_abcdefghi", out)
        self.assertNotIn("github_pat_abcdefghij", out)
        self.assertIn("[REDACTED", out)

    def test_load_dotenv_never_overrides_real_env(self):
        with tempfile.TemporaryDirectory() as d:
            env = Path(d) / ".env"
            env.write_text("MEMEBOT_TEST_KEEP=from_file\nMEMEBOT_TEST_NEW=new\n")
            os.environ["MEMEBOT_TEST_KEEP"] = "from_env"
            os.environ.pop("MEMEBOT_TEST_NEW", None)
            try:
                load_dotenv(env)
                self.assertEqual(os.environ["MEMEBOT_TEST_KEEP"], "from_env")
                self.assertEqual(os.environ["MEMEBOT_TEST_NEW"], "new")
            finally:
                os.environ.pop("MEMEBOT_TEST_NEW", None)
                os.environ.pop("MEMEBOT_TEST_KEEP", None)

    def test_risk_scan_flags_patterns_without_changing_files(self):
        with tempfile.TemporaryDirectory() as d:
            bad = Path(d) / "bad.py"
            bad.write_text("eval('1+1')\nos.system('ls')\n")
            before = bad.read_text()
            findings = risk_scan(d)
            labels = {f["label"] for f in findings}
            self.assertIn("eval", labels)
            self.assertIn("os_system", labels)
            self.assertEqual(bad.read_text(), before)

    def test_write_summary_json(self):
        with tempfile.TemporaryDirectory() as d:
            p = write_summary(Path(d) / "out" / "s.json", {"ok": True})
            self.assertEqual(json.loads(p.read_text()), {"ok": True})

    def test_cli_status_and_risk_scan(self):
        with tempfile.TemporaryDirectory() as d:
            env = dict(os.environ)
            env["MEMEBOT_STATE_PATH"] = str(Path(d) / "state.json")
            r = subprocess.run(
                [sys.executable, "-m", "memebot.main", "status",
                 "--json-out", str(Path(d) / "status.json")],
                capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("PAPER", r.stdout)
            self.assertTrue((Path(d) / "status.json").exists())

            r = subprocess.run(
                [sys.executable, "-m", "memebot.main", "risk-scan",
                 "--root", str(Path(d))],
                capture_output=True, text=True, env=env)
            self.assertIn(r.returncode, (0, 1))
            self.assertIn("report only", r.stdout)


if __name__ == "__main__":
    unittest.main()
