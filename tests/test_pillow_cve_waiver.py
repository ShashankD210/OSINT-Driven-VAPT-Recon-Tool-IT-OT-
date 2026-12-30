import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check_pillow_cve_waiver.py"


class PillowWaiverGuardTests(unittest.TestCase):
    def run_guard(self, lock_contents):
        with tempfile.TemporaryDirectory() as directory:
            lockfile = Path(directory) / "requirements.txt"
            lockfile.write_text(lock_contents, encoding="utf-8")
            return subprocess.run(
                [sys.executable, str(SCRIPT), str(lockfile)],
                check=False,
                capture_output=True,
                text=True,
                env={**os.environ, "PYTHONIOENCODING": "utf-8"},
            )

    def test_accepts_exactly_one_last_affected_pillow_pin(self):
        result = self.run_guard("reportlab==5.2.0\nPillow==13.0.0 \\\n    --hash=sha256:abc\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Pillow 13.0.0", result.stdout)

    def test_rejects_a_version_newer_than_last_affected(self):
        result = self.run_guard("Pillow==13.1.0\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Remove the pip-audit ignore", result.stderr)

    def test_rejects_missing_pillow_pin(self):
        result = self.run_guard("reportlab==5.2.0\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn("expected exactly one Pillow pin", result.stderr)

    def test_rejects_duplicate_pillow_pins(self):
        result = self.run_guard("Pillow==13.0.0\npillow==13.0.0\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn("expected exactly one Pillow pin", result.stderr)


if __name__ == "__main__":
    unittest.main()
