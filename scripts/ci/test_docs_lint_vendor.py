"""The vendored documentation linter stays exactly the reviewed upstream file."""

import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
LINT = ROOT / "scripts/docs-lint"
# Change these together with scripts/docs-lint/ste-lint.SOURCE, after a new review.
PINNED_COMMIT = "c5026c9e262e62bf8c500a46a195a92b2469765f"
PINNED_BLOB = "5e33b0e04a403be82e9c42004cd1c5bd1c4a539d"


def git_blob_sha1(data):
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


class VendoredLinterTests(unittest.TestCase):
    def test_the_file_is_byte_identical_to_the_reviewed_upstream_blob(self):
        data = (LINT / "ste-lint.py").read_bytes()
        self.assertEqual(git_blob_sha1(data), PINNED_BLOB,
                         "ste-lint.py is vendored unchanged; update it only after a new review")

    def test_the_source_record_names_the_pinned_commit_and_blob(self):
        record = (LINT / "ste-lint.SOURCE").read_text()
        self.assertIn(PINNED_COMMIT, record)
        self.assertIn(PINNED_BLOB, record)
        self.assertIn("MIT", record)

    def test_the_licence_text_is_kept_next_to_the_file(self):
        text = (LINT / "LICENSE.ste-lint").read_text()
        self.assertTrue(text.startswith("MIT License"))
        self.assertIn("Permission is hereby granted", text)

    def test_the_notice_that_ships_in_images_does_not_name_the_tool(self):
        # NOTICE is copied into the runtime image and into the chart packages.
        # The documentation linter is not part of the product.
        self.assertNotIn("ste-lint", (ROOT / "NOTICE").read_text())

    def test_the_upstream_self_test_passes(self):
        result = subprocess.run([sys.executable, str(LINT / "ste-lint.py"), "--selftest"],
                                capture_output=True, text=True, timeout=300)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
