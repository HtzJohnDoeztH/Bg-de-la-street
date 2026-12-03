import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import secret_scan  # noqa: E402


class SecretScanTests(unittest.TestCase):
    def test_skips_nested_repository(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            nested = root / "vendor" / "mrholmes"
            nested.mkdir(parents=True)
            (nested / ".git").write_text("gitdir: elsewhere\n", encoding="utf-8")
            (nested / "Configuration.ini").write_text(
                "public configuration\n", encoding="utf-8"
            )

            files = list(secret_scan.iter_files(["vendor/mrholmes"], root))

            self.assertEqual(files, [])

    def test_scans_repository_root_even_with_git_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".git").mkdir()
            (root / "notes.txt").write_text("public notes\n", encoding="utf-8")

            files = list(secret_scan.iter_files(["."], root))

            self.assertEqual(files, [root / "notes.txt"])


if __name__ == "__main__":
    unittest.main()
