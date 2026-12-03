import contextlib
import io
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import bench  # noqa: E402


class BenchTests(unittest.TestCase):
    def test_cases_cover_every_declared_connector(self):
        cases = bench.load_cases()
        self.assertEqual(len(cases), 6)
        self.assertEqual(
            {case["connector"] for case in cases},
            {"osv-dev", "pypi-json-api", "github-advisories", "crt-sh", "dns-google", "github-profile"},
        )

    def test_default_bench_passes_offline(self):
        report = bench.run_bench()
        self.assertEqual(report["total"], 6)
        self.assertEqual(report["failed"], 0)
        self.assertEqual(report["passed"], 6)

    def test_case_filter(self):
        report = bench.run_bench(["crt-domain"])
        self.assertEqual(report["total"], 1)
        self.assertEqual(report["passed"], 1)
        self.assertEqual(report["cases"][0]["id"], "crt-domain")

    def test_unknown_case_is_rejected(self):
        with self.assertRaises(bench.BenchError):
            bench.run_bench(["missing"])

    def test_list_json(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = bench.main(["--list", "--json"])
        self.assertEqual(status, 0)
        document = json.loads(output.getvalue())
        self.assertEqual(len(document["cases"]), 6)


if __name__ == "__main__":
    unittest.main()
