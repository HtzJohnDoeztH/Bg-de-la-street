import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import connectors, evidence  # noqa: E402


class FakeHeaders:
    def __init__(self, content_type):
        self.content_type = content_type

    def get(self, name, default=None):
        if name.lower() == "content-type":
            return self.content_type
        return default


class FakeResponse:
    def __init__(self, body, *, url, status=200, content_type="application/json"):
        self.body = body
        self.url = url
        self.status = status
        self.headers = FakeHeaders(content_type)
        self.closed = False

    def read(self, size=-1):
        if size is None or size < 0:
            return self.body
        return self.body[:size]

    def geturl(self):
        return self.url

    def close(self):
        self.closed = True


def make_project():
    root = Path(tempfile.mkdtemp())
    (root / "policy").mkdir()
    shutil.copy(ROOT / "policy" / "scope.json", root / "policy" / "scope.json")
    return root


def static_opener(body, *, url, status=200, content_type="application/json"):
    def opener(request, timeout):
        return FakeResponse(body, url=url, status=status, content_type=content_type)

    return opener


class RequestTests(unittest.TestCase):
    def test_osv_builds_post_body(self):
        request = connectors.build_request("osv-dev", package="requests", version="2.31.0")
        self.assertEqual(request["method"], "POST")
        self.assertEqual(request["url"], "https://api.osv.dev/v1/query")
        self.assertEqual(
            request["body"],
            {"package": {"name": "requests", "ecosystem": "PyPI"}, "version": "2.31.0"},
        )

    def test_pypi_paths(self):
        without = connectors.build_request("pypi-json-api", package="requests")
        with_version = connectors.build_request("pypi-json-api", package="requests", version="2.31.0")
        self.assertEqual(without["url"], "https://pypi.org/pypi/requests/json")
        self.assertEqual(with_version["url"], "https://pypi.org/pypi/requests/2.31.0/json")

    def test_github_query_is_scoped_to_pypi(self):
        request = connectors.build_request("github-advisories", package="requests")
        self.assertIn("ecosystem=pypi", request["url"])
        self.assertIn("affects=requests", request["url"])

    def test_github_rejects_version_filter(self):
        with self.assertRaises(connectors.ConnectorError) as caught:
            connectors.build_request("github-advisories", package="requests", version="2.31.0")
        self.assertEqual(caught.exception.code, "unsupported-option")

    def test_package_validation(self):
        for bad in ("../etc", "a/b", "", "-bad"):
            with self.assertRaises(connectors.ConnectorError):
                connectors.build_request("pypi-json-api", package=bad)

    def test_ecosystem_is_pypi_only(self):
        with self.assertRaises(connectors.ConnectorError) as caught:
            connectors.build_request("osv-dev", package="requests", ecosystem="npm")
        self.assertEqual(caught.exception.code, "ecosystem-not-allowed")

    def test_declared_connectors(self):
        ids = {row["id"] for row in connectors.describe_connectors()}
        self.assertEqual(ids, {"osv-dev", "pypi-json-api", "github-advisories"})


class CollectTests(unittest.TestCase):
    def setUp(self):
        self.root = make_project()

    def test_osv_capture_is_stored(self):
        result = connectors.collect(
            self.root, "osv-dev", package="requests",
            opener=static_opener(b'{"vulns": []}', url="https://api.osv.dev/v1/query"),
        )
        self.assertEqual(result["action"], "CHANGE")
        self.assertEqual(result["status"], 200)
        path = self.root / result["path"]
        self.assertTrue(path.is_file())
        envelope = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(envelope["payload"], {"vulns": []})
        self.assertEqual(envelope["request"]["method"], "POST")
        self.assertTrue(path.parent.name == "osv-dev")

    def test_replay_is_no_change(self):
        opener = static_opener(b'{"vulns": []}', url="https://api.osv.dev/v1/query")
        first = connectors.collect(self.root, "osv-dev", package="requests", opener=opener)
        second = connectors.collect(self.root, "osv-dev", package="requests", opener=opener)
        self.assertEqual(first["action"], "CHANGE")
        self.assertEqual(second["action"], "NO_CHANGE")
        self.assertEqual(len(list((self.root / "evidence").rglob("*.json"))), 1)

    def test_dry_run_never_fetches(self):
        def forbidden(request, timeout):
            raise AssertionError("dry run must not open the network")

        result = connectors.collect(
            self.root, "github-advisories", package="requests", opener=forbidden, dry_run=True
        )
        self.assertEqual(result["action"], "DRY_RUN")
        self.assertFalse((self.root / "evidence").exists())

    def test_url_outside_scope_is_denied_before_fetch(self):
        def forbidden(request, timeout):
            raise AssertionError("denied request must not open the network")

        request = {
            "method": "GET",
            "url": "https://evil.example/advisories",
            "body": None,
            "headers": {},
        }
        with mock.patch.object(connectors, "build_request", return_value=request):
            with self.assertRaises(connectors.ConnectorError) as caught:
                connectors.collect(
                    self.root, "github-advisories", package="requests", opener=forbidden
                )
        self.assertEqual(caught.exception.code, "preflight-denied")

    def test_redirect_outside_scope_is_denied(self):
        opener = static_opener(b"{}", url="https://evil.example/steal")
        with self.assertRaises(connectors.ConnectorError) as caught:
            connectors.collect(self.root, "pypi-json-api", package="requests", opener=opener)
        self.assertEqual(caught.exception.code, "redirect-outside-allowlist")
        self.assertFalse((self.root / "evidence").exists())

    def test_oversized_response_is_refused(self):
        opener = static_opener(b"x" * 128, url="https://pypi.org/pypi/requests/json")
        with self.assertRaises(connectors.ConnectorError) as caught:
            connectors.collect(
                self.root, "pypi-json-api", package="requests", opener=opener, max_bytes=32
            )
        self.assertEqual(caught.exception.code, "response-too-large")
        self.assertFalse((self.root / "evidence").exists())

    def test_non_json_payload_is_wrapped(self):
        opener = static_opener(
            b"hello", url="https://pypi.org/pypi/requests/json", content_type="text/plain"
        )
        result = connectors.collect(
            self.root, "pypi-json-api", package="requests", opener=opener
        )
        envelope = json.loads((self.root / result["path"]).read_text(encoding="utf-8"))
        self.assertEqual(envelope["payload"]["encoding"], "utf-8")
        self.assertEqual(envelope["payload"]["text"], "hello")

    def test_http_error_status_is_evidence(self):
        opener = static_opener(
            b'{"message": "Not Found"}',
            url="https://pypi.org/pypi/no-such-package/json",
            status=404,
        )
        result = connectors.collect(
            self.root, "pypi-json-api", package="no-such-package", opener=opener
        )
        self.assertEqual(result["action"], "CHANGE")
        self.assertEqual(result["status"], 404)

    def test_draft_record_end_to_end(self):
        result = connectors.collect(
            self.root, "osv-dev", package="requests",
            opener=static_opener(b'{"vulns": []}', url="https://api.osv.dev/v1/query"),
            draft_context="Queried OSV for requests at R0.",
        )
        self.assertIn("record", result)
        document = json.loads((self.root / result["record"]["path"]).read_text(encoding="utf-8"))

        from aef import record_document

        record_document.validate_record_submission(document)
        self.assertEqual(document["payload"]["evidence"][0]["connector"], "osv-dev")
        self.assertFalse((self.root / ".agent" / "records").exists())

    def test_audit_journal_is_append_only_and_ignored(self):
        connectors.collect(
            self.root, "osv-dev", package="requests",
            opener=static_opener(b'{"vulns": []}', url="https://api.osv.dev/v1/query"),
        )
        events = list((self.root / "runs").rglob("events.jsonl"))
        self.assertEqual(len(events), 1)
        line = json.loads(events[0].read_text(encoding="utf-8").splitlines()[0])
        self.assertEqual(line["kind"], "connector.fetch")


if __name__ == "__main__":
    unittest.main()
