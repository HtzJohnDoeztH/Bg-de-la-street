import json
import math
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import evidence  # noqa: E402


def make_envelope(**overrides):
    values = {
        "connector": "osv-dev",
        "capability": "query-package",
        "request": {
            "method": "POST",
            "url": "https://api.osv.dev/v1/query",
            "body": {"package": {"name": "requests", "ecosystem": "PyPI"}},
        },
        "status": 200,
        "content_type": "application/json",
        "payload": {"vulns": []},
        "byte_length": 13,
        "captured_at": "2026-12-03T00:00:00Z",
    }
    values.update(overrides)
    return evidence.build_envelope(**values)


class CanonicalJsonTests(unittest.TestCase):
    def test_key_order_is_irrelevant(self):
        left = evidence.canonical_json({"b": 1, "a": [2, 3]})
        right = evidence.canonical_json({"a": [2, 3], "b": 1})
        self.assertEqual(left, right)

    def test_unicode_is_kept_verbatim(self):
        self.assertEqual(evidence.canonical_json({"x": "é"}), '{"x":"é"}'.encode("utf-8"))

    def test_non_finite_is_rejected(self):
        with self.assertRaises(evidence.EvidenceError):
            evidence.canonical_json({"x": math.nan})

    def test_unsupported_type_is_rejected(self):
        with self.assertRaises(evidence.EvidenceError):
            evidence.canonical_json({"x": object()})


class IdentityTests(unittest.TestCase):
    def test_id_ignores_captured_at(self):
        first = make_envelope(captured_at="2026-12-03T00:00:00Z")
        second = make_envelope(captured_at="2026-12-04T10:20:30Z")
        self.assertEqual(first["evidence_id"], second["evidence_id"])

    def test_id_changes_with_payload(self):
        first = make_envelope()
        second = make_envelope(payload={"vulns": [{"id": "GHSA-x"}]})
        self.assertNotEqual(first["evidence_id"], second["evidence_id"])

    def test_id_changes_with_connector(self):
        first = make_envelope()
        second = make_envelope(connector="pypi-json-api")
        self.assertNotEqual(first["evidence_id"], second["evidence_id"])

    def test_validation_rejects_tampered_id(self):
        envelope = make_envelope()
        envelope["evidence_id"] = "ev_" + "0" * 64
        with self.assertRaises(evidence.EvidenceError):
            evidence.validate_envelope(envelope)


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.store = evidence.EvidenceStore(self.root)

    def test_write_is_idempotent_across_capture_times(self):
        first = make_envelope(captured_at="2026-12-03T00:00:00Z")
        second = make_envelope(captured_at="2026-12-05T00:00:00Z")
        self.assertEqual(self.store.write(first)["action"], "CHANGE")
        self.assertEqual(self.store.write(second)["action"], "NO_CHANGE")
        stored = json.loads(self.store.path_for(first).read_text(encoding="utf-8"))
        self.assertEqual(stored["captured_at"], "2026-12-03T00:00:00Z")
        self.assertEqual(len(self.store.paths()), 1)

    def test_conflicting_bytes_are_refused(self):
        envelope = make_envelope()
        self.store.write(envelope)
        self.store.path_for(envelope).write_text('{"junk": true}\n', encoding="utf-8")
        with self.assertRaises(evidence.EvidenceError) as caught:
            self.store.write(envelope)
        self.assertEqual(caught.exception.code, "evidence_conflict")

    def test_verify_detects_tampering(self):
        envelope = make_envelope()
        self.store.write(envelope)
        path = self.store.path_for(envelope)
        document = json.loads(path.read_text(encoding="utf-8"))
        document["payload"]["vulns"] = [{"id": "injected"}]
        path.write_text(json.dumps(document), encoding="utf-8")
        issues = self.store.verify()
        self.assertTrue(issues)
        self.assertEqual(issues[0]["path"], str(path.relative_to(self.root)))

    def test_verify_accepts_clean_store(self):
        self.store.write(make_envelope())
        self.assertEqual(self.store.verify(), [])

    def test_load_round_trip(self):
        envelope = make_envelope()
        self.store.write(envelope)
        self.assertEqual(self.store.load(envelope["evidence_id"]), envelope)


class DraftRecordTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.envelope = make_envelope()
        evidence.EvidenceStore(self.root).write(self.envelope)

    def test_draft_is_a_valid_record_submission(self):
        result = evidence.draft_record(
            self.root, self.envelope, context="Queried OSV for requests at R0."
        )
        document = json.loads((self.root / result["path"]).read_text(encoding="utf-8"))

        from aef import record_document

        validated = record_document.validate_record_submission(document)
        self.assertIsInstance(validated, dict)
        self.assertEqual(validated["protocol"], evidence.RECORD_PROTOCOL)
        self.assertEqual(validated["declared_by"]["kind"], "agent")
        item = validated["payload"]["evidence"][0]
        self.assertEqual(item["evidence_id"], self.envelope["evidence_id"])
        self.assertEqual(item["payload_sha256"], self.envelope["response"]["payload_sha256"])

    def test_draft_is_written_under_inputs(self):
        result = evidence.draft_record(self.root, self.envelope, context="context")
        self.assertTrue(result["path"].startswith("inputs/record-"))
        self.assertTrue((self.root / result["path"]).is_file())

    def test_draft_refuses_overwrite(self):
        evidence.draft_record(self.root, self.envelope, context="context")
        with self.assertRaises(evidence.EvidenceError) as caught:
            evidence.draft_record(self.root, self.envelope, context="context")
        self.assertEqual(caught.exception.code, "record_exists")

    def test_draft_refuses_persisted_record(self):
        records = self.root / ".agent" / "records"
        records.mkdir(parents=True)
        record_id = evidence._record_id_for(self.envelope)
        (records / f"{record_id}.json").write_text("{}", encoding="utf-8")
        with self.assertRaises(evidence.EvidenceError) as caught:
            evidence.draft_record(self.root, self.envelope, context="context")
        self.assertEqual(caught.exception.code, "record_already_persisted")

    def test_draft_rejects_bad_record_id(self):
        with self.assertRaises(evidence.EvidenceError):
            evidence.draft_record(self.root, self.envelope, context="context", record_id="Bad Id")

    def test_draft_requires_context(self):
        with self.assertRaises(evidence.EvidenceError):
            evidence.draft_record(self.root, self.envelope, context="   ")

    def test_draft_refuses_agent_state_output(self):
        with self.assertRaises(evidence.EvidenceError) as caught:
            evidence.draft_record(
                self.root, self.envelope, context="context",
                out=self.root / ".agent" / "sneaky.json",
            )
        self.assertEqual(caught.exception.code, "invalid_output_path")


if __name__ == "__main__":
    unittest.main()
