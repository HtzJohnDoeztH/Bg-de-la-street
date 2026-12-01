import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aef.evaluation_engine import (  # noqa: E402
    APPROVE_FIELDS,
    InvalidEvaluationDecisionsError,
    validate_evaluation_decisions,
)
from tools import approve, decide  # noqa: E402

DIGEST = "sha256:" + "a" * 64
CURRENT = "sha256:" + "b" * 64
RECOMMENDATION = {
    "id": "promotion:career:global:L1:L2",
    "from_level": "L1",
    "to_level": "L2",
    "evidence_digest": DIGEST,
    "current_evidence_digest": CURRENT,
}


class DecideTests(unittest.TestCase):
    def test_build_decision_fields(self):
        decision = decide.build_decision(RECOMMENDATION, reason="reviewed")
        self.assertEqual(set(decision), APPROVE_FIELDS - {"approval"})
        self.assertEqual(decision["id"], "decision:" + RECOMMENDATION["id"])
        self.assertEqual(decision["expected_evidence_digest"], DIGEST)
        self.assertEqual(decision["expected_current_evidence_digest"], CURRENT)
        self.assertNotIn("approval", decision)

    def test_pending_document_has_no_approval(self):
        document = decide.build_pending([RECOMMENDATION])
        self.assertEqual(set(document), {"protocol", "decisions"})
        self.assertEqual(document["protocol"], "aef.evaluate/v1")
        self.assertNotIn("approval", document["decisions"][0])

    def test_missing_digest_rejected(self):
        with self.assertRaises(decide.DecideError):
            decide.build_decision({"id": "promotion:career:global:L1:L2"})

    def test_empty_batch_rejected(self):
        with self.assertRaises(decide.DecideError):
            decide.build_pending([])

    def test_unsigned_document_fails_validation(self):
        document = decide.build_pending([RECOMMENDATION])
        with self.assertRaises(InvalidEvaluationDecisionsError):
            validate_evaluation_decisions(document)

    def test_signed_document_passes_validation(self):
        document = decide.build_pending([RECOMMENDATION], reason="reviewed by operator")
        entry = document["decisions"][0]
        entry["approval"] = {
            "approved": True,
            "source": "human",
            "actor": "john-doe",
            "approved_at": "2026-12-01T10:00:00Z",
        }
        validate_evaluation_decisions(document)

    def test_approved_path_batch(self):
        pending = Path("approvals/pending.json")
        self.assertEqual(
            approve.approved_path(pending),
            Path("approvals/aef-evaluate.json"),
        )

    def test_approved_path_named(self):
        pending = Path("approvals/promotion-career-global-L1-L2.pending.json")
        self.assertEqual(
            approve.approved_path(pending),
            Path("approvals/promotion-career-global-L1-L2.json"),
        )


if __name__ == "__main__":
    unittest.main()
