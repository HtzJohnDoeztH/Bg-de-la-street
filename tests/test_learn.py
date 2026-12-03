import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aef.schema_validation import validate_persisted_knowledge  # noqa: E402
from tools import learn  # noqa: E402


def hypothesis(hypothesis_id, *, explicit=False, confirmations=0):
    return {
        "id": f"hypothesis:{hypothesis_id}",
        "type": "hypothesis",
        "status": "candidate",
        "pattern_key": hypothesis_id,
        "evidence_ids": [f"observation:{hypothesis_id}"],
        "confirmations": confirmations,
        "explicit_human_validation": explicit,
    }


def make_project():
    root = Path(tempfile.mkdtemp())
    knowledge_dir = root / ".agent" / "knowledge"
    knowledge_dir.mkdir(parents=True)
    (root / ".agent" / "manifest.json").write_text(
        json.dumps({"framework": "aef", "schema_version": "1.0.0"}),
        encoding="utf-8",
    )
    knowledge = {
        "signals": [],
        "observations": [],
        "hypotheses": [
            hypothesis("validated", explicit=True),
            hypothesis("confirmed", confirmations=3),
            hypothesis("candidate", confirmations=2),
        ],
        "rules": [],
        "principles": [],
        "mistakes": [],
    }
    (knowledge_dir / "knowledge.json").write_text(
        json.dumps(knowledge, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return root, knowledge_dir / "knowledge.json"


def read_knowledge(path):
    return json.loads(path.read_text(encoding="utf-8"))


class LearnTests(unittest.TestCase):
    def test_status_lists_eligible_and_ineligible(self):
        root, _ = make_project()
        payload = learn.status(root)
        self.assertEqual(payload["counts"]["hypotheses"], 3)
        self.assertEqual(payload["counts"]["eligible_hypotheses"], 2)
        eligible = {item["id"] for item in payload["eligible_hypotheses"]}
        self.assertEqual(eligible, {"hypothesis:validated", "hypothesis:confirmed"})
        self.assertEqual(payload["ineligible_hypotheses"][0]["id"], "hypothesis:candidate")

    def test_dry_run_reports_change_without_writing(self):
        root, path = make_project()
        before = path.read_bytes()
        payload = learn.derive_rules(root, all_eligible=True, dry_run=True)
        self.assertEqual(payload["status"], "CHANGE")
        self.assertTrue(payload["dry_run"])
        self.assertEqual(len(payload["items"]), 2)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(payload["skipped"][0]["id"], "hypothesis:candidate")

    def test_derive_all_writes_valid_rules(self):
        root, path = make_project()
        payload = learn.derive_rules(root, all_eligible=True, dry_run=False)
        self.assertEqual(payload["status"], "CHANGE")
        self.assertFalse(payload["dry_run"])
        knowledge = read_knowledge(path)
        validate_persisted_knowledge(knowledge)
        rules = {rule["id"]: rule for rule in knowledge["rules"]}
        self.assertEqual(set(rules), {"rule:validated", "rule:confirmed"})
        self.assertEqual(rules["rule:validated"]["status"], "active")
        self.assertEqual(rules["rule:validated"]["derived_from"], "hypothesis:validated")
        self.assertTrue(rules["rule:validated"]["explicit_human_validation"])
        self.assertEqual(rules["rule:confirmed"]["confirmations"], 3)

    def test_second_derivation_is_no_change(self):
        root, path = make_project()
        learn.derive_rules(root, all_eligible=True, dry_run=False)
        before = path.read_bytes()
        payload = learn.derive_rules(root, all_eligible=True, dry_run=False)
        self.assertEqual(payload["status"], "NO_CHANGE")
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual({item["action"] for item in payload["items"]}, {"UNCHANGED"})

    def test_explicit_ineligible_hypothesis_is_rejected_without_partial_write(self):
        root, path = make_project()
        before = path.read_bytes()
        with self.assertRaises(learn.LearnError):
            learn.derive_rules(
                root,
                hypothesis_ids=["validated", "candidate"],
                dry_run=False,
            )
        self.assertEqual(path.read_bytes(), before)

    def test_unknown_hypothesis_is_rejected(self):
        root, _ = make_project()
        with self.assertRaises(learn.LearnError):
            learn.derive_rules(root, hypothesis_ids=["missing"], dry_run=False)

    def test_lock_blocks_mutation(self):
        import fcntl

        root, _ = make_project()
        lock = root / ".agent" / "state" / ".workspace-mutation.lock"
        lock.parent.mkdir(parents=True, exist_ok=True)
        descriptor = open(lock, "w")
        self.addCleanup(descriptor.close)
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with self.assertRaises(learn.LearnError):
            learn.derive_rules(root, all_eligible=True, dry_run=False)

    def test_invalid_minimum_rejected(self):
        root, _ = make_project()
        with self.assertRaises(learn.LearnError):
            learn.derive_rules(root, all_eligible=True, minimum_confirmations=0, dry_run=True)

    def test_cli_status_json_accepts_root_after_command(self):
        root, _ = make_project()
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = learn.main(["status", "--root", str(root), "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["counts"]["eligible_hypotheses"], 2)


if __name__ == "__main__":
    unittest.main()
