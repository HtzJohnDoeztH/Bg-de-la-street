import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import session  # noqa: E402

COMP = "test-comp"
BASE = {
    "cases": 0,
    "complex_cases": 0,
    "level": "L1",
    "probation": False,
    "recent_significant_errors": 0,
    "trust": None,
    "xp": 0,
}


def make_project(comp_id=COMP):
    root = Path(tempfile.mkdtemp())
    state = root / ".agent" / "state"
    state.mkdir(parents=True)
    (root / ".agent" / "manifest.json").write_text("{}", encoding="utf-8")
    (state / "career.json").write_text(json.dumps({**BASE, "status": "active"}), encoding="utf-8")
    competency = {**BASE, "id": comp_id, "title": "Test competency", "source": "declared"}
    (state / "competencies.json").write_text(json.dumps({comp_id: competency}), encoding="utf-8")
    (state / "evaluations.json").write_text(json.dumps({
        "schema_version": "1.0.0",
        "policy": {"mode": "adaptive", "every_tasks": None, "interval_days": None},
        "history": [],
        "promotion_recommendations": [],
    }), encoding="utf-8")
    return root


def task(competency=COMP, difficulty="D1", confidence=0.95, risk="R0"):
    return {"competency": competency, "difficulty": difficulty, "risk": risk, "confidence": confidence}


class SessionTests(unittest.TestCase):
    def test_ask_for_help_does_not_persist(self):
        root = make_project()
        before = (root / ".agent" / "state" / "career.json").read_bytes()
        run = session.run_task(root, task(confidence=0.50))
        self.assertEqual(run["result"]["status"], "ASK_FOR_HELP")
        self.assertFalse(run["run"]["persisted"])
        self.assertEqual((root / ".agent" / "state" / "career.json").read_bytes(), before)

    def test_completed_updates_career_and_trust(self):
        root = make_project()
        run = session.run_task(root, task(difficulty="D1"), reward=1)
        summary = session.summarize(run)
        self.assertEqual(summary["status"], "COMPLETED")
        self.assertTrue(summary["persisted"])
        self.assertEqual(summary["career"]["xp"], 2)
        self.assertEqual(summary["career"]["cases"], 1)
        self.assertAlmostEqual(summary["career"]["trust"], 0.77, places=4)
        persisted = json.loads((root / ".agent" / "state" / "career.json").read_text())
        self.assertEqual(persisted["cases"], 1)

    def test_failed_task_adds_case_without_xp(self):
        root = make_project()
        run = session.run_task(root, task(difficulty="D3"), reward=-1, successful=False)
        summary = session.summarize(run)
        self.assertEqual(summary["career"]["xp"], 0)
        self.assertEqual(summary["career"]["cases"], 1)
        self.assertAlmostEqual(summary["career"]["trust"], 0.72, places=4)

    def test_dry_run_does_not_persist(self):
        root = make_project()
        before = (root / ".agent" / "state" / "career.json").read_bytes()
        run = session.run_task(root, task(), persist=False)
        self.assertEqual(run["result"]["status"], "COMPLETED")
        self.assertFalse(run["run"]["persisted"])
        self.assertEqual((root / ".agent" / "state" / "career.json").read_bytes(), before)

    def test_unheld_lock_file_does_not_block(self):
        root = make_project()
        (root / ".agent" / "state" / ".workspace-mutation.lock").write_text("", encoding="utf-8")
        run = session.run_task(root, task())
        self.assertEqual(run["result"]["status"], "COMPLETED")

    def test_mutation_lock_blocks(self):
        import fcntl

        root = make_project()
        lock = root / ".agent" / "state" / ".workspace-mutation.lock"
        descriptor = open(lock, "w")
        self.addCleanup(descriptor.close)
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with self.assertRaises(session.SessionError):
            session.run_task(root, task())

    def test_unknown_competency_rejected(self):
        root = make_project()
        with self.assertRaises(session.SessionError):
            session.run_task(root, task(competency="nope"))

    def test_invalid_difficulty_rejected(self):
        root = make_project()
        with self.assertRaises(session.SessionError):
            session.run_task(root, task(difficulty="D9"))

    def test_ten_cases_produce_l2_recommendations(self):
        root = make_project()
        for _ in range(8):
            session.run_task(root, task(difficulty="D3", confidence=0.95), reward=1)
        for _ in range(2):
            session.run_task(root, task(difficulty="D2", confidence=0.95), reward=1)

        career = json.loads((root / ".agent" / "state" / "career.json").read_text())
        self.assertEqual(career["cases"], 10)
        self.assertEqual(career["xp"], 72)
        self.assertGreaterEqual(career["trust"], 0.80)

        evaluations = json.loads((root / ".agent" / "state" / "evaluations.json").read_text())
        recommendations = evaluations["promotion_recommendations"]
        self.assertEqual(len(recommendations), 2)
        scopes = {rec["scope"] for rec in recommendations}
        self.assertEqual(scopes, {"career", "competency"})
        for rec in recommendations:
            self.assertEqual(rec["status"], "pending")
            self.assertEqual(rec["from_level"], "L1")
            self.assertEqual(rec["to_level"], "L2")
            self.assertTrue(rec["evidence_digest"].startswith("sha256:"))


if __name__ == "__main__":
    unittest.main()
