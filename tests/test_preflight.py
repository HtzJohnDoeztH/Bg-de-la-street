import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import preflight  # noqa: E402

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.policy = preflight.load_policy(ROOT)
        self.tmp = Path(tempfile.mkdtemp())

    def write_auth(self, **overrides):
        document = {
            "approved": True,
            "source": "human",
            "actor": "john-doe",
            "approved_at": "2026-12-01T10:00:00Z",
            "expires_at": "2026-12-31T00:00:00Z",
            "scope": {"kind": "domain", "value": "pypi.org"},
            "max_risk": "R1",
        }
        document.update(overrides)
        path = self.tmp / "auth.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        return preflight.load_authorization(path)

    def test_default_r0_domain_allowed(self):
        verdict = preflight.check(self.policy, kind="domain", target="pypi.org", risk="R0", now=NOW)
        self.assertTrue(verdict["allowed"], verdict["reasons"])

    def test_unknown_domain_denied(self):
        verdict = preflight.check(self.policy, kind="domain", target="evil.example", risk="R0", now=NOW)
        self.assertFalse(verdict["allowed"])
        self.assertIn("target-outside-allowlist", verdict["reasons"])

    def test_url_normalized(self):
        verdict = preflight.check(
            self.policy, kind="url", target="https://api.osv.dev/v1/query", risk="R0", now=NOW
        )
        self.assertTrue(verdict["allowed"], verdict["reasons"])

    def test_r1_without_authorization_denied(self):
        verdict = preflight.check(self.policy, kind="domain", target="pypi.org", risk="R1", now=NOW)
        self.assertFalse(verdict["allowed"])
        self.assertIn("risk-exceeds-granted-without-authorization", verdict["reasons"])

    def test_r1_with_valid_authorization_allowed(self):
        verdict = preflight.check(
            self.policy, kind="domain", target="pypi.org", risk="R1",
            authorization=self.write_auth(), now=NOW,
        )
        self.assertTrue(verdict["allowed"], verdict["reasons"])
        self.assertTrue(verdict["authorization_used"])

    def test_expired_authorization_denied(self):
        verdict = preflight.check(
            self.policy, kind="domain", target="pypi.org", risk="R1",
            authorization=self.write_auth(expires_at="2026-11-01T00:00:00Z"), now=NOW,
        )
        self.assertFalse(verdict["allowed"])
        self.assertIn("authorization-expired", verdict["reasons"])

    def test_authorization_without_expiry_denied(self):
        verdict = preflight.check(
            self.policy, kind="domain", target="pypi.org", risk="R1",
            authorization=self.write_auth(expires_at=None), now=NOW,
        )
        self.assertFalse(verdict["allowed"])
        self.assertIn("authorization-no-expiry", verdict["reasons"])

    def test_authorization_scope_mismatch_denied(self):
        verdict = preflight.check(
            self.policy, kind="domain", target="github.com", risk="R1",
            authorization=self.write_auth(), now=NOW,
        )
        self.assertFalse(verdict["allowed"])
        self.assertIn("authorization-scope-mismatch", verdict["reasons"])

    def test_package_allowed(self):
        verdict = preflight.check(self.policy, kind="package", target="requests", risk="R0", now=NOW)
        self.assertTrue(verdict["allowed"], verdict["reasons"])

    def make_lock(self):
        import fcntl

        root = Path(tempfile.mkdtemp())
        lock = root / ".agent" / "state" / ".workspace-mutation.lock"
        lock.parent.mkdir(parents=True)
        descriptor = open(lock, "w")
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.addCleanup(descriptor.close)
        return root

    def test_mutation_lock_held_denied(self):
        verdict = preflight.check(
            self.policy, kind="domain", target="pypi.org", risk="R0",
            for_mutation=True, root=self.make_lock(), now=NOW,
        )
        self.assertFalse(verdict["allowed"])
        self.assertIn("workspace-mutation-lock-present", verdict["reasons"])

    def test_mutation_lock_file_alone_allowed(self):
        root = Path(tempfile.mkdtemp())
        lock = root / ".agent" / "state" / ".workspace-mutation.lock"
        lock.parent.mkdir(parents=True)
        lock.write_text("", encoding="utf-8")
        verdict = preflight.check(
            self.policy, kind="domain", target="pypi.org", risk="R0",
            for_mutation=True, root=root, now=NOW,
        )
        self.assertTrue(verdict["allowed"], verdict["reasons"])


if __name__ == "__main__":
    unittest.main()
