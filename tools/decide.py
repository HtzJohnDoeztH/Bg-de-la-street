"""Prepare the human approval file for pending AEF promotion recommendations.

Never signs anything: it writes ``approvals/pending.json`` containing one
decision per pending recommendation, with the exact evidence digests from
``aef evaluate --list``. All decisions must go in one batch because applying
one promotion changes the digests the others were computed against.

The operator then runs ``tools/approve.py approvals/pending.json``, and
finally ``aef evaluate --decisions approvals/aef-evaluate.json``.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from tools.audit_log import utc_now  # noqa: E402
from tools.session import SessionError, atomic_write_json, find_project_root  # noqa: E402

PROTOCOL = "aef.evaluate/v1"
PENDING_NAME = "pending.json"
APPROVED_NAME = "aef-evaluate.json"
DEFAULT_REASON = "A completer par l'operateur avant signature."


class DecideError(RuntimeError):
    """Raised when pending recommendations cannot be prepared."""


def aef_command() -> list[str]:
    executable = shutil.which("aef")
    if executable:
        return [executable]
    local = Path.home() / ".local" / "bin" / "aef"
    if local.is_file():
        return [str(local)]
    return [sys.executable, "-m", "aef"]


def list_recommendations(root: Path) -> list[dict]:
    process = subprocess.run(
        aef_command() + ["--json", "evaluate", "--list"],
        cwd=root,
        capture_output=True,
        text=True,
    )
    try:
        document = json.loads(process.stdout)
    except json.JSONDecodeError as exc:
        raise DecideError(
            f"aef evaluate --list returned no JSON (exit {process.returncode}): {process.stderr.strip()}"
        ) from exc
    if not document.get("ok"):
        raise DecideError(f"aef evaluate --list failed: {document.get('error') or document.get('status')}")
    if document.get("status") == "BLOCKED":
        raise DecideError(f"aef evaluate blocked: {(document.get('meta') or {}).get('reason')}")
    return (document.get("result") or {}).get("recommendations", [])


def build_decision(recommendation: dict, *, reason: str = DEFAULT_REASON, decision: str = "approve") -> dict:
    required = ("id", "evidence_digest", "current_evidence_digest")
    missing = [key for key in required if not recommendation.get(key)]
    if missing:
        raise DecideError(f"recommendation missing field(s): {', '.join(missing)}")
    return {
        "id": f"decision:{recommendation['id']}",
        "recommendation_id": recommendation["id"],
        "decision": decision,
        "reason": reason,
        "expected_evidence_digest": recommendation["evidence_digest"],
        "expected_current_evidence_digest": recommendation["current_evidence_digest"],
    }


def build_pending(recommendations: list[dict], *, reason: str = DEFAULT_REASON) -> dict:
    if not recommendations:
        raise DecideError("no pending recommendation")
    decisions = [build_decision(rec, reason=reason) for rec in recommendations]
    if len({entry["id"] for entry in decisions}) != len(decisions):
        raise DecideError("duplicate decision id")
    return {"protocol": PROTOCOL, "decisions": decisions}


def path_for(root: Path, name: str) -> Path:
    return root / "approvals" / name


def prepare(root: Path, *, reason: str, force: bool, dry_run: bool) -> dict:
    approved_path = path_for(root, APPROVED_NAME)
    if approved_path.exists() and not force:
        return {"action": "already-approved", "path": str(approved_path), "recommendations": []}

    recommendations = list_recommendations(root)
    document = build_pending(recommendations, reason=reason)
    pending_path = path_for(root, PENDING_NAME)

    if dry_run:
        action = "would-write"
    else:
        atomic_write_json(pending_path, document)
        action = "written"

    return {
        "action": action,
        "path": str(pending_path),
        "approved_path": str(approved_path),
        "recommendations": [
            {
                "recommendation_id": rec["id"],
                "from_level": rec.get("from_level"),
                "to_level": rec.get("to_level"),
                "evidence_digest": rec.get("evidence_digest"),
            }
            for rec in recommendations
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=None)
    parser.add_argument("--reason", default=DEFAULT_REASON)
    parser.add_argument("--prepare", action="store_true", help="write approvals/pending.json (default)")
    parser.add_argument("--force", action="store_true", help="overwrite an existing pending or signed file")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--list", action="store_true", help="only print pending recommendations")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if args.list and args.prepare:
        print("decide: --list and --prepare are mutually exclusive", file=sys.stderr)
        return 2

    try:
        root = Path(args.root).resolve() if args.root else find_project_root()
        if args.list:
            payload = {
                "ok": True,
                "checked_at": utc_now(),
                "items": [
                    {key: rec.get(key) for key in ("id", "from_level", "to_level", "evidence_digest", "current_evidence_digest")}
                    for rec in list_recommendations(root)
                ],
            }
        else:
            payload = {"ok": True, "prepared_at": utc_now(), **prepare(root, reason=args.reason, force=args.force, dry_run=args.dry_run)}
    except (DecideError, SessionError, OSError) as exc:
        print(f"decide: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0
    if args.list:
        items = payload["items"]
        if not items:
            print("no pending recommendation")
        for item in items:
            print(f"{item['id']} ({item.get('from_level')} -> {item.get('to_level')})")
        return 0

    action = payload["action"]
    print(f"{action}: {payload.get('path')}")
    for item in payload["recommendations"]:
        print(f"  {item['recommendation_id']} ({item['from_level']} -> {item['to_level']})")
    if action in {"written", "would-write"}:
        print(f"sign with: python3 tools/approve.py {payload['path']}")
        print(f"then: aef evaluate --decisions {payload['approved_path']} --dry-run")
    return 0


if __name__ == "__main__":
    sys.exit(main())
