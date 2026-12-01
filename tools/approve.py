"""Fill the human approval block of a prepared decision file.

This is the operator's step, not the agent's: run it yourself, read the
recommendation, and type ``approve``. The agent must never invoke it on its
own authority.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from aef.evaluation_engine import validate_evaluation_decisions  # noqa: E402
from tools.audit_log import utc_now  # noqa: E402
from tools.decide import PROTOCOL  # noqa: E402
from tools.session import atomic_write_json  # noqa: E402


class ApproveError(RuntimeError):
    """Raised when the pending document cannot be signed."""


def load_pending(path: Path) -> dict:
    with open(path, encoding="utf-8") as handle:
        document = json.load(handle)
    if document.get("protocol") != PROTOCOL:
        raise ApproveError(f"unexpected protocol: {document.get('protocol')!r}")
    decisions = document.get("decisions")
    if not isinstance(decisions, list) or not decisions:
        raise ApproveError("pending file has no decision")
    for entry in decisions:
        if entry.get("decision") != "approve":
            raise ApproveError("this tool only signs 'approve' decisions")
        if "approval" in entry:
            raise ApproveError(f"decision {entry.get('id')!r} is already signed")
    return document


def approved_path(pending: Path) -> Path:
    if pending.name == "pending.json":
        return pending.with_name("aef-evaluate.json")
    name = pending.name
    if name.endswith(".pending.json"):
        name = name[: -len(".pending.json")] + ".json"
    else:
        name = pending.stem + ".approved.json"
    return pending.with_name(name)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pending", help="approvals/<id>.pending.json")
    parser.add_argument("--actor", default="john-doe")
    parser.add_argument("--reason", default=None)
    parser.add_argument("--yes", action="store_true", help="skip the interactive confirmation (operator automation only)")
    parser.add_argument("--force", action="store_true", help="overwrite an existing signed file")
    args = parser.parse_args(argv)

    pending = Path(args.pending)
    try:
        document = load_pending(pending)
    except (OSError, json.JSONDecodeError, ApproveError) as exc:
        print(f"approve: {exc}", file=sys.stderr)
        return 2

    for entry in document["decisions"]:
        print(f"recommendation: {entry['recommendation_id']}")
        print(f"  evidence_digest: {entry['expected_evidence_digest']}")
        print(f"  current_evidence_digest: {entry['expected_current_evidence_digest']}")

    if not args.yes:
        answer = input("Type 'approve' to sign as human, anything else aborts: ").strip()
        if answer != "approve":
            print("aborted: no file written", file=sys.stderr)
            return 1

    if not args.actor.strip():
        print("approve: --actor must not be empty", file=sys.stderr)
        return 2
    approved_at = utc_now()
    reason = args.reason or f"Approved by {args.actor} at {approved_at}."
    for entry in document["decisions"]:
        entry["reason"] = reason
        entry["approval"] = {
            "approved": True,
            "source": "human",
            "actor": args.actor,
            "approved_at": approved_at,
        }

    try:
        validate_evaluation_decisions(document)
    except Exception as exc:  # noqa: BLE001 - reported verbatim
        print(f"approve: document rejected by AEF validation: {exc}", file=sys.stderr)
        return 2

    target = approved_path(pending)
    if target.exists() and not args.force:
        print(f"approve: signed file already exists: {target}", file=sys.stderr)
        return 2
    atomic_write_json(target, document)
    print(f"signed: {target}")
    print(f"dry-run: aef evaluate --decisions {target} --dry-run")
    print(f"apply:   aef evaluate --decisions {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
