"""Record one real task outcome through the AEF lifecycle.

The task spec is a JSON object with ``competency``, ``difficulty`` (D1-D5),
``risk`` (R0-R4) and ``confidence`` (0-1), plus optional lifecycle flags such
as ``missing_material_info``, ``conflicting_sources``, ``irreversible``,
``tool_anomaly`` and ``exploration_mode``.

Exit codes: 0 completed, 3 needs help or approval (nothing persisted),
2 invalid input, 1 workspace error.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from tools.audit_log import append_event, new_run_id, utc_now  # noqa: E402
from tools.session import (  # noqa: E402
    SessionError,
    find_project_root,
    run_task,
    summarize,
)


def load_task(path: str) -> dict:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--task", required=True, help="task spec JSON file")
    parser.add_argument("--reward", type=int, default=1, choices=[2, 1, 0, -1, -2, -3])
    parser.add_argument("--failed", action="store_true", help="task was not successful (no XP)")
    parser.add_argument("--dry-run", action="store_true", help="compute but do not persist state")
    parser.add_argument("--root", default=None, help="project root (default: auto-detect)")
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--notes", default=None, help="short human note stored in the journal")
    parser.add_argument("--no-journal", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        root = Path(args.root).resolve() if args.root else find_project_root()
        task = load_task(args.task)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"train: cannot read task spec: {exc}", file=sys.stderr)
        return 2

    run_id = args.run_id or new_run_id(f"train-{task.get('competency', 'task') if isinstance(task, dict) else 'task'}")

    try:
        run = run_task(
            root,
            task,
            reward=args.reward,
            successful=not args.failed,
            persist=not args.dry_run,
        )
    except SessionError as exc:
        print(f"train: {exc}", file=sys.stderr)
        return 2

    summary = summarize(run)
    summary["run_id"] = run_id
    summary["dry_run"] = args.dry_run
    summary["recorded_at"] = utc_now()

    if not args.no_journal:
        append_event(
            root,
            run_id,
            "task.outcome",
            notes=args.notes,
            dry_run=args.dry_run,
            task=run["run"]["task"],
            reward=args.reward,
            successful=not args.failed,
            status=summary["status"],
            career=summary["career"],
            new_recommendations=summary["new_recommendations"],
        )

    if args.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        career = summary["career"]
        state = summary["competency_state"]
        print(f"{summary['status']} {summary['competency']} (reward {args.reward})")
        print(f"  career   L{career['level'][1:]} xp={career['xp']} cases={career['cases']} trust={career['trust']}")
        print(f"  competency {state['level']} xp={state['xp']} cases={state['cases']} trust={state['trust']}")
        if summary["status"] == "COMPLETED":
            readiness = summary["career_readiness"] or {}
            if readiness.get("eligible"):
                print(f"  ready for {readiness['target']} — run: python3 tools/decide.py --prepare")
            else:
                print("  not ready: " + ", ".join(readiness.get("reasons", [])))
        for rec in summary["new_recommendations"]:
            print(f"  new recommendation: {rec}")
        print(f"  journal: runs/{run_id}/events.jsonl")

    return 0 if summary["status"] == "COMPLETED" else 3


if __name__ == "__main__":
    sys.exit(main())
