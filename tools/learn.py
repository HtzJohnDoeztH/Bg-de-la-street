"""Inspect learning state and derive rules from eligible hypotheses.

AEF 2.0.0 exposes no CLI for rule derivation, so this driver calls
``aef.learning_lifecycle.derive_rule`` and persists knowledge through AEF's
workspace adapter. It never grants evidence, confirmation, or human validation:
rules are derived only from hypotheses that already satisfy AEF's gate.
"""

from __future__ import annotations

import argparse
import json
import sys
from copy import deepcopy
from pathlib import Path

from aef.filesystem import (
    apply_workspace,
    load_workspace,
    plan_workspace,
    workspace_mutation_lock,
)
from aef.learning_lifecycle import derive_rule
from aef.schema_validation import validate_persisted_knowledge

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from tools.session import find_project_root  # noqa: E402
from tools.workspace_lock import active_locks  # noqa: E402

KNOWLEDGE_PATH = ".agent/knowledge/knowledge.json"
MANIFEST_PATH = ".agent/manifest.json"
DEFAULT_MINIMUM_CONFIRMATIONS = 3


class LearnError(RuntimeError):
    """Raised when learning state cannot be read or safely mutated."""


def _project_files(root: str | Path) -> dict:
    try:
        current = load_workspace(root)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise LearnError(f"cannot read AEF workspace: {exc}") from exc
    files = current.get("files")
    if not isinstance(files, dict) or MANIFEST_PATH not in files or KNOWLEDGE_PATH not in files:
        raise LearnError("not an initialized AEF project (run aef init)")
    return current


def _validated_knowledge(current: dict) -> dict:
    knowledge = current["files"].get(KNOWLEDGE_PATH)
    if not isinstance(knowledge, dict):
        raise LearnError("persisted knowledge is not a JSON object")
    try:
        validate_persisted_knowledge(knowledge)
    except Exception as exc:  # noqa: BLE001 - surfaced as a typed learning failure
        raise LearnError(f"persisted knowledge is invalid: {exc}") from exc
    return knowledge


def _hypotheses(knowledge: dict) -> list[dict]:
    hypotheses = knowledge.get("hypotheses")
    if not isinstance(hypotheses, list):
        raise LearnError("knowledge.hypotheses must be a list")
    return hypotheses


def _rules(knowledge: dict) -> list[dict]:
    rules = knowledge.get("rules")
    if not isinstance(rules, list):
        raise LearnError("knowledge.rules must be a list")
    return rules


def _confirmations(hypothesis: dict) -> int:
    value = hypothesis.get("confirmations", 0)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return 0
    return value


def eligibility(hypothesis: dict, minimum_confirmations: int = DEFAULT_MINIMUM_CONFIRMATIONS) -> tuple[bool, str]:
    if hypothesis.get("explicit_human_validation") is True:
        return True, "explicit_human_validation"
    confirmations = _confirmations(hypothesis)
    if confirmations >= minimum_confirmations:
        return True, f"confirmations>={minimum_confirmations}"
    return False, (
        f"needs explicit_human_validation or confirmations>={minimum_confirmations} "
        f"(has {confirmations})"
    )


def normalize_hypothesis_id(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise LearnError("hypothesis id must be a non-empty string")
    value = value.strip()
    return value if value.startswith("hypothesis:") else f"hypothesis:{value}"


def summarize_knowledge(knowledge: dict, minimum_confirmations: int = DEFAULT_MINIMUM_CONFIRMATIONS) -> dict:
    hypotheses = _hypotheses(knowledge)
    eligible = []
    ineligible = []
    for hypothesis in hypotheses:
        is_eligible, reason = eligibility(hypothesis, minimum_confirmations)
        item = {
            "id": hypothesis.get("id"),
            "pattern_key": hypothesis.get("pattern_key"),
            "status": hypothesis.get("status"),
            "confirmations": _confirmations(hypothesis),
            "explicit_human_validation": hypothesis.get("explicit_human_validation") is True,
            "eligible": is_eligible,
            "reason": reason,
        }
        (eligible if is_eligible else ineligible).append(item)

    rules = _rules(knowledge)
    return {
        "counts": {
            "signals": len(knowledge.get("signals") or []),
            "observations": len(knowledge.get("observations") or []),
            "hypotheses": len(hypotheses),
            "eligible_hypotheses": len(eligible),
            "rules": len(rules),
            "principles": len(knowledge.get("principles") or []),
            "mistakes": len(knowledge.get("mistakes") or []),
        },
        "eligible_hypotheses": eligible,
        "ineligible_hypotheses": ineligible,
        "rules": [
            {
                "id": rule.get("id"),
                "status": rule.get("status"),
                "pattern_key": rule.get("pattern_key"),
                "derived_from": rule.get("derived_from"),
            }
            for rule in rules
        ],
        "minimum_confirmations": minimum_confirmations,
    }


def status(root: str | Path, *, minimum_confirmations: int = DEFAULT_MINIMUM_CONFIRMATIONS) -> dict:
    _validate_minimum(minimum_confirmations)
    current = _project_files(root)
    knowledge = _validated_knowledge(current)
    return {"ok": True, "knowledge_path": KNOWLEDGE_PATH, **summarize_knowledge(knowledge, minimum_confirmations)}


def _validate_minimum(minimum_confirmations: int) -> None:
    if (
        isinstance(minimum_confirmations, bool)
        or not isinstance(minimum_confirmations, int)
        or minimum_confirmations < 1
    ):
        raise LearnError("minimum confirmations must be a positive integer")


def _select_hypotheses(
    hypotheses: list[dict],
    *,
    hypothesis_ids: list[str] | None,
    all_eligible: bool,
    minimum_confirmations: int,
) -> tuple[list[dict], list[dict]]:
    if bool(hypothesis_ids) == bool(all_eligible):
        raise LearnError("choose exactly one of --all or one or more --hypothesis")

    by_id = {hypothesis.get("id"): hypothesis for hypothesis in hypotheses}
    selected = []
    skipped = []

    if all_eligible:
        for hypothesis in hypotheses:
            is_eligible, reason = eligibility(hypothesis, minimum_confirmations)
            if is_eligible:
                selected.append(hypothesis)
            else:
                skipped.append({"id": hypothesis.get("id"), "reason": reason})
        return selected, skipped

    seen = set()
    for raw in hypothesis_ids or []:
        hypothesis_id = normalize_hypothesis_id(raw)
        if hypothesis_id in seen:
            continue
        seen.add(hypothesis_id)
        hypothesis = by_id.get(hypothesis_id)
        if hypothesis is None:
            raise LearnError(f"unknown hypothesis: {hypothesis_id}")
        is_eligible, reason = eligibility(hypothesis, minimum_confirmations)
        if not is_eligible:
            raise LearnError(f"hypothesis {hypothesis_id} is not eligible: {reason}")
        selected.append(hypothesis)
    return selected, skipped


def derive_rules(
    root: str | Path,
    *,
    hypothesis_ids: list[str] | None = None,
    all_eligible: bool = False,
    minimum_confirmations: int = DEFAULT_MINIMUM_CONFIRMATIONS,
    dry_run: bool = True,
) -> dict:
    _validate_minimum(minimum_confirmations)
    root = Path(root).resolve()
    locks = active_locks(root)
    if locks:
        raise LearnError(f"workspace mutation locked by: {', '.join(locks)}")

    with workspace_mutation_lock(root):
        current = _project_files(root)
        knowledge = _validated_knowledge(current)
        hypotheses = _hypotheses(knowledge)
        rules = deepcopy(_rules(knowledge))
        selected, skipped = _select_hypotheses(
            hypotheses,
            hypothesis_ids=hypothesis_ids,
            all_eligible=all_eligible,
            minimum_confirmations=minimum_confirmations,
        )

        existing_rule_ids = {rule.get("id") for rule in rules}
        items = []
        for hypothesis in selected:
            hypothesis_id = hypothesis["id"]
            before_rules = deepcopy(rules)
            derivation_status, rules, rule_id = derive_rule(
                hypotheses,
                rules,
                hypothesis_id=hypothesis_id,
                minimum_confirmations=minimum_confirmations,
            )
            if derivation_status == "NOT_FOUND":
                raise LearnError(f"derive_rule could not find {hypothesis_id}")
            if derivation_status == "INSUFFICIENT_EVIDENCE":
                raise LearnError(f"derive_rule rejected {hypothesis_id} as ineligible")
            if rule_id is None:
                raise LearnError(f"derive_rule returned no rule id for {hypothesis_id}")
            if derivation_status == "NO_CHANGE":
                action = "UNCHANGED"
            elif rule_id in existing_rule_ids:
                action = "UPDATED"
            else:
                action = "CREATED"
            items.append(
                {
                    "hypothesis_id": hypothesis_id,
                    "rule_id": rule_id,
                    "action": action,
                    "derivation_status": derivation_status,
                    "changed": before_rules != rules,
                }
            )

        next_knowledge = deepcopy(knowledge)
        next_knowledge["rules"] = rules
        try:
            validate_persisted_knowledge(next_knowledge)
        except Exception as exc:  # noqa: BLE001 - no partial persistence
            raise LearnError(f"derived knowledge is invalid: {exc}") from exc

        desired = deepcopy(current)
        desired.setdefault("files", {})
        desired["files"][KNOWLEDGE_PATH] = next_knowledge
        status_value = "NO_CHANGE" if next_knowledge == knowledge else "CHANGE"

        if dry_run or status_value == "NO_CHANGE":
            diff = plan_workspace(current, desired)
        else:
            diff = apply_workspace(root, current, desired)

    return {
        "ok": True,
        "dry_run": dry_run,
        "status": status_value,
        "knowledge_path": KNOWLEDGE_PATH,
        "minimum_confirmations": minimum_confirmations,
        "items": items,
        "skipped": skipped,
        "diff": diff,
        "counts": summarize_knowledge(next_knowledge, minimum_confirmations)["counts"],
    }


def _print_status(payload: dict) -> None:
    counts = payload["counts"]
    print(
        "knowledge: "
        f"{counts['signals']} signals, {counts['observations']} observations, "
        f"{counts['hypotheses']} hypotheses ({counts['eligible_hypotheses']} eligible), "
        f"{counts['rules']} rules"
    )
    for item in payload["eligible_hypotheses"]:
        print(f"  eligible {item['id']} ({item['reason']})")
    for item in payload["ineligible_hypotheses"]:
        print(f"  blocked  {item['id']} ({item['reason']})")
    for rule in payload["rules"]:
        print(f"  rule     {rule['id']} <- {rule['derived_from']}")


def _print_derivation(payload: dict) -> None:
    prefix = "would derive" if payload["dry_run"] else "derived"
    if not payload["items"]:
        print("no eligible hypothesis selected; nothing to derive")
    else:
        print(f"{prefix} {len(payload['items'])} rule(s) ({payload['status']})")
    for item in payload["items"]:
        print(f"  {item['action']}: {item['rule_id']} <- {item['hypothesis_id']}")
    for item in payload["skipped"]:
        print(f"  skipped: {item['id']} ({item['reason']})")
    if payload["items"]:
        print(f"knowledge: {payload['knowledge_path']}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    status_parser = commands.add_parser("status", help="show learning counts and eligible hypotheses")
    status_parser.add_argument("--root", default=None, help="project root (default: auto-detect)")
    status_parser.add_argument("--json", action="store_true")
    status_parser.add_argument("--minimum-confirmations", type=int, default=DEFAULT_MINIMUM_CONFIRMATIONS)

    derive_parser = commands.add_parser("derive-rules", help="derive rules from eligible hypotheses")
    derive_parser.add_argument("--root", default=None, help="project root (default: auto-detect)")
    derive_parser.add_argument("--json", action="store_true")
    derive_parser.add_argument("--hypothesis", action="append", default=[], help="hypothesis id (repeatable)")
    derive_parser.add_argument("--all", action="store_true", help="derive every eligible hypothesis")
    derive_parser.add_argument("--minimum-confirmations", type=int, default=DEFAULT_MINIMUM_CONFIRMATIONS)
    derive_parser.add_argument("--dry-run", action="store_true", help="compute without writing knowledge")
    args = parser.parse_args(argv)

    try:
        root = Path(args.root).resolve() if args.root else find_project_root()
        if args.command == "status":
            payload = status(root, minimum_confirmations=args.minimum_confirmations)
        else:
            payload = derive_rules(
                root,
                hypothesis_ids=args.hypothesis,
                all_eligible=args.all,
                minimum_confirmations=args.minimum_confirmations,
                dry_run=args.dry_run,
            )
    except (LearnError, OSError) as exc:
        print(f"learn: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True))
    elif args.command == "status":
        _print_status(payload)
    else:
        _print_derivation(payload)
    return 0


if __name__ == "__main__":
    sys.exit(main())
