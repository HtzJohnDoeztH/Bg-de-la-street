"""Preflight gate: scope, risk level and authorization before any target work.

Every connector or benchmark run must pass ``check`` first. The agent never
raises its own granted risk level; only ``policy/scope.json`` plus a signed
authorization record can widen it, and those stay under human control.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from tools.workspace_lock import active_locks  # noqa: E402

RISK_ORDER = ["R0", "R1", "R2", "R3", "R4"]


def risk_rank(risk: str) -> int:
    if risk not in RISK_ORDER:
        raise ValueError(f"unknown risk level: {risk!r}")
    return RISK_ORDER.index(risk)


def normalize_target(kind: str, value: str) -> str:
    value = value.strip().lower()
    if kind == "url" or "://" in value:
        value = urlparse(value if "://" in value else f"//{value}").hostname or ""
    if kind in {"domain", "url"}:
        value = value.split("/")[0].split(":")[0].rstrip(".")
    return value


def target_matches(allowed: str, target: str) -> bool:
    allowed = allowed.lower().rstrip(".")
    return target == allowed or target.endswith("." + allowed)


def load_policy(root: str | Path) -> dict:
    path = Path(root) / "policy" / "scope.json"
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def load_authorization(path: str | Path | None) -> dict | None:
    if not path:
        return None
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def authorization_covers(auth: dict, *, kind: str, target: str, risk: str, now: datetime) -> list[str]:
    problems = []
    if auth.get("approved") is not True:
        problems.append("authorization-not-approved")
    if auth.get("source") != "human":
        problems.append("authorization-source-not-human")
    if not auth.get("actor"):
        problems.append("authorization-actor-missing")
    if not auth.get("approved_at"):
        problems.append("authorization-approved-at-missing")
    scope = auth.get("scope") or {}
    scope_kind = scope.get("kind", "any")
    scope_value = normalize_target(scope.get("value", "*"), scope.get("value", "*"))
    if scope_kind not in {"any", kind}:
        problems.append("authorization-scope-kind-mismatch")
    elif scope_value not in {"*", ""} and not target_matches(scope_value, target):
        problems.append("authorization-scope-mismatch")
    try:
        granted = auth.get("max_risk", "R0")
        if risk_rank(risk) > risk_rank(granted):
            problems.append("authorization-risk-too-low")
    except ValueError:
        problems.append("authorization-risk-invalid")
    expires_at = auth.get("expires_at")
    if not expires_at:
        problems.append("authorization-no-expiry")
    else:
        try:
            if parse_time(expires_at) <= now:
                problems.append("authorization-expired")
        except ValueError:
            problems.append("authorization-expiry-invalid")
    return problems


def check(
    policy: dict,
    *,
    kind: str,
    target: str,
    risk: str,
    authorization: dict | None = None,
    now: datetime | None = None,
    for_mutation: bool = False,
    root: str | Path | None = None,
) -> dict:
    now = now or datetime.now(timezone.utc)
    normalized = normalize_target(kind, target)
    reasons: list[str] = []

    try:
        within_default = risk_rank(risk) <= risk_rank(policy.get("max_risk_granted", "R0"))
    except ValueError as exc:
        return {"allowed": False, "target": normalized, "reasons": [str(exc)], "authorization_used": False}

    scope_ok = True
    if kind in {"domain", "url"}:
        scope_ok = any(target_matches(entry, normalized) for entry in policy.get("allowed_domains", []))
    elif kind == "package":
        scope_ok = "pypi" in policy.get("allowed_package_ecosystems", [])
    else:
        scope_ok = False

    auth_used = False
    if not within_default:
        if authorization is None:
            reasons.append("risk-exceeds-granted-without-authorization")
        else:
            problems = authorization_covers(authorization, kind=kind, target=normalized, risk=risk, now=now)
            reasons.extend(problems)
            auth_used = not problems

    if not scope_ok:
        reasons.append("target-outside-allowlist")

    if for_mutation:
        if active_locks(Path(root or ".")):
            reasons.append("workspace-mutation-lock-present")

    return {
        "allowed": not reasons,
        "kind": kind,
        "target": normalized,
        "risk": risk,
        "max_risk_granted": policy.get("max_risk_granted"),
        "authorization_used": auth_used,
        "reasons": reasons,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", help="project root (default: cwd)")
    parser.add_argument("--kind", required=True, choices=["domain", "url", "package"])
    parser.add_argument("--target", required=True)
    parser.add_argument("--risk", required=True, choices=RISK_ORDER)
    parser.add_argument("--authorization", help="path to a signed authorization JSON")
    parser.add_argument("--mutation", action="store_true", help="also require no workspace lock")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    try:
        policy = load_policy(root)
        authorization = load_authorization(args.authorization)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"preflight: cannot load policy/authorization: {exc}", file=sys.stderr)
        return 2

    verdict = check(
        policy,
        kind=args.kind,
        target=args.target,
        risk=args.risk,
        authorization=authorization,
        for_mutation=args.mutation,
        root=root,
    )
    if args.json:
        print(json.dumps(verdict, indent=2, ensure_ascii=False))
    else:
        state = "ALLOW" if verdict["allowed"] else "DENY"
        print(f"{state} {verdict.get('kind')}:{verdict.get('target')} risk={verdict.get('risk')}")
        for reason in verdict["reasons"]:
            print(f"  - {reason}")
    return 0 if verdict["allowed"] else 2


if __name__ == "__main__":
    sys.exit(main())
