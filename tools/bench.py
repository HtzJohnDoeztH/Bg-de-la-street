"""Deterministic offline benchmark for the declared R0 connectors."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from tools import connectors  # noqa: E402

BENCH_ROOT = _ROOT / "bench"
CASES_PATH = BENCH_ROOT / "cases.json"
FIXTURES_ROOT = BENCH_ROOT / "fixtures"


class BenchError(RuntimeError):
    """Raised when a benchmark case or fixture is invalid."""


class FakeHeaders:
    def __init__(self, content_type: str):
        self.content_type = content_type

    def get(self, name: str, default: Any = None) -> Any:
        if name.lower() == "content-type":
            return self.content_type
        return default


class FakeResponse:
    def __init__(self, body: bytes, *, url: str, status: int, content_type: str):
        self.body = body
        self.url = url
        self.status = status
        self.headers = FakeHeaders(content_type)

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            return self.body
        return self.body[:size]

    def geturl(self) -> str:
        return self.url

    def close(self) -> None:
        return None


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise BenchError(message)


def _fixture_path(name: str) -> Path:
    _require(isinstance(name, str) and name and Path(name).name == name, "fixture must be a file name")
    path = (FIXTURES_ROOT / name).resolve()
    _require(path.is_file(), f"fixture {name!r} does not exist")
    return path


def load_fixture(name: str) -> dict[str, Any]:
    document = json.loads(_fixture_path(name).read_text(encoding="utf-8"))
    _require(isinstance(document, dict), "fixture must be an object")
    status = document.get("status")
    _require(isinstance(status, int) and not isinstance(status, bool), "fixture status must be an integer")
    _require(isinstance(document.get("final_url"), str) and document["final_url"], "fixture final_url is required")
    _require("body" in document, "fixture body is required")
    content_type = document.get("content_type", "application/json")
    _require(isinstance(content_type, str), "fixture content_type must be a string")
    return document


def load_cases(path: str | Path | None = None) -> list[dict[str, Any]]:
    source = Path(path) if path is not None else CASES_PATH
    document = json.loads(source.read_text(encoding="utf-8"))
    _require(isinstance(document, dict), "cases file must be an object")
    _require(document.get("version") == 1, "unsupported cases version")
    cases = document.get("cases")
    _require(isinstance(cases, list) and cases, "cases must be a non-empty list")
    seen: set[str] = set()
    for case in cases:
        _require(isinstance(case, dict), "each case must be an object")
        case_id = case.get("id")
        _require(isinstance(case_id, str) and case_id, "case id is required")
        _require(case_id not in seen, f"duplicate case id {case_id!r}")
        seen.add(case_id)
        connector_id = case.get("connector")
        spec = connectors.CONNECTORS.get(connector_id)
        _require(spec is not None, f"case {case_id!r} names an unknown connector")
        target = case.get("target")
        _require(isinstance(target, dict), f"case {case_id!r} target must be an object")
        _require(target.get("kind") == spec["target_kind"], f"case {case_id!r} target kind mismatch")
        _require(isinstance(target.get("value"), str) and target["value"], f"case {case_id!r} target value is required")
        _require(isinstance(case.get("fixture"), str), f"case {case_id!r} fixture is required")
        _fixture_path(case["fixture"])
        expect = case.get("expect")
        _require(isinstance(expect, dict), f"case {case_id!r} expect must be an object")
        _require(isinstance(expect.get("status"), int), f"case {case_id!r} expect.status must be an integer")
        _require(isinstance(expect.get("final_url"), str), f"case {case_id!r} expect.final_url is required")
        _require("payload" in expect, f"case {case_id!r} expect.payload is required")
    return cases


def _target_kwargs(case: dict[str, Any]) -> dict[str, str]:
    target = case["target"]
    kwargs = {target["kind"]: target["value"]}
    record_type = case.get("record_type")
    if record_type is not None:
        kwargs["record_type"] = record_type
    return kwargs


def _check(name: str, condition: bool, detail: Any = None) -> dict[str, Any]:
    return {"name": name, "ok": bool(condition), "detail": detail}


def _run_case(case: dict[str, Any]) -> dict[str, Any]:
    fixture = load_fixture(case["fixture"])
    body = json.dumps(fixture["body"], ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    status = fixture["status"]
    final_url = fixture["final_url"]
    content_type = fixture.get("content_type", "application/json")

    def opener(request: Any, timeout: float) -> FakeResponse:
        return FakeResponse(body, url=final_url, status=status, content_type=content_type)

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        (root / "policy").mkdir()
        shutil.copy(_ROOT / "policy" / "scope.json", root / "policy" / "scope.json")
        first = connectors.collect(root, case["connector"], **_target_kwargs(case), opener=opener)
        envelope = json.loads((root / first["path"]).read_text(encoding="utf-8"))
        replay = connectors.collect(root, case["connector"], **_target_kwargs(case), opener=opener)
        evidence_files = list((root / "evidence").rglob("*.json"))

    expect = case["expect"]
    checks = [
        _check("first-capture", first.get("action") == "CHANGE", first.get("action")),
        _check("status", first.get("status") == expect["status"], first.get("status")),
        _check("final-url", first.get("final_url") == expect["final_url"], first.get("final_url")),
        _check("target", first.get("target") == case["target"], first.get("target")),
        _check("payload", envelope.get("payload") == expect["payload"]),
        _check(
            "connector",
            isinstance(envelope.get("connector"), dict)
            and envelope["connector"].get("id") == case["connector"],
            envelope.get("connector"),
        ),
        _check("replay", replay.get("action") == "NO_CHANGE", replay.get("action")),
        _check("single-evidence", len(evidence_files) == 1, len(evidence_files)),
    ]
    return {
        "id": case["id"],
        "ok": all(item["ok"] for item in checks),
        "evidence_id": first.get("evidence_id"),
        "checks": checks,
    }


def run_bench(case_ids: list[str] | None = None) -> dict[str, Any]:
    cases = load_cases()
    selected = set(case_ids or [])
    if selected:
        missing = selected - {case["id"] for case in cases}
        _require(not missing, f"unknown case(s): {', '.join(sorted(missing))}")
        cases = [case for case in cases if case["id"] in selected]
    results = []
    for case in cases:
        try:
            results.append(_run_case(case))
        except (BenchError, connectors.ConnectorError) as exc:
            results.append(
                {
                    "id": case["id"],
                    "ok": False,
                    "error": getattr(exc, "code", "bench-error"),
                    "message": str(exc),
                }
            )
    passed = sum(1 for result in results if result["ok"])
    return {
        "version": 1,
        "total": len(results),
        "passed": passed,
        "failed": len(results) - passed,
        "cases": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", action="append", dest="case_ids")
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if args.list:
        cases = load_cases()
        if args.case_ids:
            selected = set(args.case_ids)
            cases = [case for case in cases if case["id"] in selected]
        if args.json:
            print(json.dumps({"cases": [{"id": case["id"], "connector": case["connector"]} for case in cases]}, indent=2, ensure_ascii=False))
        else:
            for case in cases:
                print(f"{case['id']}  {case['connector']}  {case['target']['kind']}={case['target']['value']}")
        return 0

    try:
        report = run_bench(args.case_ids)
    except (BenchError, connectors.ConnectorError) as exc:
        if args.json:
            print(json.dumps({"error": getattr(exc, "code", "bench-error"), "message": str(exc)}, indent=2, ensure_ascii=False))
        else:
            print(f"bench: {getattr(exc, 'code', 'bench-error')}: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        for result in report["cases"]:
            state = "PASS" if result["ok"] else "FAIL"
            print(f"{state} {result['id']}")
            if not result["ok"]:
                if "message" in result:
                    print(f"  {result['error']}: {result['message']}")
                for check in result.get("checks", []):
                    if not check["ok"]:
                        print(f"  {check['name']}: {check['detail']!r}")
        print(f"{report['passed']}/{report['total']} case(s) passed")
    return 0 if report["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
