"""Content-addressed evidence store for R0 connector captures.

An evidence envelope commits the connector, capability, request and canonical
payload bytes. It never commits the capture timestamp, so replaying the same
capture is a NO_CHANGE instead of a new artifact. Divergent bytes at an existing
evidence id are a conflict, never an overwrite. Nothing here records facts in
AEF: drafts are written under ``inputs/`` for the operator to submit.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

EVIDENCE_DIR = "evidence"
PROTOCOL = "aef.evidence/v1"
ID_PREFIX = "ev_"
RECORD_PROTOCOL = "aef.record.submit/v1"
ID_PATTERN = re.compile(r"^ev_[0-9a-f]{64}$")
RECORD_ID_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9._-]{0,126}[a-z0-9])?$")
CAPTURED_AT_PATTERN = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z$")
METHODS = frozenset({"GET", "POST"})


class EvidenceError(ValueError):
    """Raised when an evidence document or store operation is outside contract."""

    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _ensure_strict(value: Any, active: set[int] | None = None) -> None:
    active = set() if active is None else active
    if value is None or isinstance(value, (str, bool, int)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise EvidenceError("non_strict_json", "non-finite JSON number")
        return
    if isinstance(value, dict):
        identity = id(value)
        if identity in active:
            raise EvidenceError("non_strict_json", "cyclic JSON object")
        active.add(identity)
        try:
            for key, nested in value.items():
                if not isinstance(key, str):
                    raise EvidenceError("non_strict_json", "JSON object keys must be strings")
                _ensure_strict(nested, active)
        finally:
            active.discard(identity)
        return
    if isinstance(value, list):
        identity = id(value)
        if identity in active:
            raise EvidenceError("non_strict_json", "cyclic JSON array")
        active.add(identity)
        try:
            for nested in value:
                _ensure_strict(nested, active)
        finally:
            active.discard(identity)
        return
    raise EvidenceError("non_strict_json", "unsupported JSON value")


def canonical_json(value: Any) -> bytes:
    _ensure_strict(value)
    try:
        return json.dumps(
            value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise EvidenceError("non_strict_json", "value is not strict JSON") from exc


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def payload_digest(payload: Any) -> str:
    return "sha256:" + sha256_hex(canonical_json(payload))


def _request_body(request: dict[str, Any]) -> Any:
    return request.get("body")


def evidence_id_for(
    *,
    connector: str,
    capability: str,
    request: dict[str, Any],
    payload: Any,
) -> str:
    identity = {
        "capability": capability,
        "connector": connector,
        "payload": payload,
        "request": {
            "body": _request_body(request),
            "method": request.get("method"),
            "url": request.get("url"),
        },
    }
    return ID_PREFIX + sha256_hex(canonical_json(identity))


def build_envelope(
    *,
    connector: str,
    capability: str,
    request: dict[str, Any],
    status: int,
    content_type: str | None,
    payload: Any,
    byte_length: int,
    captured_at: str | None = None,
    notes: list[str] | None = None,
) -> dict[str, Any]:
    if not isinstance(connector, str) or not connector.strip():
        raise EvidenceError("invalid_connector", "connector must be a non-empty string")
    if not isinstance(capability, str) or not capability.strip():
        raise EvidenceError("invalid_capability", "capability must be a non-empty string")
    method = request.get("method")
    url = request.get("url")
    if method not in METHODS:
        raise EvidenceError("invalid_method", "request.method must be GET or POST")
    if not isinstance(url, str) or not url:
        raise EvidenceError("invalid_url", "request.url must be a non-empty string")
    if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
        raise EvidenceError("invalid_status", "response.status must be an HTTP status code")
    if content_type is not None and not isinstance(content_type, str):
        raise EvidenceError("invalid_content_type", "content_type must be a string or null")
    if isinstance(byte_length, bool) or not isinstance(byte_length, int) or byte_length < 0:
        raise EvidenceError("invalid_byte_length", "byte_length must be a non-negative integer")
    if notes is not None and (
        not isinstance(notes, list) or not all(isinstance(note, str) for note in notes)
    ):
        raise EvidenceError("invalid_notes", "notes must be an array of strings")

    _ensure_strict(payload)
    captured_at = captured_at or utc_now()
    if not isinstance(captured_at, str) or not CAPTURED_AT_PATTERN.fullmatch(captured_at):
        raise EvidenceError("invalid_captured_at", "captured_at must be canonical RFC 3339 UTC")

    body = canonical_json(payload)
    normalized_request = {"method": method, "url": url, "body": _request_body(request)}
    envelope: dict[str, Any] = {
        "protocol": PROTOCOL,
        "evidence_id": evidence_id_for(
            connector=connector, capability=capability, request=normalized_request, payload=payload
        ),
        "connector": {"id": connector, "capability": capability},
        "captured_at": captured_at,
        "request": normalized_request,
        "response": {
            "status": status,
            "content_type": content_type,
            "byte_length": byte_length,
            "payload_byte_length": len(body),
            "payload_sha256": "sha256:" + sha256_hex(body),
        },
        "payload": payload,
    }
    if notes is not None:
        envelope["notes"] = notes
    return envelope


def validate_envelope(envelope: Any) -> dict[str, Any]:
    if not isinstance(envelope, dict):
        raise EvidenceError("invalid_evidence", "evidence envelope must be an object")
    allowed = {
        "protocol", "evidence_id", "connector", "captured_at", "request", "response", "payload", "notes"
    }
    if set(envelope) - allowed:
        raise EvidenceError("invalid_evidence", "evidence envelope has unknown fields")
    required = {"protocol", "evidence_id", "connector", "captured_at", "request", "response", "payload"}
    if required - set(envelope):
        raise EvidenceError("invalid_evidence", "evidence envelope is missing required fields")
    if envelope.get("protocol") != PROTOCOL:
        raise EvidenceError("invalid_protocol", f"protocol must be {PROTOCOL}")
    evidence_id = envelope.get("evidence_id")
    if not isinstance(evidence_id, str) or not ID_PATTERN.fullmatch(evidence_id):
        raise EvidenceError("invalid_evidence_id", "evidence_id is malformed")
    captured_at = envelope.get("captured_at")
    if not isinstance(captured_at, str) or not CAPTURED_AT_PATTERN.fullmatch(captured_at):
        raise EvidenceError("invalid_captured_at", "captured_at must be canonical RFC 3339 UTC")

    connector = envelope.get("connector")
    if not isinstance(connector, dict) or set(connector) != {"id", "capability"}:
        raise EvidenceError("invalid_connector", "connector must declare id and capability")
    connector_id = connector.get("id")
    capability = connector.get("capability")
    if not isinstance(connector_id, str) or not connector_id.strip():
        raise EvidenceError("invalid_connector", "connector.id must be a non-empty string")
    if not isinstance(capability, str) or not capability.strip():
        raise EvidenceError("invalid_connector", "connector.capability must be a non-empty string")

    request = envelope.get("request")
    if not isinstance(request, dict) or set(request) != {"method", "url", "body"}:
        raise EvidenceError("invalid_request", "request must declare method, url and body")
    if request.get("method") not in METHODS:
        raise EvidenceError("invalid_method", "request.method must be GET or POST")
    if not isinstance(request.get("url"), str) or not request["url"]:
        raise EvidenceError("invalid_url", "request.url must be a non-empty string")

    response = envelope.get("response")
    expected_response = {
        "status", "content_type", "byte_length", "payload_byte_length", "payload_sha256"
    }
    if not isinstance(response, dict) or set(response) != expected_response:
        raise EvidenceError("invalid_response", "response fields are outside contract")
    status = response.get("status")
    if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
        raise EvidenceError("invalid_status", "response.status must be an HTTP status code")
    content_type = response.get("content_type")
    if content_type is not None and not isinstance(content_type, str):
        raise EvidenceError("invalid_content_type", "content_type must be a string or null")
    for name in ("byte_length", "payload_byte_length"):
        value = response.get(name)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise EvidenceError("invalid_byte_length", f"response.{name} must be a non-negative integer")
    payload_sha256 = response.get("payload_sha256")
    if not isinstance(payload_sha256, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", payload_sha256):
        raise EvidenceError("invalid_payload_digest", "response.payload_sha256 is malformed")

    payload = envelope.get("payload")
    _ensure_strict(payload)
    body = canonical_json(payload)
    if len(body) != response["payload_byte_length"]:
        raise EvidenceError("payload_size_mismatch", "payload byte length does not match response metadata")
    if "sha256:" + sha256_hex(body) != payload_sha256:
        raise EvidenceError("payload_digest_mismatch", "payload digest does not match response metadata")

    recomputed = evidence_id_for(
        connector=connector_id, capability=capability, request=request, payload=payload
    )
    if recomputed != evidence_id:
        raise EvidenceError("evidence_id_mismatch", "evidence_id does not commit the envelope content")

    notes = envelope.get("notes")
    if notes is not None and (
        not isinstance(notes, list) or not all(isinstance(note, str) for note in notes)
    ):
        raise EvidenceError("invalid_notes", "notes must be an array of strings")
    return envelope


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix="." + path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass
        raise


def _dump(envelope: dict[str, Any]) -> bytes:
    return (
        json.dumps(envelope, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n"
    ).encode("utf-8")


class EvidenceStore:
    def __init__(self, root: str | Path = "."):
        self.root = Path(root).resolve()
        self.directory = self.root / EVIDENCE_DIR

    def path_for(self, envelope: dict[str, Any]) -> Path:
        return self.directory / envelope["connector"]["id"] / f'{envelope["evidence_id"]}.json'

    def write(self, envelope: dict[str, Any]) -> dict[str, Any]:
        validate_envelope(envelope)
        target = self.path_for(envelope)
        relative = str(target.relative_to(self.root))
        data = _dump(envelope)
        if target.exists():
            try:
                existing = json.loads(target.read_text(encoding="utf-8"))
            except (OSError, UnicodeError, json.JSONDecodeError) as exc:
                raise EvidenceError("evidence_conflict", f"existing evidence is unreadable: {relative}") from exc
            if existing == envelope:
                return {"action": "NO_CHANGE", "path": relative, "evidence_id": envelope["evidence_id"]}
            try:
                validate_envelope(existing)
            except EvidenceError as exc:
                raise EvidenceError(
                    "evidence_conflict", f"existing evidence fails integrity: {relative}"
                ) from exc
            if existing.get("evidence_id") == envelope["evidence_id"]:
                return {"action": "NO_CHANGE", "path": relative, "evidence_id": envelope["evidence_id"]}
            raise EvidenceError("evidence_conflict", f"a different envelope already owns {relative}")
        _atomic_write(target, data)
        return {"action": "CHANGE", "path": relative, "evidence_id": envelope["evidence_id"]}

    def paths(self) -> list[Path]:
        if not self.directory.is_dir():
            return []
        return sorted(self.directory.glob("*/*.json"))

    def load(self, evidence_id: str, connector: str | None = None) -> dict[str, Any]:
        if not isinstance(evidence_id, str) or not ID_PATTERN.fullmatch(evidence_id):
            raise EvidenceError("invalid_evidence_id", "evidence_id is malformed")
        candidates = []
        for path in self.paths():
            if path.stem != evidence_id:
                continue
            if connector is not None and path.parent.name != connector:
                continue
            candidates.append(path)
        if not candidates:
            raise EvidenceError("evidence_not_found", f"no evidence for {evidence_id}")
        if len(candidates) > 1:
            raise EvidenceError("ambiguous_evidence", f"{evidence_id} exists under multiple connectors")
        try:
            envelope = json.loads(candidates[0].read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise EvidenceError("evidence_unreadable", f"cannot read {candidates[0]}") from exc
        validate_envelope(envelope)
        return envelope

    def verify(self) -> list[dict[str, Any]]:
        issues: list[dict[str, Any]] = []
        for path in self.paths():
            relative = str(path.relative_to(self.root))
            try:
                envelope = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeError, json.JSONDecodeError):
                issues.append({"path": relative, "code": "evidence_unreadable"})
                continue
            try:
                validate_envelope(envelope)
            except EvidenceError as exc:
                issues.append({"path": relative, "code": exc.code, "message": str(exc)})
                continue
            if path.parent.name != envelope["connector"]["id"]:
                issues.append({"path": relative, "code": "connector_path_mismatch"})
            if path.stem != envelope["evidence_id"]:
                issues.append({"path": relative, "code": "evidence_path_mismatch"})
        return issues


def _record_id_for(envelope: dict[str, Any]) -> str:
    connector = re.sub(r"[^a-z0-9]+", "-", envelope["connector"]["id"].lower()).strip("-") or "connector"
    captured = envelope["captured_at"][:10]
    return f"ev-{captured}-{connector}-{envelope['evidence_id'][3:11]}"


def draft_record(
    root: str | Path,
    envelope: dict[str, Any],
    *,
    context: str,
    record_id: str | None = None,
    out: str | Path | None = None,
    declared_by: str = "opencode",
) -> dict[str, Any]:
    validate_envelope(envelope)
    if not isinstance(context, str) or not context.strip():
        raise EvidenceError("invalid_context", "context must contain a non-whitespace character")
    root = Path(root).resolve()
    record_id = record_id or _record_id_for(envelope)
    if not isinstance(record_id, str) or not RECORD_ID_PATTERN.fullmatch(record_id):
        raise EvidenceError("invalid_record_id", "record_id is not a canonical filesystem-safe identifier")
    target = Path(out) if out is not None else root / "inputs" / f"record-{record_id}.json"
    if not target.is_absolute():
        target = root / target
    target = target.resolve()
    if target.is_relative_to(root / ".agent"):
        raise EvidenceError("invalid_output_path", "record drafts must not be written under .agent")
    if (root / ".agent" / "records" / f"{record_id}.json").exists():
        raise EvidenceError("record_already_persisted", f"record {record_id} is already persisted")
    if target.exists():
        raise EvidenceError("record_exists", f"refusing to overwrite {target}")

    submission = {
        "protocol": RECORD_PROTOCOL,
        "record_id": record_id,
        "recorded_at": utc_now(),
        "declared_by": {"kind": "agent", "identifier": declared_by},
        "payload": {
            "context": context,
            "actions": [],
            "outcomes": [],
            "incidents": [],
            "evidence": [
                {
                    "kind": "evidence-document",
                    "evidence_id": envelope["evidence_id"],
                    "connector": envelope["connector"]["id"],
                    "capability": envelope["connector"]["capability"],
                    "url": envelope["request"]["url"],
                    "payload_sha256": envelope["response"]["payload_sha256"],
                    "captured_at": envelope["captured_at"],
                    "path": f"{EVIDENCE_DIR}/{envelope['connector']['id']}/{envelope['evidence_id']}.json",
                }
            ],
        },
    }
    _atomic_write(target, (json.dumps(submission, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8"))
    try:
        published = str(target.relative_to(root))
    except ValueError:
        published = str(target)
    return {"action": "CHANGE", "path": published, "record_id": record_id}


def _summarize(envelope: dict[str, Any], path: str) -> dict[str, Any]:
    return {
        "evidence_id": envelope["evidence_id"],
        "connector": envelope["connector"]["id"],
        "capability": envelope["connector"]["capability"],
        "url": envelope["request"]["url"],
        "status": envelope["response"]["status"],
        "captured_at": envelope["captured_at"],
        "payload_sha256": envelope["response"]["payload_sha256"],
        "path": path,
    }


def main(argv: list[str] | None = None) -> int:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--root", default=".", help="project root (default: cwd)")
    common.add_argument("--json", action="store_true")

    parser = argparse.ArgumentParser(description=__doc__, parents=[common])
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("list", parents=[common], help="list stored evidence envelopes")
    show = subparsers.add_parser("show", parents=[common], help="print one evidence envelope")
    show.add_argument("evidence_id")
    show.add_argument("--connector")
    subparsers.add_parser("verify", parents=[common], help="re-verify every stored envelope")
    draft = subparsers.add_parser("draft-record", parents=[common], help="write an AEF recording draft from evidence")
    draft.add_argument("evidence_id")
    draft.add_argument("--context", required=True)
    draft.add_argument("--record-id")
    draft.add_argument("--out")
    draft.add_argument("--declared-by", default="opencode")

    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    store = EvidenceStore(root)

    try:
        if args.command == "list":
            rows = [_summarize(store.load(path.stem, path.parent.name), str(path.relative_to(root)))
                    for path in store.paths()]
            if args.json:
                print(json.dumps({"evidence": rows}, indent=2, ensure_ascii=False))
            else:
                for row in rows:
                    print(f"{row['evidence_id']}  {row['connector']}/{row['capability']}  {row['status']}  {row['url']}")
                print(f"{len(rows)} evidence document(s)")
            return 0
        if args.command == "show":
            envelope = store.load(args.evidence_id, args.connector)
            print(json.dumps(envelope, indent=2, ensure_ascii=False, sort_keys=True))
            return 0
        if args.command == "verify":
            issues = store.verify()
            if args.json:
                print(json.dumps({"issues": issues, "count": len(issues)}, indent=2, ensure_ascii=False))
            else:
                for issue in issues:
                    print(f"{issue['code']}  {issue['path']}" + (f"  ({issue.get('message')})" if issue.get("message") else ""))
                print(f"{len(issues)} issue(s)")
            return 0 if not issues else 1
        if args.command == "draft-record":
            envelope = store.load(args.evidence_id)
            result = draft_record(
                root, envelope, context=args.context, record_id=args.record_id,
                out=args.out, declared_by=args.declared_by,
            )
            if args.json:
                print(json.dumps(result, indent=2, ensure_ascii=False))
            else:
                print(f"{result['action']} {result['path']} (record_id={result['record_id']})")
                print("next: aef record --recording " + result["path"])
            return 0
    except EvidenceError as exc:
        if args.json:
            print(json.dumps({"error": exc.code, "message": str(exc)}, indent=2, ensure_ascii=False))
        else:
            print(f"evidence: {exc.code}: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
