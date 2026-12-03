"""R0 connector runtime: preflight-gated passive reads into the evidence store.

Every request passes the local scope gate twice: once for the intended URL and
once for the URL the transport actually reached after redirects. Responses are
kept as content-addressed evidence; HTTP error statuses are evidence too, while
transport failures are not. Only the R0 connectors declared in
``inputs/connectors-sentinel.json`` are implemented, and none of them records
facts in AEF: use ``--draft-record`` to emit a submission for the operator.
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from tools import audit_log, evidence, preflight  # noqa: E402

DEFAULT_TIMEOUT = 20.0
MAX_BYTES = 8 * 1024 * 1024
HARD_MAX_BYTES = 64 * 1024 * 1024
PACKAGE_PATTERN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,127})$")
VERSION_PATTERN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._+!-]{0,127})$")
DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
GITHUB_LOGIN_PATTERN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$")
DNS_RECORD_TYPES = {"A", "AAAA", "CAA", "CNAME", "MX", "NS", "SOA", "TXT"}

CONNECTORS: dict[str, dict[str, Any]] = {
    "osv-dev": {
        "capability": "query-package",
        "risk": "R0",
        "target_kind": "package",
        "description": "POST https://api.osv.dev/v1/query (read-only OSV package query)",
    },
    "pypi-json-api": {
        "capability": "fetch-metadata",
        "risk": "R0",
        "target_kind": "package",
        "description": "GET https://pypi.org/pypi/<package>[/<version>]/json",
    },
    "github-advisories": {
        "capability": "query-advisory",
        "risk": "R0",
        "target_kind": "package",
        "description": "GET https://api.github.com/advisories?affects=<package>&ecosystem=pypi",
    },
    "crt-sh": {
        "capability": "certificate-transparency",
        "risk": "R0",
        "target_kind": "domain",
        "description": "GET https://crt.sh/?q=<domain>&output=json (public certificate log)",
    },
    "dns-google": {
        "capability": "dns-records",
        "risk": "R0",
        "target_kind": "domain",
        "description": "GET https://dns.google/resolve?name=<domain>&type=<record>",
    },
    "github-profile": {
        "capability": "profile-metadata",
        "risk": "R0",
        "target_kind": "username",
        "description": "GET https://api.github.com/users/<username> (public profile metadata)",
    },
}

Opener = Callable[[urllib.request.Request, float], Any]


class ConnectorError(RuntimeError):
    """Raised when a connector refuses or cannot produce evidence."""

    def __init__(self, code: str, message: str, details: dict[str, Any] | None = None):
        self.code = code
        self.details = details or {}
        super().__init__(message)


def _validate_package(package: str) -> str:
    if not isinstance(package, str) or not PACKAGE_PATTERN.fullmatch(package):
        raise ConnectorError("invalid-package", "package must be a PyPI-style distribution name")
    return package


def _validate_version(version: str | None) -> str | None:
    if version is None:
        return None
    if not isinstance(version, str) or not VERSION_PATTERN.fullmatch(version):
        raise ConnectorError("invalid-version", "version contains unsupported characters")
    return version


def _validate_ecosystem(ecosystem: str) -> str:
    if not isinstance(ecosystem, str) or ecosystem.lower() != "pypi":
        raise ConnectorError("ecosystem-not-allowed", "only the PyPI ecosystem is in scope")
    return "PyPI"


def _validate_domain(domain: str) -> str:
    if not isinstance(domain, str):
        raise ConnectorError("invalid-domain", "domain must be a string")
    value = domain.strip().lower().rstrip(".")
    if not DOMAIN_PATTERN.fullmatch(value):
        raise ConnectorError("invalid-domain", "domain must be a lowercase ASCII FQDN")
    return value


def _validate_username(username: str) -> str:
    if not isinstance(username, str) or not GITHUB_LOGIN_PATTERN.fullmatch(username):
        raise ConnectorError("invalid-username", "username must be a GitHub login")
    return username


def build_request(
    connector_id: str,
    *,
    package: str | None = None,
    version: str | None = None,
    ecosystem: str = "PyPI",
    domain: str | None = None,
    username: str | None = None,
    record_type: str = "A",
) -> dict[str, Any]:
    spec = CONNECTORS.get(connector_id)
    if spec is None:
        raise ConnectorError("unknown-connector", f"connector {connector_id!r} is not declared")
    kind = spec["target_kind"]

    if kind == "package":
        if domain is not None or username is not None:
            raise ConnectorError("unexpected-target", f"{connector_id} targets a package")
        package = _validate_package(package)
        version = _validate_version(version)
        ecosystem = _validate_ecosystem(ecosystem)
        target_value = package
    elif kind == "domain":
        if package is not None or username is not None:
            raise ConnectorError("unexpected-target", f"{connector_id} targets a domain")
        domain = _validate_domain(domain)
        if version is not None:
            raise ConnectorError("unsupported-option", f"{connector_id} does not filter by version")
        target_value = domain
    elif kind == "username":
        if package is not None or domain is not None:
            raise ConnectorError("unexpected-target", f"{connector_id} targets a username")
        username = _validate_username(username)
        if version is not None:
            raise ConnectorError("unsupported-option", f"{connector_id} does not filter by version")
        target_value = username
    else:
        raise ConnectorError("unsupported-target-kind", f"{connector_id} has no target handler")

    request: dict[str, Any] | None = None
    if connector_id == "osv-dev":
        body: dict[str, Any] = {"package": {"name": package, "ecosystem": ecosystem}}
        if version is not None:
            body["version"] = version
        request = {
            "method": "POST",
            "url": "https://api.osv.dev/v1/query",
            "body": body,
            "headers": {"Content-Type": "application/json", "Accept": "application/json"},
        }
    elif connector_id == "pypi-json-api":
        quoted = urllib.parse.quote(package, safe="")
        suffix = f"/{urllib.parse.quote(version, safe='')}" if version is not None else ""
        request = {
            "method": "GET",
            "url": f"https://pypi.org/pypi/{quoted}{suffix}/json",
            "body": None,
            "headers": {"Accept": "application/json"},
        }
    elif connector_id == "github-advisories":
        if version is not None:
            raise ConnectorError("unsupported-option", "github-advisories does not filter by version")
        query = urllib.parse.urlencode({"ecosystem": "pypi", "affects": package, "per_page": "100"})
        request = {
            "method": "GET",
            "url": "https://api.github.com/advisories?" + query,
            "body": None,
            "headers": {
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        }
    elif connector_id == "crt-sh":
        query = urllib.parse.urlencode({"q": domain, "output": "json"})
        request = {
            "method": "GET",
            "url": "https://crt.sh/?" + query,
            "body": None,
            "headers": {"Accept": "application/json"},
        }
    elif connector_id == "dns-google":
        if not isinstance(record_type, str) or record_type.upper() not in DNS_RECORD_TYPES:
            raise ConnectorError("invalid-record-type", "DNS record type is not supported")
        query = urllib.parse.urlencode({"name": domain, "type": record_type.upper()})
        request = {
            "method": "GET",
            "url": "https://dns.google/resolve?" + query,
            "body": None,
            "headers": {"Accept": "application/json"},
        }
    elif connector_id == "github-profile":
        quoted = urllib.parse.quote(username, safe="")
        request = {
            "method": "GET",
            "url": f"https://api.github.com/users/{quoted}",
            "body": None,
            "headers": {
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        }

    if request is None:
        raise ConnectorError("unknown-connector", f"connector {connector_id!r} has no request builder")
    request["target"] = {"kind": kind, "value": target_value}
    return request


def describe_connectors() -> list[dict[str, Any]]:
    return [
        {"id": connector_id, **{key: value for key, value in spec.items()}}
        for connector_id, spec in CONNECTORS.items()
    ]


def _gate(root: Path, *, target_kind: str, target: str, url: str) -> dict[str, Any]:
    policy = preflight.load_policy(root)
    target_verdict = None
    if target_kind in {"package", "domain"}:
        target_verdict = preflight.check(policy, kind=target_kind, target=target, risk="R0")
        if not target_verdict["allowed"]:
            raise ConnectorError(
                "preflight-denied",
                f"{target_kind} is outside the granted scope",
                target_verdict,
            )
    url_verdict = preflight.check(policy, kind="url", target=url, risk="R0")
    if not url_verdict["allowed"]:
        raise ConnectorError("preflight-denied", "target URL is outside the granted scope", url_verdict)
    return {"target": target_verdict, "url": url_verdict}


def _default_opener(request: urllib.request.Request, timeout: float) -> Any:
    return urllib.request.urlopen(request, timeout=timeout)


def _header(headers: Any, name: str) -> str | None:
    if headers is None:
        return None
    try:
        value = headers.get(name)
    except AttributeError:
        return None
    return value if isinstance(value, str) else None


def _fetch(request: dict[str, Any], *, timeout: float, max_bytes: int, opener: Opener) -> dict[str, Any]:
    body = request.get("body")
    data = evidence.canonical_json(body) if body is not None else None
    headers = {"User-Agent": "bg-de-la-street/0.1"}
    headers.update(request.get("headers") or {})
    prepared = urllib.request.Request(
        request["url"], data=data, headers=headers, method=request["method"]
    )
    try:
        response = opener(prepared, timeout)
    except urllib.error.HTTPError as exc:
        response = exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ConnectorError("fetch-failed", f"transport failed: {exc}") from exc

    try:
        status = getattr(response, "status", None)
        if status is None:
            status = getattr(response, "code", None)
        final_url = response.geturl() if hasattr(response, "geturl") else request["url"]
        content_type = _header(getattr(response, "headers", None), "Content-Type")
        raw = response.read(max_bytes + 1)
    except (TimeoutError, OSError) as exc:
        raise ConnectorError("fetch-failed", f"transport failed while reading: {exc}") from exc
    finally:
        close = getattr(response, "close", None)
        if callable(close):
            close()

    if not isinstance(status, int):
        raise ConnectorError("invalid-response", "response did not report an HTTP status")
    if len(raw) > max_bytes:
        raise ConnectorError("response-too-large", f"response exceeds {max_bytes} bytes")
    if not isinstance(final_url, str) or not final_url:
        raise ConnectorError("invalid-response", "response did not report a final URL")
    return {
        "status": status,
        "final_url": final_url,
        "content_type": content_type,
        "raw": raw,
    }


def _decode_payload(raw: bytes, content_type: str | None) -> Any:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return {
            "encoding": "base64",
            "content_type": content_type,
            "data": base64.b64encode(raw).decode("ascii"),
        }
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {"encoding": "utf-8", "content_type": content_type, "text": text}


def collect(
    root: str | Path,
    connector_id: str,
    *,
    package: str | None = None,
    version: str | None = None,
    ecosystem: str = "PyPI",
    domain: str | None = None,
    username: str | None = None,
    record_type: str = "A",
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = MAX_BYTES,
    opener: Opener | None = None,
    dry_run: bool = False,
    draft_context: str | None = None,
    record_id: str | None = None,
    record_out: str | Path | None = None,
    declared_by: str = "opencode",
) -> dict[str, Any]:
    root = Path(root).resolve()
    spec = CONNECTORS.get(connector_id)
    if spec is None:
        raise ConnectorError("unknown-connector", f"connector {connector_id!r} is not declared")
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or not 1 <= max_bytes <= HARD_MAX_BYTES:
        raise ConnectorError("invalid-limit", f"max_bytes must be between 1 and {HARD_MAX_BYTES}")
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout <= 0:
        raise ConnectorError("invalid-timeout", "timeout must be a positive number")
    if draft_context is not None and (not isinstance(draft_context, str) or not draft_context.strip()):
        raise ConnectorError("invalid-context", "draft context must contain a non-whitespace character")

    request = build_request(
        connector_id,
        package=package,
        version=version,
        ecosystem=ecosystem,
        domain=domain,
        username=username,
        record_type=record_type,
    )
    target = request.get("target")
    if isinstance(target, dict) and {"kind", "value"} <= set(target):
        target_kind = target["kind"]
        target_value = target["value"]
    else:
        target_kind = spec["target_kind"]
        target_value = {"package": package, "domain": domain, "username": username}[target_kind]
        target = {"kind": target_kind, "value": target_value}
    verdicts = _gate(root, target_kind=target_kind, target=target_value, url=request["url"])
    preflight_summary = {"url": verdicts["url"]["allowed"]}
    if verdicts["target"] is not None:
        preflight_summary[target_kind] = verdicts["target"]["allowed"]
    summary: dict[str, Any] = {
        "connector": connector_id,
        "capability": spec["capability"],
        "risk": spec["risk"],
        "target": target,
        "request": {"method": request["method"], "url": request["url"], "body": request["body"]},
        "preflight": preflight_summary,
    }
    if dry_run:
        summary["action"] = "DRY_RUN"
        return summary

    fetched = _fetch(
        request, timeout=float(timeout), max_bytes=max_bytes, opener=opener or _default_opener
    )
    final_gate = preflight.check(
        preflight.load_policy(root), kind="url", target=fetched["final_url"], risk="R0"
    )
    if urllib.parse.urlsplit(fetched["final_url"]).scheme != "https":
        raise ConnectorError("insecure-transport", "redirected response is not over HTTPS")
    if not final_gate["allowed"]:
        raise ConnectorError(
            "redirect-outside-allowlist",
            "redirect left the granted scope",
            {"url": fetched["final_url"], "reasons": final_gate["reasons"]},
        )

    payload = _decode_payload(fetched["raw"], fetched["content_type"])
    envelope = evidence.build_envelope(
        connector=connector_id,
        capability=spec["capability"],
        request={"method": request["method"], "url": request["url"], "body": request["body"]},
        status=fetched["status"],
        content_type=fetched["content_type"],
        payload=payload,
        byte_length=len(fetched["raw"]),
    )
    stored = evidence.EvidenceStore(root).write(envelope)

    run_id = audit_log.new_run_id(f"connector-{connector_id}")
    audit_log.append_event(
        root, run_id, "connector.fetch",
        connector=connector_id,
        capability=spec["capability"],
        url=request["url"],
        final_url=fetched["final_url"],
        status=fetched["status"],
        bytes=len(fetched["raw"]),
        evidence_id=envelope["evidence_id"],
        action=stored["action"],
    )

    summary.update(
        {
            "action": stored["action"],
            "status": fetched["status"],
            "final_url": fetched["final_url"],
            "evidence_id": envelope["evidence_id"],
            "path": stored["path"],
            "payload_sha256": envelope["response"]["payload_sha256"],
            "bytes": len(fetched["raw"]),
        }
    )
    if draft_context is not None:
        draft = evidence.draft_record(
            root, envelope, context=draft_context, record_id=record_id,
            out=record_out, declared_by=declared_by,
        )
        audit_log.append_event(
            root, run_id, "connector.record_draft",
            record_id=draft["record_id"], path=draft["path"],
        )
        summary["record"] = draft
    return summary


def main(argv: list[str] | None = None) -> int:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--root", default=".", help="project root (default: cwd)")
    common.add_argument("--json", action="store_true")

    parser = argparse.ArgumentParser(description=__doc__, parents=[common])
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("list", parents=[common], help="list the declared R0 connectors")
    run = subparsers.add_parser("run", parents=[common], help="run one connector into the evidence store")
    run.add_argument("--connector", required=True, choices=sorted(CONNECTORS))
    target = run.add_mutually_exclusive_group(required=True)
    target.add_argument("--package")
    target.add_argument("--domain")
    target.add_argument("--username")
    run.add_argument("--version")
    run.add_argument("--ecosystem", default="PyPI")
    run.add_argument("--record-type", default="A", choices=sorted(DNS_RECORD_TYPES))
    run.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    run.add_argument("--max-bytes", type=int, default=MAX_BYTES)
    run.add_argument("--dry-run", action="store_true")
    run.add_argument("--draft-record", action="store_true")
    run.add_argument("--context")
    run.add_argument("--record-id")
    run.add_argument("--record-out")
    run.add_argument("--declared-by", default="opencode")

    args = parser.parse_args(argv)

    if args.command == "list":
        rows = describe_connectors()
        if args.json:
            print(json.dumps({"connectors": rows}, indent=2, ensure_ascii=False))
        else:
            for row in rows:
                print(f"{row['id']}  {row['capability']}  {row['risk']}  {row['description']}")
            print(f"{len(rows)} connector(s)")
        return 0

    if args.command == "run":
        if args.draft_record and not args.context:
            parser.error("--draft-record requires --context")
        try:
            summary = collect(
                args.root, args.connector,
                package=args.package, version=args.version, ecosystem=args.ecosystem,
                domain=args.domain, username=args.username, record_type=args.record_type,
                timeout=args.timeout, max_bytes=args.max_bytes, dry_run=args.dry_run,
                draft_context=args.context if args.draft_record else None,
                record_id=args.record_id, record_out=args.record_out,
                declared_by=args.declared_by,
            )
        except ConnectorError as exc:
            if args.json:
                print(json.dumps({"error": exc.code, "message": str(exc), "details": exc.details}, indent=2, ensure_ascii=False))
            else:
                print(f"connector: {exc.code}: {exc}", file=sys.stderr)
            return 2
        except evidence.EvidenceError as exc:
            if args.json:
                print(json.dumps({"error": exc.code, "message": str(exc)}, indent=2, ensure_ascii=False))
            else:
                print(f"evidence: {exc.code}: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(summary, indent=2, ensure_ascii=False))
        else:
            print(f"{summary['action']} {summary['connector']}/{summary['capability']} {summary['request']['url']}")
            if "evidence_id" in summary:
                print(f"evidence {summary['evidence_id']} -> {summary['path']} (status {summary['status']}, {summary['bytes']} bytes)")
            if "record" in summary:
                print(f"draft {summary['record']['path']} (record_id={summary['record']['record_id']})")
                print("next: aef record --recording " + summary["record"]["path"])
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
