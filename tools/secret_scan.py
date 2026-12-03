"""Block secrets from entering the repository or a run directory.

Scans git-staged files by default, or an explicit path list. Rules cover
private keys, common provider tokens, assignment-shaped credentials and
high-entropy literals. Exit code 1 means at least one finding.

This is a guard-rail, not a proof: it cannot detect every secret format.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

SKIP_DIRS = {".git", ".venv", "__pycache__", "cache", "node_modules", "runs"}
SKIP_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz",
    ".xz", ".zst", ".woff", ".woff2", ".ttf", ".so", ".dylib", ".dll", ".exe",
    ".pyc", ".o", ".a", ".bin",
}
MAX_BYTES = 2 * 1024 * 1024

SENSITIVE_NAMES = (
    "GUI/Credentials/",
    "Configuration/Configuration.ini",
)

RULES = (
    ("private-key", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----")),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("generic-credential", re.compile(
        r"""(?i)\b(?:api[_-]?key|secret|token|passwd|password|client[_-]?secret)\b"""
        r"""\s*[:=]\s*["']?[A-Za-z0-9_\-/+=]{12,}"""
    )),
)

BASE64ISH = re.compile(r"[A-Za-z0-9+/=_-]{32,}")
DIGESTISH = re.compile(r"sha256:|\"sha256\"|evidence_digest|current_evidence_digest")


def shannon_entropy(text: str) -> float:
    counts = Counter(text)
    total = len(text)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def iter_files(paths: list[str], root: Path):
    for raw in paths:
        path = (root / raw).resolve() if not Path(raw).is_absolute() else Path(raw)
        if path.is_dir():
            if path != root and (path / ".git").exists():
                continue
            for child in sorted(path.rglob("*")):
                if child.is_file():
                    yield child
        elif path.is_file():
            yield path


def scan_file(path: Path, root: Path) -> list[dict]:
    rel = str(path.relative_to(root)) if path.is_relative_to(root) else str(path)
    if any(part in SKIP_DIRS for part in Path(rel).parts):
        return []
    if path.suffix.lower() in SKIP_SUFFIXES:
        return []
    try:
        if path.stat().st_size > MAX_BYTES:
            return []
        text = path.read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeDecodeError):
        return []

    findings = []
    for name in SENSITIVE_NAMES:
        if name in rel.replace("\\", "/"):
            findings.append({"file": rel, "line": 0, "rule": "sensitive-path", "preview": name})
            break

    for number, line in enumerate(text.splitlines(), start=1):
        for rule, pattern in RULES:
            match = pattern.search(line)
            if match:
                findings.append({
                    "file": rel,
                    "line": number,
                    "rule": rule,
                    "preview": line.strip()[:80],
                })
                break
        if DIGESTISH.search(line):
            continue
        for candidate in BASE64ISH.findall(line):
            if len(candidate) >= 40 and shannon_entropy(candidate) >= 4.2:
                findings.append({
                    "file": rel,
                    "line": number,
                    "rule": "high-entropy-literal",
                    "preview": candidate[:16] + "...",
                })
                break
    return findings


def git_files(mode: str, root: Path) -> list[str]:
    if mode == "staged":
        cmd = ["git", "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR"]
    else:
        cmd = ["git", "ls-files", "-z"]
    result = subprocess.run(cmd, cwd=root, capture_output=True, text=True)
    if result.returncode != 0:
        return []
    return [item for item in result.stdout.split("\0") if item]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--all", action="store_true", help="scan every tracked file")
    parser.add_argument("--paths", nargs="*", default=None, help="explicit files or directories")
    parser.add_argument("--warn", action="store_true", help="always exit 0")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    root = Path.cwd()
    if args.paths:
        targets = args.paths
    else:
        targets = git_files("all" if args.all else "staged", root)

    findings: list[dict] = []
    for path in iter_files(targets, root):
        findings.extend(scan_file(path, root))

    payload = {"ok": not findings, "scanned": len(targets), "findings": findings}
    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        for finding in findings:
            print(f"{finding['file']}:{finding['line']}: {finding['rule']}: {finding['preview']}")
        print(f"{len(findings)} finding(s) across {len(targets)} file(s)")

    if findings and not args.warn:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
