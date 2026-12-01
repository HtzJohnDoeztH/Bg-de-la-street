"""Append-only run journal used by every driver.

Each run owns a directory ``runs/<run_id>/`` containing ``events.jsonl``.
The journal is local, ignored by git, and must never contain secrets: callers
pass digests or redacted fields only.
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

RUNS_DIR = "runs"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def slug(text: str, limit: int = 48) -> str:
    out = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return out[:limit].strip("-") or "run"


def new_run_id(label: str = "run") -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{slug(label)}"


def append_event(root: str | Path, run_id: str, kind: str, **fields) -> Path:
    run_dir = Path(root) / RUNS_DIR / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    record = {"ts": utc_now(), "kind": kind}
    record.update(fields)
    path = run_dir / "events.jsonl"
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    return path


def read_events(root: str | Path, run_id: str) -> list[dict]:
    path = Path(root) / RUNS_DIR / run_id / "events.jsonl"
    if not path.is_file():
        return []
    events = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                events.append(json.loads(line))
    return events
