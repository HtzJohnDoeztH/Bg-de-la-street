"""Deterministic AEF session driver.

AEF 2.0.0 exposes no CLI for recording task outcomes (xp/cases/trust) or for
creating promotion recommendations, so this driver calls the library entry
point ``aef.lifecycle.handle_task`` and persists the resulting agent state
atomically. It never touches ``.agent/records/`` and never bypasses the
workspace mutation lock.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from aef.lifecycle import handle_task

from tools.workspace_lock import LOCK_PATHS, active_locks

STATE_FILES = {
    "career": ".agent/state/career.json",
    "competencies": ".agent/state/competencies.json",
    "evaluations": ".agent/state/evaluations.json",
}
DIFFICULTIES = {"D1", "D2", "D3", "D4", "D5"}
RISKS = {"R0", "R1", "R2", "R3", "R4"}
REWARDS = {2, 1, 0, -1, -2, -3}


class SessionError(RuntimeError):
    """Raised when the local workspace cannot safely run a task."""


def find_project_root(start: str | Path | None = None) -> Path:
    current = Path(start or os.getcwd()).resolve()
    for candidate in (current, *current.parents):
        if (candidate / ".agent" / "manifest.json").is_file():
            return candidate
    raise SessionError(f"no AEF project (.agent/manifest.json) above {current}")


def _read_json(path: Path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def atomic_write_json(path: str | Path, data) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, ensure_ascii=False, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise
    return path


def lock_present(root: str | Path) -> list[str]:
    return active_locks(root)


def load_agent(root: str | Path) -> dict:
    root = Path(root)
    agent = {}
    for key, relative in STATE_FILES.items():
        path = root / relative
        if not path.is_file():
            raise SessionError(f"missing state file: {relative}")
        agent[key] = _read_json(path)
    return agent


def save_agent(root: str | Path, agent: dict) -> list[Path]:
    written = []
    for key, relative in STATE_FILES.items():
        if key in agent:
            written.append(atomic_write_json(Path(root) / relative, agent[key]))
    return written


def validate_task(task: dict, agent: dict) -> dict:
    if not isinstance(task, dict):
        raise SessionError("task must be a JSON object")
    missing = [key for key in ("competency", "difficulty", "risk", "confidence") if key not in task]
    if missing:
        raise SessionError(f"task missing required field(s): {', '.join(missing)}")
    if task["difficulty"] not in DIFFICULTIES:
        raise SessionError(f"difficulty must be one of {sorted(DIFFICULTIES)}")
    if task["risk"] not in RISKS:
        raise SessionError(f"risk must be one of {sorted(RISKS)}")
    confidence = task["confidence"]
    if not isinstance(confidence, (int, float)) or isinstance(confidence, bool) or not 0 <= confidence <= 1:
        raise SessionError("confidence must be a number in [0, 1]")
    if task["competency"] not in agent["competencies"]:
        raise SessionError(f"unknown competency: {task['competency']!r}")
    return task


def run_task(
    root: str | Path,
    task: dict,
    *,
    reward: int = 1,
    successful: bool = True,
    persist: bool = True,
) -> dict:
    root = Path(root)
    locks = lock_present(root)
    if locks:
        raise SessionError(f"workspace mutation locked by: {', '.join(locks)}")
    if reward not in REWARDS:
        raise SessionError(f"reward must be one of {sorted(REWARDS)}")

    before = load_agent(root)
    validate_task(task, before)
    try:
        result = handle_task(before, task, reward=reward, successful=successful)
    except Exception as exc:  # noqa: BLE001 - surfaced as a typed session failure
        raise SessionError(f"handle_task rejected the task: {exc}") from exc

    completed = result.get("status") == "COMPLETED"
    written: list[Path] = []
    if completed and persist:
        written = save_agent(root, result["agent"])

    return {
        "run": {
            "root": str(root),
            "task": task,
            "reward": reward,
            "successful": successful,
            "persisted": completed and persist,
            "written": [str(path.relative_to(root)) for path in written],
        },
        "before": before,
        "after": result["agent"],
        "result": result,
    }


def summarize(run: dict) -> dict:
    before, after = run["before"], run["after"]
    result = run["result"]
    competency = run["run"]["task"]["competency"]
    return {
        "status": result["status"],
        "persisted": run["run"]["persisted"],
        "competency": competency,
        "career": {
            "level": after["career"].get("level"),
            "xp": after["career"].get("xp"),
            "cases": after["career"].get("cases"),
            "trust": after["career"].get("trust"),
            "probation": after["career"].get("probation"),
        },
        "competency_state": {
            "level": after["competencies"][competency].get("level"),
            "xp": after["competencies"][competency].get("xp"),
            "cases": after["competencies"][competency].get("cases"),
            "trust": after["competencies"][competency].get("trust"),
        },
        "career_readiness": result.get("career_readiness"),
        "competency_readiness": result.get("competency_readiness"),
        "new_recommendations": (result.get("meta") or {}).get("new_recommendations", []),
        "supervision_required": result.get("supervision_required"),
        "changed": {
            "career": before["career"] != after["career"],
            "competency": before["competencies"][competency] != after["competencies"][competency],
        },
    }
