"""A local checklist with three deadlines.

Windows are measured from the start the operator records. They are this
project's clock, not a phase model from another framework.

0-24h: know what the CVE is, say so, and open the obvious work.
24-48h: replace assumptions with evidence.
48-72h: act, record what remains, and hand the pack off.
"""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from rapid_response_kit.errors import UsageError
from rapid_response_kit.intake.cache import format_utc, parse_utc, utc_now
from rapid_response_kit.jsonio import dump_json, load_json

STATE_VERSION = 1


@dataclass(frozen=True)
class TaskSpec:
    window: str
    task_id: str
    title: str
    due_hours: int


TASKS: tuple[TaskSpec, ...] = (
    TaskSpec("0-24h", "intake", "Save intake from NVD, KEV, and EPSS", 24),
    TaskSpec("0-24h", "exposure", "Record an exposure score and the evidence behind it", 24),
    TaskSpec("0-24h", "notice", "Send the stakeholder summary draft", 24),
    TaskSpec(
        "0-24h", "mitigation", "Identify an emergency mitigation from a vendor or KEV action", 24
    ),
    TaskSpec("0-24h", "detect", "Open the detection stub for review", 24),
    TaskSpec("24-48h", "checklist", "Fill the exposure checklist with asset evidence", 48),
    TaskSpec("24-48h", "detect-review", "Review the detection stub with the log owner", 48),
    TaskSpec("24-48h", "patch-status", "Record patch availability from the vendor advisory", 48),
    TaskSpec("24-48h", "update", "Send a status update", 48),
    TaskSpec(
        "48-72h",
        "mitigate-or-schedule",
        "Apply or schedule the mitigation and record residual risk",
        72,
    ),
    TaskSpec("48-72h", "gaps", "Record detection gaps that are still open", 72),
    TaskSpec("48-72h", "handoff", "Close the pack or name the handoff owner", 72),
    TaskSpec("48-72h", "retro", "Note where the score and the facts disagreed", 72),
)

_BY_ID = {task.task_id: task for task in TASKS}


@dataclass(frozen=True)
class TaskState:
    task_id: str
    window: str
    title: str
    deadline: str
    done: bool
    done_at: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "window": self.window,
            "title": self.title,
            "deadline": self.deadline,
            "done": self.done,
            "done_at": self.done_at,
        }


@dataclass(frozen=True)
class Timeline:
    cve_id: str
    started_at: str
    tasks: tuple[TaskState, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "timeline_version": STATE_VERSION,
            "cve_id": self.cve_id,
            "started_at": self.started_at,
            "tasks": [task.to_dict() for task in self.tasks],
        }


def init_timeline(cve_id: str, started_at: datetime) -> Timeline:
    if started_at.tzinfo is None:
        raise UsageError("timestamp must include a timezone")
    tasks = []
    for spec in TASKS:
        deadline = format_utc(started_at + timedelta(hours=spec.due_hours))
        tasks.append(
            TaskState(
                task_id=spec.task_id,
                window=spec.window,
                title=spec.title,
                deadline=deadline,
                done=False,
                done_at=None,
            )
        )
    return Timeline(cve_id=cve_id, started_at=format_utc(started_at), tasks=tuple(tasks))


def load_timeline(path: Path) -> Timeline:
    data = load_json(path)
    if data.get("timeline_version") != STATE_VERSION:
        raise UsageError(f"unsupported timeline_version in {path}")
    cve_id = data.get("cve_id")
    started = data.get("started_at")
    raw_tasks = data.get("tasks")
    if (
        not isinstance(cve_id, str)
        or not isinstance(started, str)
        or not isinstance(raw_tasks, list)
    ):
        raise UsageError(f"{path} is missing cve_id, started_at, or tasks")
    parse_utc(started)
    if len(raw_tasks) != len(TASKS):
        raise UsageError(f"{path} does not have the {len(TASKS)} milestone tasks")
    seen: list[str] = []
    tasks: list[TaskState] = []
    for item in raw_tasks:
        if not isinstance(item, dict):
            raise UsageError(f"{path} has a task that is not an object")
        task_id = item.get("task_id")
        if not isinstance(task_id, str) or task_id not in _BY_ID:
            raise UsageError(f"unknown timeline task: {task_id!r}")
        spec = _BY_ID[task_id]
        done = item.get("done")
        done_at = item.get("done_at")
        if not isinstance(done, bool):
            raise UsageError(f"task {task_id} is missing a boolean done field")
        if done_at is not None and not isinstance(done_at, str):
            raise UsageError(f"task {task_id} done_at must be a string or null")
        if done and not isinstance(done_at, str):
            raise UsageError(f"task {task_id} is done but has no done_at")
        if not done and done_at is not None:
            raise UsageError(f"task {task_id} is not done but has done_at")
        if item.get("window") != spec.window or item.get("title") != spec.title:
            raise UsageError(f"task {task_id} does not match the current milestone text")
        deadline = item.get("deadline")
        if not isinstance(deadline, str):
            raise UsageError(f"task {task_id} is missing a deadline")
        parse_utc(deadline)
        seen.append(task_id)
        tasks.append(
            TaskState(
                task_id=task_id,
                window=spec.window,
                title=spec.title,
                deadline=deadline,
                done=done,
                done_at=done_at,
            )
        )
    if seen != [task.task_id for task in TASKS]:
        raise UsageError(f"{path} tasks are missing, duplicated, or out of order")
    return Timeline(cve_id=cve_id, started_at=started, tasks=tuple(tasks))


def save_timeline(path: Path, timeline: Timeline) -> None:
    dump_json(path, timeline.to_dict())


def complete_task(timeline: Timeline, task_id: str, done_at: datetime) -> tuple[Timeline, bool]:
    """Mark a task done. Returns the timeline and whether this call changed it."""

    if task_id not in _BY_ID:
        known = ", ".join(task.task_id for task in TASKS)
        raise UsageError(f"unknown task {task_id!r}. Known tasks: {known}")
    updated: list[TaskState] = []
    changed = False
    for task in timeline.tasks:
        if task.task_id != task_id:
            updated.append(task)
            continue
        if task.done:
            updated.append(task)
            continue
        changed = True
        updated.append(
            TaskState(
                task_id=task.task_id,
                window=task.window,
                title=task.title,
                deadline=task.deadline,
                done=True,
                done_at=format_utc(done_at),
            )
        )
    return Timeline(timeline.cve_id, timeline.started_at, tuple(updated)), changed


def task_status(task: TaskState, now: datetime) -> str:
    if task.done:
        return "done"
    if now > parse_utc(task.deadline):
        return "overdue"
    return "pending"


def render_timeline(timeline: Timeline, now: datetime) -> str:
    lines = [
        f"# 72-hour timeline: {timeline.cve_id}",
        "",
        f"Started {timeline.started_at}. Status as of {format_utc(now)}.",
        "",
    ]
    current = ""
    for task in timeline.tasks:
        if task.window != current:
            current = task.window
            lines.extend([f"## {current}", ""])
        lines.append(
            f"- [{task_status(task, now)}] `{task.task_id}` {task.title} (due {task.deadline})"
        )
    lines.append("")
    return "\n".join(lines)


def init_at(path: Path, cve_id: str, started_at: datetime, *, force: bool) -> Timeline:
    if path.exists() and not force:
        raise UsageError(f"{path} already exists. Pass --force to replace it.")
    timeline = init_timeline(cve_id, started_at)
    save_timeline(path, timeline)
    return timeline


def clock_or(value: str | None, default: Callable[[], datetime] | None = None) -> datetime:
    if value is None:
        return (default or utc_now)()
    return parse_utc(value)
