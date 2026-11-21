"""Shared file-priority and wall-clock budget policy for SecureChat analysis."""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime
import os
import time
from typing import Iterator
from zoneinfo import ZoneInfo


PRIORITY_EXTENSIONS = frozenset({
    ".exe", ".msi", ".scr",
    ".js", ".vbs", ".wsf", ".ps1", ".bat", ".cmd",
    ".zip", ".rar", ".7z",
    ".pdf",
    ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".dll", ".sys", ".bin",
    ".html", ".htm", ".svg",
    ".jpg", ".jpeg", ".png", ".webp",
    ".eml", ".msg",
    ".py", ".sh", ".jar",
})

NON_PRIORITY_EXTENSIONS = frozenset({
    ".tar", ".gz", ".tgz", ".bz2", ".xz",
    ".txt", ".log", ".csv", ".tsv", ".json", ".xml", ".yaml", ".yml", ".ini", ".conf",
    ".bmp", ".tif", ".tiff", ".gif", ".heic",
    ".so", ".dylib", ".elf",
    ".ts", ".php", ".pl", ".rb", ".bash",
    ".mhtml", ".mht",
    ".sql", ".db", ".sqlite",
    ".iso", ".img", ".vhd", ".vhdx", ".qcow2",
    ".deb", ".rpm", ".apk", ".whl", ".war", ".class",
    ".rtf", ".odt", ".ods", ".odp",
    ".pem", ".crt", ".cer", ".p12", ".pfx", ".key",
    ".mp3", ".mp4", ".wav", ".avi", ".ttf", ".otf",
})


def _budget_setting(name: str, default: int, maximum: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except (TypeError, ValueError, OverflowError):
        value = default
    return max(1, min(value, maximum))


NON_PRIORITY_BUDGET_SECONDS = _budget_setting(
    "SECURECHAT_NON_PRIORITY_ANALYSIS_BUDGET_SECONDS", 300, 300
)
PRIORITY_BUDGET_SECONDS = _budget_setting(
    "SECURECHAT_PRIORITY_ANALYSIS_BUDGET_SECONDS", 600, 1800
)


def classify_file_priority(filename: str | None) -> str:
    """Classify by extension; an unknown extension remains explicitly unknown."""
    extension = os.path.splitext(str(filename or ""))[1].lower()
    if extension in PRIORITY_EXTENSIONS:
        return "priority"
    if extension in NON_PRIORITY_EXTENSIONS:
        return "non_priority"
    return "unknown"


class AnalysisBudgetExceeded(TimeoutError):
    """Raised at a safe checkpoint when the shared analysis deadline expires."""


@dataclass
class AnalysisBudget:
    filename: str
    priority_classification: str
    started_at: float
    deadline: float
    budget_seconds: int
    started_at_wall: datetime

    @property
    def remaining_seconds(self) -> float:
        return max(0.0, self.deadline - time.monotonic())

    @property
    def elapsed_seconds(self) -> float:
        return max(0.0, time.monotonic() - self.started_at)

    @property
    def deadline_reached(self) -> bool:
        return self.remaining_seconds <= 0

    def consider_detected_type(self, detected_type: str, *, root_item: bool) -> None:
        """Upgrade a root item when signature detection finds a priority type."""
        if not root_item or self.priority_classification == "priority":
            return
        normalized = str(detected_type or "").lower()
        extension = os.path.splitext(self.filename)[1].lower()
        if normalized == "zip container" and extension in {".apk", ".whl", ".war"}:
            return
        priority_signatures = (
            "windows pe", "elf binary", "mach-o", "webassembly", "zip container",
            "rar archive", "7-zip archive", "pdf document", "ole compound file", " image",
        )
        if not any(signature in normalized for signature in priority_signatures):
            return
        self.priority_classification = "priority"
        self.budget_seconds = PRIORITY_BUDGET_SECONDS
        self.deadline = self.started_at + self.budget_seconds

    def snapshot(self) -> dict:
        return {
            "priority_classification": self.priority_classification,
            "budget_seconds": self.budget_seconds,
            "elapsed_seconds": round(self.elapsed_seconds, 3),
            "remaining_seconds": round(self.remaining_seconds, 3),
            "deadline_reached": self.deadline_reached,
            "started_at": self.started_at_wall.strftime("%Y-%m-%d %H:%M:%S"),
            "finished_at": datetime.now(ZoneInfo("Asia/Kolkata")).strftime("%Y-%m-%d %H:%M:%S"),
        }


_ACTIVE_BUDGET: ContextVar[AnalysisBudget | None] = ContextVar(
    "securechat_analysis_budget", default=None
)


@contextmanager
def use_analysis_budget(filename: str | None) -> Iterator[AnalysisBudget]:
    """Create one root budget, or share the already-active parent budget."""
    active = _ACTIVE_BUDGET.get()
    if active is not None:
        yield active
        return

    name = str(filename or "")
    priority_classification = classify_file_priority(name)
    is_priority = priority_classification == "priority"
    budget_seconds = PRIORITY_BUDGET_SECONDS if is_priority else NON_PRIORITY_BUDGET_SECONDS
    started_at = time.monotonic()
    started_at_wall = datetime.now(ZoneInfo("Asia/Kolkata"))
    budget = AnalysisBudget(
        filename=name,
        priority_classification=priority_classification,
        started_at=started_at,
        deadline=started_at + budget_seconds,
        budget_seconds=budget_seconds,
        started_at_wall=started_at_wall,
    )
    token = _ACTIVE_BUDGET.set(budget)
    try:
        yield budget
    finally:
        _ACTIVE_BUDGET.reset(token)


def current_analysis_budget() -> AnalysisBudget | None:
    return _ACTIVE_BUDGET.get()


def remaining_analysis_seconds() -> float | None:
    budget = current_analysis_budget()
    return budget.remaining_seconds if budget is not None else None


def check_analysis_budget() -> None:
    budget = current_analysis_budget()
    if budget is not None and budget.deadline_reached:
        raise AnalysisBudgetExceeded(
            f"The shared {budget.budget_seconds}-second analysis deadline was reached."
        )
