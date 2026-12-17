"""Progress/percentage helpers shared by API and worker."""
from __future__ import annotations


def progress_percent(executed: int, total: int) -> int:
    if total <= 0:
        return 0
    return max(0, min(100, int(round(100.0 * executed / total))))
