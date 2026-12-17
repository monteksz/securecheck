"""Sanitize error strings before persisting/displaying them."""
from __future__ import annotations

from securecheck_scanner.sanitize import sanitize_text


def sanitize_error(text: str | None, max_len: int = 300) -> str:
    return sanitize_text(text or "", max_len)
