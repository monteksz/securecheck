"""Secret redaction for evidence excerpts and log lines."""
from __future__ import annotations

import re

#: Bounded excerpt length for evidence.
MAX_EXCERPT = 400

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # Bearer tokens
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer [REDACTED]"),
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S), "[REDACTED PRIVATE KEY]"),
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "[REDACTED PRIVATE KEY]"),
    # password / secret / token key=value or key: value
    (re.compile(r"(?i)\b(pass(word|wd|phrase)?|secret|token|api[_-]?key|authorization|credential)(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|\S+)"), r"\1\3[REDACTED]"),
    # ssh private key material lines (base64 40+ chars) that are not paths/hashes
    (re.compile(r"(?i)(ssh-(rsa|ed25519|dss)\s+)[A-Za-z0-9+/=]{32,}"), r"\1[REDACTED]"),
    # URL userinfo
    (re.compile(r"(?i)(://[^/\s:@]+):([^@\s]+)@"), r"\1:[REDACTED]@"),
]


def sanitize_text(text: str | None, max_len: int = MAX_EXCERPT) -> str:
    """Redact secret-looking fragments and bound the length."""
    if not text:
        return ""
    out = text
    for pat, repl in _PATTERNS:
        out = pat.sub(repl, out)
    if len(out) > max_len:
        out = out[: max_len - 3] + "..."
    return out


def sanitize_line(line: str, max_len: int = MAX_EXCERPT) -> str:
    return sanitize_text(line.replace("\x00", "").strip(), max_len)
