"""Report redaction pass for secrets, sensitive parameters, and control bytes.

The report builder runs every dynamic value through these helpers before the
immutable document is created, so renderers never need to guess which fields
might contain credentials.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from reconforge.config.secrets import is_sensitive_key, redact_text
from reconforge.core.text import strip_control

MAX_REPORT_STRING = 4096

_REPORT_SENSITIVE_KEY = re.compile(
    r"(?i)(session|signature|credential|private[-_]?key|client[-_]?secret)"
)
_QUERY_SECRET = re.compile(
    r"(?i)([?&](?:api[-_]?key|apikey|access[-_]?token|refresh[-_]?token|id[-_]?token"
    r"|token|secret|password|passwd|client[-_]?secret|key|sig|signature|session"
    r"|auth|authorization|code|state)=)[^&#\s\"'<>]+"
)


def is_report_sensitive_key(key: str) -> bool:
    """Return whether ``key`` should have its value redacted in reports."""

    return is_sensitive_key(key) or bool(_REPORT_SENSITIVE_KEY.search(key))


def redact_report_text(value: str) -> str:
    """Sanitize and redact one report string, bounding its length."""

    cleaned = strip_control(value)
    cleaned = redact_text(cleaned)
    cleaned = _QUERY_SECRET.sub(r"\1***", cleaned)
    if len(cleaned) > MAX_REPORT_STRING:
        return cleaned[: MAX_REPORT_STRING - 3] + "..."
    return cleaned


def redact_value(value: Any) -> Any:
    """Recursively redact strings, mapping keys, and nested containers."""

    if value is None or isinstance(value, bool | int | float):
        return value
    if isinstance(value, str):
        return redact_report_text(value)
    if isinstance(value, Mapping):
        redacted: dict[str, Any] = {}
        for raw_key, item in value.items():
            key = str(raw_key)
            if is_report_sensitive_key(key):
                redacted[redact_report_text(key)] = "***"
            else:
                redacted[redact_report_text(key)] = redact_value(item)
        return redacted
    if isinstance(value, list | tuple | set | frozenset):
        return [redact_value(item) for item in value]
    return redact_report_text(str(value))
