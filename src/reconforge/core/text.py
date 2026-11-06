"""Text sanitisation for terminal, log, and report output.

Reconnaissance data is attacker-controlled. ANSI escapes and control characters
must never reach the operator's terminal unescaped.
"""

from __future__ import annotations

import re

_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def strip_control(value: str) -> str:
    """Remove ANSI escape sequences and non-printing control characters."""

    return _CONTROL_RE.sub("", _ANSI_RE.sub("", value))
