"""Short, opaque identifiers for records and scans."""

from __future__ import annotations

import secrets
import string

_ALPHABET = string.ascii_lowercase + string.digits
_PREFIX_RE = frozenset(string.ascii_lowercase)


def new_id(prefix: str, *, length: int = 12) -> str:
    """Return an identifier such as ``scan_7f3a1c9b2d4e``.

    IDs are for machine use; human-facing labels live in separate fields. The
    random suffix is long enough to avoid collisions in local workspaces without
    making records awkward to read.
    """

    if not prefix or any(char not in _PREFIX_RE for char in prefix):
        raise ValueError("prefix must contain only lower-case letters")
    if length < 6:
        raise ValueError("identifier length must be at least 6 characters")
    suffix = "".join(secrets.choice(_ALPHABET) for _ in range(length))
    return f"{prefix}_{suffix}"
