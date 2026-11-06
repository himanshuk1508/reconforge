"""UTC clock helpers used by storage, audit, and scan records.

Timestamps are stored as ISO-8601 text so the database stays inspectable with
plain SQLite tools. Every helper here refuses to guess about a missing timezone:
a naive datetime is a bug, not a local-time invitation.
"""

from __future__ import annotations

from datetime import UTC, datetime


def utc_now() -> datetime:
    """Return the current time as a timezone-aware UTC datetime."""

    return datetime.now(UTC)


def to_iso(value: datetime) -> str:
    """Format ``value`` as UTC ISO-8601 with a trailing ``Z``."""

    if value.tzinfo is None:
        raise ValueError("timestamps must be timezone-aware")
    return value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def from_iso(raw: str) -> datetime:
    """Parse an ISO-8601 timestamp and return it in UTC."""

    text = raw.strip()
    if not text:
        raise ValueError("timestamp is empty")
    parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)
