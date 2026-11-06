"""UTC timestamp helpers and opaque identifier generation."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest

from reconforge.core.ids import new_id
from reconforge.core.time import from_iso, to_iso, utc_now


def test_new_id_has_prefix_and_requested_length() -> None:
    identifier = new_id("scan", length=10)
    prefix, _, suffix = identifier.partition("_")
    assert prefix == "scan"
    assert len(suffix) == 10
    assert suffix.isalnum()
    assert new_id("ws") != new_id("ws")


def test_new_id_rejects_bad_prefix_and_short_length() -> None:
    with pytest.raises(ValueError, match="prefix"):
        new_id("Scan")
    with pytest.raises(ValueError, match="prefix"):
        new_id("")
    with pytest.raises(ValueError, match="at least 6"):
        new_id("scan", length=5)


def test_utc_now_is_timezone_aware() -> None:
    now = utc_now()
    assert now.tzinfo is UTC
    assert abs((now - datetime.now(UTC)).total_seconds()) < 5


def test_to_iso_requires_aware_datetimes_and_uses_z() -> None:
    assert to_iso(datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)) == ("2026-01-02T03:04:05.000000Z")

    plus_two = timezone(timedelta(hours=2))
    shifted = datetime(2026, 1, 2, 5, 4, 5, tzinfo=plus_two)
    assert to_iso(shifted) == "2026-01-02T03:04:05.000000Z"

    naive = datetime.fromisoformat("2026-01-02T03:04:05")
    with pytest.raises(ValueError, match="timezone-aware"):
        to_iso(naive)


def test_from_iso_normalises_to_utc() -> None:
    parsed = from_iso("2026-01-02T05:04:05+02:00")
    assert parsed == datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
    assert from_iso("2026-01-02T03:04:05Z") == parsed
    assert from_iso("2026-01-02T03:04:05").tzinfo is UTC

    with pytest.raises(ValueError, match="empty"):
        from_iso("   ")
