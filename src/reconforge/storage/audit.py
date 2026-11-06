"""Append-only JSONL audit trail.

The database ``audit_log`` table is the queryable copy; the JSONL file in the
state directory survives database loss and is easy to ship to a SIEM. Both are
written by the same :class:`AuditRecord`, so they cannot drift apart silently.
"""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from reconforge.config.secrets import redact_mapping, redact_text
from reconforge.core.errors import AuditError
from reconforge.core.time import utc_now
from reconforge.storage.records import AuditRecord, encode_json


class AuditLog:
    """Write audit events to an append-only JSONL file."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()

    @staticmethod
    def make_record(
        action: str,
        *,
        workspace_id: str | None = None,
        scan_id: str | None = None,
        actor: str | None = None,
        target: str | None = None,
        decision: str | None = None,
        reason: str | None = None,
        detail: dict[str, object] | None = None,
    ) -> AuditRecord:
        return AuditRecord(
            ts=utc_now(),
            workspace_id=workspace_id,
            scan_id=scan_id,
            actor=actor,
            action=action,
            target=redact_text(target) if target else None,
            decision=decision,
            reason=redact_text(reason) if reason else None,
            detail=redact_mapping(detail or {}),
        )

    def append(
        self,
        action: str,
        *,
        workspace_id: str | None = None,
        scan_id: str | None = None,
        actor: str | None = None,
        target: str | None = None,
        decision: str | None = None,
        reason: str | None = None,
        detail: dict[str, object] | None = None,
    ) -> AuditRecord:
        record = self.make_record(
            action,
            workspace_id=workspace_id,
            scan_id=scan_id,
            actor=actor,
            target=target,
            decision=decision,
            reason=reason,
            detail=detail,
        )
        self.write(record)
        return record

    def write(self, record: AuditRecord) -> None:
        """Persist one already-built record."""

        payload = record.to_dict()
        payload.pop("id", None)
        line = encode_json(payload)

        with self._lock:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                if not self.path.exists():
                    self.path.touch(mode=0o600, exist_ok=True)
                    if os.name == "posix":
                        self.path.chmod(0o600)
                with self.path.open("a", encoding="utf-8") as handle:
                    handle.write(line)
                    handle.write("\n")
                    handle.flush()
                    os.fsync(handle.fileno())
            except OSError as exc:
                raise AuditError(f"cannot write audit log: {self.path}", detail=str(exc)) from exc

    def read(self, *, limit: int = 100) -> tuple[AuditRecord, ...]:
        """Return the most recent records, newest last."""

        if not self.path.exists():
            return ()
        try:
            lines = self.path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError) as exc:
            raise AuditError(f"cannot read audit log: {self.path}", detail=str(exc)) from exc

        records: list[AuditRecord] = []
        for line in lines[-max(1, limit) :]:
            if not line.strip():
                continue
            try:
                payload = json.loads(line)
            except ValueError:
                # A truncated final line can happen after a crash. Skip it rather
                # than making the whole audit trail unreadable.
                continue
            records.append(_record_from_payload(payload))
        return tuple(records)


def _record_from_payload(payload: dict[str, object]) -> AuditRecord:
    from reconforge.core.time import from_iso

    raw_ts = payload.get("ts")
    detail = payload.get("detail")
    return AuditRecord(
        ts=from_iso(str(raw_ts)) if raw_ts else utc_now(),
        workspace_id=_optional_str(payload.get("workspace_id")),
        scan_id=_optional_str(payload.get("scan_id")),
        actor=_optional_str(payload.get("actor")),
        action=str(payload.get("action", "unknown")),
        target=_optional_str(payload.get("target")),
        decision=_optional_str(payload.get("decision")),
        reason=_optional_str(payload.get("reason")),
        detail=detail if isinstance(detail, dict) else {},
    )


def _optional_str(value: object) -> str | None:
    return str(value) if value is not None else None
