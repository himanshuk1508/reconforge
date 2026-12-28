"""Workspace lifecycle on top of storage and XDG paths.

A workspace is the durable home of one engagement. The database is the index;
the ``workspace.yml`` and ``scope.yml`` files under ``<data>/workspaces/<slug>``
are the human-readable source of truth. Scope is immutable for the lifetime of a
workspace unless it is explicitly updated and audited.
"""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from reconforge.config.loader import AppPaths
from reconforge.core.errors import (
    ValidationError,
    WorkspaceError,
    WorkspaceExists,
    WorkspaceNotFound,
)
from reconforge.core.ids import new_id
from reconforge.core.time import to_iso, utc_now
from reconforge.scope.models import ScopeSpec, load_scope_file
from reconforge.storage.records import WorkspaceRecord
from reconforge.storage.retention import CleanupPlan
from reconforge.storage.storage import Storage

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_MAX_NAME = 128
_MAX_CURRENT_BYTES = 1024


@dataclass(frozen=True, slots=True)
class Workspace:
    """A workspace record together with its on-disk documents."""

    record: WorkspaceRecord
    path: Path
    scope: ScopeSpec

    @property
    def id(self) -> str:
        return self.record.id

    @property
    def name(self) -> str:
        return self.record.name

    @property
    def slug(self) -> str:
        return self.record.slug

    def to_dict(self, *, include_scope: bool = True) -> dict[str, Any]:
        payload = self.record.to_dict()
        payload["path"] = str(self.path)
        if include_scope:
            payload["scope"] = self.scope.to_dict()
        return payload


@dataclass(frozen=True, slots=True)
class CleanupOutcome:
    """Database cleanup plan plus report-file and vacuum results."""

    plan: CleanupPlan
    removed_files: tuple[str, ...] = ()
    skipped_files: tuple[str, ...] = ()
    vacuumed: bool = False

    def to_dict(self) -> dict[str, Any]:
        payload = self.plan.to_dict()
        payload["removed_files"] = list(self.removed_files)
        payload["skipped_files"] = list(self.skipped_files)
        payload["vacuumed"] = self.vacuumed
        return payload


def validate_slug(value: str) -> str:
    """Return a canonical workspace slug or raise ``ValidationError``."""

    slug = value.strip().casefold()
    if not _SLUG_RE.match(slug):
        raise ValidationError(
            f"invalid workspace slug: {value!r}",
            detail="use lower-case letters, digits, and dashes (maximum 64 characters)",
        )
    return slug


def slugify(name: str) -> str:
    """Derive a stable slug from a display name."""

    normalized = unicodedata.normalize("NFKD", name.strip())
    ascii_name = normalized.encode("ascii", "ignore").decode("ascii").casefold()
    slug = re.sub(r"[^a-z0-9]+", "-", ascii_name).strip("-")
    slug = slug[:64].strip("-")
    if not slug:
        raise ValidationError(f"cannot derive a workspace slug from {name!r}")
    return validate_slug(slug)


def read_current_slug(state_dir: Path) -> str | None:
    """Read the selected workspace slug without requiring a database."""

    path = Path(state_dir) / "current-workspace"
    try:
        if not path.exists() or path.stat().st_size > _MAX_CURRENT_BYTES:
            return None
        raw = path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        return None
    if not raw:
        return None
    try:
        return validate_slug(raw)
    except ValidationError:
        return None


class WorkspaceService:
    """Create, open, update, and remove workspaces."""

    def __init__(self, storage: Storage, paths: AppPaths) -> None:
        self._storage = storage
        self._paths = paths

    @property
    def workspaces_dir(self) -> Path:
        return self._paths.data_dir / "workspaces"

    @property
    def storage(self) -> Storage:
        """The storage instance the service is bound to.

        Exposed so a command can hand the same connection to the engine without
        opening a second SQLite handle.
        """

        return self._storage

    @property
    def current_file(self) -> Path:
        return self._paths.state_dir / "current-workspace"

    def workspace_path(self, slug: str) -> Path:
        return self.workspaces_dir / validate_slug(slug)

    async def create(
        self,
        name: str,
        scope: ScopeSpec,
        *,
        slug: str | None = None,
        authorization_ref: str | None = None,
        use: bool = True,
    ) -> Workspace:
        display_name = _validate_name(name)
        workspace_slug = validate_slug(slug) if slug else slugify(display_name)
        path = self.workspace_path(workspace_slug)

        if await self._storage.get_workspace_by_slug(workspace_slug) is not None:
            raise WorkspaceExists(f"workspace already exists: {workspace_slug}")
        if path.exists():
            raise WorkspaceExists(f"workspace directory already exists: {path}")

        now = utc_now()
        record = WorkspaceRecord(
            id=new_id("ws"),
            name=display_name,
            slug=workspace_slug,
            created_at=now,
            updated_at=now,
            scope_json=scope.to_dict(),
            scope_digest=scope.digest,
            authorization_ref=authorization_ref or scope.authorization_reference,
        )

        await asyncio.to_thread(self._write_workspace, path, record, scope)
        try:
            await self._storage.create_workspace(record)
        except BaseException:
            await asyncio.to_thread(_remove_tree, path)
            raise

        await self._storage.record_audit(
            "workspace.created",
            workspace_id=record.id,
            target=str(path),
            detail={
                "slug": workspace_slug,
                "scope_digest": scope.digest,
                "authorization_ref": record.authorization_ref,
            },
        )
        if use:
            await self.set_current(workspace_slug)
        return Workspace(record=record, path=path, scope=scope)

    async def open(self, slug: str | None = None) -> Workspace:
        workspace_slug = slug or self.current_slug()
        if workspace_slug is None:
            raise WorkspaceNotFound(
                "no workspace selected",
                detail="pass a slug or run 'reconforge workspace use <slug>'",
            )
        record = await self._storage.require_workspace(workspace_slug)
        path = self.workspace_path(record.slug)
        if not path.is_dir():
            raise WorkspaceError(f"workspace directory is missing: {path}")

        scope_file = path / "scope.yml"
        if scope_file.exists():
            scope = await asyncio.to_thread(load_scope_file, scope_file)
        else:
            scope = ScopeSpec.from_mapping(record.scope_json, path="scope")

        if scope.digest != record.scope_digest:
            raise WorkspaceError(
                f"scope file changed since workspace {record.slug} was created",
                detail="run 'reconforge workspace update <slug> --scope <file>' to accept it",
            )
        return Workspace(record=record, path=path, scope=scope)

    async def current(self) -> Workspace | None:
        slug = self.current_slug()
        if slug is None:
            return None
        return await self.open(slug)

    async def list(self) -> tuple[WorkspaceRecord, ...]:
        return await self._storage.list_workspaces()

    def current_slug(self) -> str | None:
        return read_current_slug(self._paths.state_dir)

    async def set_current(self, slug: str) -> None:
        workspace_slug = validate_slug(slug)
        record = await self._storage.require_workspace(workspace_slug)
        await asyncio.to_thread(self._write_current, workspace_slug)
        await self._storage.record_audit(
            "workspace.selected",
            workspace_id=record.id,
            target=workspace_slug,
        )

    async def clear_current(self) -> None:
        await asyncio.to_thread(_unlink_if_exists, self.current_file)

    async def update_scope(
        self,
        slug: str,
        scope: ScopeSpec,
        *,
        authorization_ref: str | None = None,
    ) -> Workspace:
        existing = await self._storage.require_workspace(validate_slug(slug))
        path = self.workspace_path(existing.slug)
        if not path.is_dir():
            raise WorkspaceError(f"workspace directory is missing: {path}")

        reference = authorization_ref or scope.authorization_reference
        record = await self._storage.update_workspace_scope(
            existing.id,
            scope=scope.to_dict(),
            scope_digest=scope.digest,
            authorization_ref=reference,
        )
        await asyncio.to_thread(self._write_workspace, path, record, scope)
        await self._storage.record_audit(
            "workspace.scope_updated",
            workspace_id=record.id,
            target=str(path),
            detail={"scope_digest": scope.digest, "authorization_ref": reference},
        )
        return Workspace(record=record, path=path, scope=scope)

    async def delete(self, slug: str, *, purge: bool = True) -> None:
        record = await self._storage.require_workspace(validate_slug(slug))
        path = self.workspace_path(record.slug)
        await self._storage.delete_workspace(record.id)
        if purge:
            await asyncio.to_thread(_remove_tree, path)
        if self.current_slug() == record.slug:
            await self.clear_current()
        await self._storage.record_audit(
            "workspace.deleted",
            workspace_id=record.id,
            target=str(path),
            detail={"purged": purge},
        )

    async def cleanup(
        self,
        slug: str,
        *,
        older_than_days: int,
        confirm: bool = False,
        vacuum: bool = False,
    ) -> CleanupOutcome:
        """Preview or apply retention cleanup for one workspace.

        Without ``confirm=True`` this only reports what would be removed. When
        confirmed, stale database rows are deleted, report files are removed
        only when they resolve inside ``<workspace>/reports``, and ``VACUUM``
        runs only when requested. Audit records are never removed.
        """

        if (
            isinstance(older_than_days, bool)
            or not isinstance(older_than_days, int)
            or not 1 <= older_than_days <= 3650
        ):
            raise ValidationError("older_than_days must be an integer between 1 and 3650")
        record = await self._storage.require_workspace(validate_slug(slug))
        workspace_dir = self.workspace_path(record.slug)
        dry_run = not confirm
        plan = await self._storage.cleanup_workspace(
            record.id,
            older_than_days=older_than_days,
            dry_run=dry_run,
        )
        removed: tuple[str, ...] = ()
        skipped: tuple[str, ...] = ()
        vacuumed = False
        if confirm:
            reports_dir = workspace_dir / "reports"
            removed, skipped = await asyncio.to_thread(
                _remove_report_files,
                plan.report_paths,
                reports_dir,
                workspace_dir,
            )
            if vacuum:
                await self._storage.vacuum()
                vacuumed = True
        await self._storage.record_audit(
            "workspace.cleanup",
            workspace_id=record.id,
            target=str(workspace_dir),
            detail={
                "dry_run": dry_run,
                "older_than_days": older_than_days,
                "scans": plan.scans,
                "assets": plan.assets,
                "findings": plan.findings,
                "reports": plan.reports,
                "removed_files": len(removed),
                "skipped_files": len(skipped),
                "cache_entries": plan.cache_entries,
                "vacuumed": vacuumed,
            },
        )
        return CleanupOutcome(
            plan=plan,
            removed_files=removed,
            skipped_files=skipped,
            vacuumed=vacuumed,
        )

    # -- file helpers -------------------------------------------------------

    def _write_workspace(self, path: Path, record: WorkspaceRecord, scope: ScopeSpec) -> None:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name == "posix":
            path.chmod(0o700)

        workspace_doc = {
            "version": 1,
            "name": record.name,
            "slug": record.slug,
            "created_at": to_iso(record.created_at),
            "updated_at": to_iso(record.updated_at),
            "authorization_ref": record.authorization_ref,
            "config": {},
        }
        _write_yaml(path / "workspace.yml", workspace_doc)
        _write_yaml(path / "scope.yml", scope.to_dict())

    def _write_current(self, slug: str) -> None:
        self.current_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = self.current_file.with_name(f".{self.current_file.name}.tmp")
        tmp.write_text(f"{slug}\n", encoding="utf-8")
        if os.name == "posix":
            tmp.chmod(0o600)
        tmp.replace(self.current_file)


def _validate_name(name: str) -> str:
    display = name.strip()
    if not display:
        raise ValidationError("workspace name must not be empty")
    if len(display) > _MAX_NAME:
        raise ValidationError(f"workspace name must be at most {_MAX_NAME} characters")
    if _CONTROL_RE.search(display):
        raise ValidationError("workspace name contains control characters")
    return display


def _write_yaml(path: Path, payload: dict[str, Any]) -> None:
    tmp = path.with_name(f".{path.name}.tmp")
    text = yaml.safe_dump(payload, sort_keys=False, allow_unicode=True)
    try:
        tmp.write_text(text, encoding="utf-8")
        if os.name == "posix":
            tmp.chmod(0o600)
        tmp.replace(path)
    except OSError as exc:
        raise WorkspaceError(f"cannot write workspace file: {path}", detail=str(exc)) from exc
    finally:
        if tmp.exists():
            tmp.unlink(missing_ok=True)


def _remove_tree(path: Path) -> None:
    if not path.exists():
        return
    try:
        shutil.rmtree(path)
    except OSError as exc:
        raise WorkspaceError(f"cannot remove workspace directory: {path}", detail=str(exc)) from exc


def _unlink_if_exists(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError as exc:
        raise WorkspaceError(f"cannot remove file: {path}", detail=str(exc)) from exc


def _remove_report_files(
    paths: tuple[str, ...],
    reports_dir: Path,
    workspace_dir: Path,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Remove report files that resolve inside the workspace reports directory."""

    removed: list[str] = []
    skipped: list[str] = []
    root = reports_dir.resolve()
    for raw in paths:
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = workspace_dir / candidate
        display = str(candidate)
        try:
            resolved = candidate.resolve()
            if resolved == root or not resolved.is_relative_to(root):
                skipped.append(display)
                continue
            if not resolved.exists() or not resolved.is_file():
                skipped.append(display)
                continue
            resolved.unlink()
        except OSError:
            skipped.append(display)
            continue
        removed.append(display)
    return tuple(removed), tuple(skipped)
