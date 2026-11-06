"""Workspace lifecycle and on-disk document tests."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
import yaml

from reconforge.config.loader import AppPaths
from reconforge.core.errors import (
    ValidationError,
    WorkspaceError,
    WorkspaceExists,
    WorkspaceNotFound,
)
from reconforge.core.workspaces import (
    WorkspaceService,
    read_current_slug,
    slugify,
    validate_slug,
)
from reconforge.storage import AuditLog, Storage
from tests.support import make_scope


def _paths(tmp_path: Path) -> AppPaths:
    data = tmp_path / "data"
    state = tmp_path / "state"
    return AppPaths(
        config_dir=tmp_path / "config",
        config_file=tmp_path / "config" / "config.yml",
        data_dir=data,
        db_path=data / "reconforge.db",
        cache_dir=tmp_path / "cache",
        state_dir=state,
        log_dir=state / "logs",
    )


@pytest.fixture
def service(tmp_path: Path):
    paths = _paths(tmp_path)
    storage = Storage.open(
        paths.db_path,
        audit_log=AuditLog(paths.state_dir / "audit.jsonl"),
    )
    instance = WorkspaceService(storage, paths)
    try:
        yield instance
    finally:
        storage.close()


async def test_create_writes_files_database_and_current_pointer(
    service: WorkspaceService, tmp_path: Path
) -> None:
    scope = make_scope(domains=("example.com",), methods=("GET", "HEAD"))
    workspace = await service.create("Acme Lab", scope, authorization_ref="TICKET-7")

    assert workspace.slug == "acme-lab"
    assert workspace.path == tmp_path / "data" / "workspaces" / "acme-lab"
    assert workspace.path.is_dir()
    assert (workspace.path / "workspace.yml").exists()
    assert (workspace.path / "scope.yml").exists()
    assert (workspace.path / "workspace.yml").stat().st_mode & 0o777 == 0o600
    assert (workspace.path / "scope.yml").stat().st_mode & 0o777 == 0o600
    if os.name == "posix":
        assert workspace.path.stat().st_mode & 0o777 == 0o700

    workspace_doc = yaml.safe_load((workspace.path / "workspace.yml").read_text(encoding="utf-8"))
    assert workspace_doc["name"] == "Acme Lab"
    assert workspace_doc["authorization_ref"] == "TICKET-7"
    assert workspace_doc["config"] == {}

    opened = await service.open("acme-lab")
    assert opened.record == workspace.record
    assert opened.scope.digest == scope.digest
    assert service.current_slug() == "acme-lab"
    assert read_current_slug(tmp_path / "state") == "acme-lab"

    audit = await service._storage.list_audit(workspace_id=workspace.id)
    assert [record.action for record in audit] == ["workspace.selected", "workspace.created"]


async def test_create_uses_scope_authorization_reference(service: WorkspaceService) -> None:
    workspace = await service.create("Ref", make_scope())
    assert workspace.record.authorization_ref == "TEST-AUTHORIZATION"


async def test_duplicate_workspace_is_rejected(service: WorkspaceService) -> None:
    await service.create("Acme", make_scope())
    with pytest.raises(WorkspaceExists):
        await service.create("Acme", make_scope())
    with pytest.raises(WorkspaceExists):
        await service.create("Other", make_scope(), slug="acme")


async def test_open_requires_a_selected_workspace(service: WorkspaceService) -> None:
    with pytest.raises(WorkspaceNotFound, match="no workspace selected"):
        await service.open()


async def test_scope_file_change_is_detected(service: WorkspaceService) -> None:
    workspace = await service.create("Acme", make_scope(domains=("example.com",)))
    scope_file = workspace.path / "scope.yml"
    document = yaml.safe_load(scope_file.read_text(encoding="utf-8"))
    document["allow"]["domains"] = ["example.org"]
    scope_file.write_text(yaml.safe_dump(document), encoding="utf-8")

    with pytest.raises(WorkspaceError, match="scope file changed"):
        await service.open("acme")


async def test_update_scope_accepts_a_changed_policy(service: WorkspaceService) -> None:
    workspace = await service.create("Acme", make_scope(domains=("example.com",)))
    new_scope = make_scope(domains=("example.org",))

    updated = await service.update_scope("acme", new_scope, authorization_ref="TICKET-9")

    assert updated.scope.digest == new_scope.digest
    assert updated.record.scope_digest == new_scope.digest
    assert updated.record.authorization_ref == "TICKET-9"
    opened = await service.open("acme")
    assert opened.scope.digest == new_scope.digest

    audit = await service._storage.list_audit(workspace_id=workspace.id)
    assert "workspace.scope_updated" in {record.action for record in audit}


async def test_current_workspace_can_be_changed_and_cleared(service: WorkspaceService) -> None:
    first = await service.create("First", make_scope(), use=False)
    second = await service.create("Second", make_scope(), use=False)

    assert service.current_slug() is None
    await service.set_current(first.slug)
    assert (await service.current()).record == first.record
    await service.set_current(second.slug)
    assert service.current_slug() == "second"

    await service.clear_current()
    assert service.current_slug() is None
    assert await service.current() is None


async def test_list_and_delete_workspace(service: WorkspaceService) -> None:
    first = await service.create("Alpha", make_scope(), use=False)
    second = await service.create("Beta", make_scope(), use=False)
    await service.set_current(second.slug)

    records = await service.list()
    assert [record.slug for record in records] == ["alpha", "beta"]

    await service.delete(first.slug)
    assert [record.slug for record in await service.list()] == ["beta"]
    assert not first.path.exists()

    await service.delete(second.slug)
    assert service.current_slug() is None
    assert not second.path.exists()
    assert await service.list() == ()


async def test_delete_missing_workspace(service: WorkspaceService) -> None:
    with pytest.raises(WorkspaceNotFound):
        await service.delete("missing")


def test_slug_helpers() -> None:
    assert slugify("Acme Lab / 2026") == "acme-lab-2026"
    assert slugify("  Ünïcode Name  ") == "unicode-name"
    assert validate_slug("lab-1") == "lab-1"
    with pytest.raises(ValidationError, match="invalid workspace slug"):
        validate_slug("../escape")
    with pytest.raises(ValidationError, match="cannot derive"):
        slugify("///")


async def test_invalid_workspace_name_and_slug(service: WorkspaceService) -> None:
    with pytest.raises(ValidationError, match="must not be empty"):
        await service.create("   ", make_scope())
    with pytest.raises(ValidationError, match="control characters"):
        await service.create("bad\x00name", make_scope())
    with pytest.raises(ValidationError, match="invalid workspace slug"):
        await service.create("Name", make_scope(), slug="Bad Slug")
