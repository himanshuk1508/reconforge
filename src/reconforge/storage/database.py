"""Synchronous SQLite core used by every repository.

One connection owns the file, guarded by a re-entrant lock because repositories
run inside :func:`asyncio.to_thread`. WAL mode keeps readers from blocking the
writer and ``busy_timeout`` gives short-lived contention a chance to resolve
instead of failing immediately.
"""

from __future__ import annotations

import os
import re
import sqlite3
import threading
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any, cast

from reconforge.core.errors import MigrationError, StorageError

_MIGRATION_RE = re.compile(r"^(?P<version>\d{4})_[a-z0-9_]+\.sql$")
_MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"


class Database:
    """A single SQLite connection with explicit transactions."""

    def __init__(self, path: Path, *, migrations_dir: Path | None = None) -> None:
        self.path = Path(path)
        self._migrations_dir = migrations_dir or _MIGRATIONS_DIR
        self._connection: sqlite3.Connection | None = None
        self._lock = threading.RLock()

    @property
    def connection(self) -> sqlite3.Connection:
        if self._connection is None:
            raise StorageError("database is not open")
        return self._connection

    def connect(self) -> None:
        """Open the database, set safety pragmas, and apply migrations."""

        with self._lock:
            if self._connection is not None:
                return
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            try:
                connection = sqlite3.connect(
                    self.path,
                    timeout=5.0,
                    isolation_level=None,
                    check_same_thread=False,
                )
            except sqlite3.Error as exc:
                raise StorageError(f"cannot open database: {self.path}", detail=str(exc)) from exc

            connection.row_factory = sqlite3.Row
            try:
                connection.execute("PRAGMA journal_mode = WAL")
                connection.execute("PRAGMA foreign_keys = ON")
                connection.execute("PRAGMA busy_timeout = 5000")
                connection.execute("PRAGMA synchronous = NORMAL")
                connection.execute("PRAGMA trusted_schema = OFF")
            except sqlite3.Error as exc:
                connection.close()
                raise StorageError("cannot configure database", detail=str(exc)) from exc

            self._connection = connection
            if os.name == "posix":
                with suppress(OSError):
                    self.path.chmod(0o600)

            try:
                self.migrate()
            except BaseException:
                self.close()
                raise

    def close(self) -> None:
        with self._lock:
            connection, self._connection = self._connection, None
            if connection is not None:
                connection.close()

    def __enter__(self) -> Database:
        self.connect()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Run a block in a write transaction, rolling back on any failure."""

        with self._lock:
            connection = self.connection
            connection.execute("BEGIN IMMEDIATE")
            try:
                yield connection
            except BaseException:
                connection.execute("ROLLBACK")
                raise
            else:
                connection.execute("COMMIT")

    def execute(self, sql: str, parameters: Sequence[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            return self.connection.execute(sql, parameters)

    def executemany(self, sql: str, parameters: Iterable[Sequence[Any]]) -> sqlite3.Cursor:
        with self._lock:
            return self.connection.executemany(sql, parameters)

    def query_one(self, sql: str, parameters: Sequence[Any] = ()) -> sqlite3.Row | None:
        with self._lock:
            return cast(sqlite3.Row | None, self.connection.execute(sql, parameters).fetchone())

    def query_all(self, sql: str, parameters: Sequence[Any] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return list(self.connection.execute(sql, parameters).fetchall())

    def user_version(self) -> int:
        row = self.query_one("PRAGMA user_version")
        return int(row[0]) if row is not None else 0

    def vacuum(self) -> None:
        """Rebuild the database file outside any transaction."""

        with self._lock:
            try:
                self.connection.execute("VACUUM")
            except sqlite3.Error as exc:
                raise StorageError("database VACUUM failed", detail=str(exc)) from exc

    def migration_files(self) -> list[tuple[int, Path]]:
        if not self._migrations_dir.is_dir():
            raise MigrationError(f"migrations directory is missing: {self._migrations_dir}")

        found: list[tuple[int, Path]] = []
        for path in sorted(self._migrations_dir.glob("*.sql")):
            match = _MIGRATION_RE.match(path.name)
            if match is None:
                raise MigrationError(f"invalid migration file name: {path.name}")
            found.append((int(match.group("version")), path))

        if not found:
            raise MigrationError(f"no migrations found in {self._migrations_dir}")

        versions = [version for version, _ in found]
        if len(versions) != len(set(versions)):
            raise MigrationError("duplicate migration versions")
        return found

    def migrate(self) -> int:
        """Apply forward-only migrations and return the resulting schema version."""

        migrations = self.migration_files()
        latest = migrations[-1][0]
        current = self.user_version()
        if current > latest:
            raise MigrationError(
                f"database schema version {current} is newer than this build ({latest})",
                detail="upgrade ReconForge instead of downgrading the database",
            )

        for version, path in migrations:
            if version <= current:
                continue
            self._apply_migration(version, path)
            current = version

        return current

    def _apply_migration(self, version: int, path: Path) -> None:
        try:
            sql = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise MigrationError(f"cannot read migration: {path}", detail=str(exc)) from exc

        statements = _split_statements(sql)
        try:
            with self.transaction() as connection:
                for statement in statements:
                    connection.execute(statement)
                # PRAGMA does not accept parameter binding; ``version`` is an int
                # produced by the migration filename parser.
                connection.execute(f"PRAGMA user_version = {int(version)}")
        except sqlite3.Error as exc:
            raise MigrationError(
                f"migration {path.name} failed", detail=f"version {version}: {exc}"
            ) from exc


def _split_statements(sql: str) -> list[str]:
    """Split a SQL script on complete statements, preserving triggers if added."""

    statements: list[str] = []
    buffer = ""
    for line in sql.splitlines(keepends=True):
        buffer += line
        if sqlite3.complete_statement(buffer):
            statement = buffer.strip()
            if statement:
                statements.append(statement)
            buffer = ""
    leftover = buffer.strip()
    if leftover:
        statements.append(leftover)
    return statements
