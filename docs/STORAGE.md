# Storage

ReconForge stores structured results in SQLite. The database is the queryable
index; workspace YAML files remain the human-readable source of truth for scope
and workspace configuration.

## Location and safety settings

The default database is:

```text
${XDG_DATA_HOME:-~/.local/share}/reconforge/reconforge.db
```

It can be moved with `storage.data_dir` / `storage.db_name` or
`RECONFORGE_DATA_DIR`. The database file is created with mode `0600` on POSIX
systems; its directory is `0700`.

Every connection sets:

```sql
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
PRAGMA synchronous = NORMAL;
PRAGMA trusted_schema = OFF;
```

WAL allows readers while a writer is active. Foreign keys are enabled so deleting
a workspace cascades to scans, assets, findings, and related rows instead of
leaving orphans.

## Concurrency model

There is one synchronous SQLite connection, guarded by a re-entrant lock. The
public `Storage` facade is asynchronous and pushes every blocking operation
through `asyncio.to_thread`. Multi-table writes run inside a single
`BEGIN IMMEDIATE` transaction.

This keeps the engine simple and deterministic. It also means SQLite throughput
is bounded by one writer; that is appropriate for a single-operator local tool,
not for a shared server.

## Migrations

The schema is versioned with `PRAGMA user_version`. Migrations are forward-only
SQL files in `src/reconforge/storage/migrations/`:

```text
0001_init.sql
0002_reporting.sql
```

`0002_reporting.sql` advances the schema to version `2` and adds indexes for
severity-ordered finding listings, per-scan asset lookup through `asset_sources`,
report registry queries, retention cleanup, and workspace audit queries. No table
shape changes were required.

Rules:

- File names must match `NNNN_name.sql`; duplicate or unknown names are rejected.
- Each migration runs in one transaction and advances `user_version`.
- A database newer than the running build is refused with an actionable error.
  ReconForge never downgrades a schema silently.
- Migrations are applied automatically when `Storage.open()` connects.

## Schema overview

| Table | Purpose |
| --- | --- |
| `workspaces` | Workspace identity, slug, scope JSON, scope digest, authorization reference. |
| `scans` | One scan invocation: command, target, profile, status, timestamps, checkpoint, stored profile/scope/options, error. |
| `module_runs` | Per-module outcome and metrics, unique per `(scan_id, module)`. |
| `assets` | Normalized assets, unique per `(workspace_id, kind, normalized)`. |
| `asset_sources` | Which scan and module first observed an asset. |
| `asset_edges` | Relationships between assets. |
| `observations` | Non-deduplicated raw observations tied to an asset. |
| `findings` | Structured findings, unique per `(workspace_id, dedupe_key)`. |
| `cache` | Provider payload cache with expiry; credentials are never stored. |
| `audit_log` | Queryable audit events. |
| `reports` | Generated report and comparison metadata: workspace, optional headline scan, format, absolute output path, and creation time. |

JSON columns store sorted, compact JSON so rows are stable and inspectable with
plain SQLite tooling.

## Identity and deduplication

Assets and findings expose stable `dedupe_key` values from the domain models.
Storage uses them as the upsert keys:

- Assets are keyed by `(workspace_id, kind, normalized)`. Re-observing an asset
  updates `value`, `in_scope`, `last_seen`, and attributes while keeping
  `first_seen`.
- Findings are keyed by `(workspace_id, dedupe_key)`. Re-observing a finding
  refreshes its evidence, references, tags, and `last_seen`.
- `asset_sources` records the first scan/module that produced an asset and
  ignores duplicates.
- Findings are linked to an asset by the finding's `asset_key`, matched against
  the asset's normalized value or display value.

Normalization happens before storage, so scope decisions, deduplication, and
report rows all agree on what a host, address, or URL is.

## Listing, pagination, and report registry

- `Storage.list_assets`, `list_findings`, `list_scans`, `list_reports`,
  `list_assets_for_scan`, and `list_audit` accept `limit`/`offset` pagination;
  matching `count_*` helpers return totals so reporting can cap and truncate
  deterministically.
- `list_findings` orders by severity (`critical` through `info`), then title and
  id. `list_assets_for_scan` resolves exact per-scan observations through
  `asset_sources` and deduplicates repeated observations.
- `Storage.create_report`, `get_report`, and `list_reports` manage the report
  registry. Report and comparison files are recorded as metadata and paths only;
  rendered bytes are not archived in SQLite.

## Scan lifecycle and checkpoints

A scan record moves through `pending`, `running`, and one terminal state:
`completed`, `partial`, `failed`, or `cancelled`. Resume is allowed from
`running`, `partial`, `failed`, and `cancelled`.

Each module completion updates a checkpoint:

```json
{
  "version": 1,
  "completed": ["passive.dns", "active.probe"],
  "assets": 3,
  "findings": 1
}
```

Resume reloads the stored profile, scope, and module options, rebuilds the same
plan, skips modules listed in `completed`, and continues with the rest. The
stored scope means a resume does not silently adopt a changed workspace scope.
`module_runs` is upserted per module, so a resumed run replaces the previous
outcome for that module instead of duplicating it.

`partial` means at least one module failed or was skipped, but results were
persisted. `failed` means every attempted module failed (or no module ran) with
no prior completed work. Cancellation checkpoints completed modules and records
`cancelled`.

## Audit trail

Audit events are written twice:

1. The `audit_log` table, for queries and report metadata.
2. An append-only JSONL file at
   `${XDG_STATE_HOME:-~/.local/state}/reconforge/audit.jsonl`, mode `0600`, for
   durability and external shipping.

Both copies are built from the same record. Targets, reasons, and detail values
pass through the redaction helpers before storage. Authorization confirmations,
denials, scan starts/resumes/completions, module outcomes, and workspace changes
are recorded.

A torn final JSONL line after a crash is skipped when reading the file; the
database copy remains authoritative for queries.

## Retention and cleanup

`Storage.cleanup_workspace` (exposed as `reconforge workspace cleanup`) computes
a dry-run plan first; rows and files are deleted only when the caller confirms.
With a cutoff of `now - older_than_days`, cleanup selects:

- terminal scans (`completed`, `partial`, `failed`, `cancelled`) whose
  `COALESCE(finished_at, started_at)` is older than the cutoff; running and
  pending scans are never removed;
- assets and findings whose `last_seen` is older than the cutoff;
- report registry rows whose `created_at` is older than the cutoff;
- expired provider cache rows (`expires_at <= now`).

Audit records are never deleted by retention cleanup. When confirmed, the
workspace service removes report files only when the recorded path resolves
inside `<workspace>/reports/`; paths outside that directory are reported as
skipped. `Storage.vacuum()` / `VACUUM` runs only on confirmed cleanup with
`--vacuum`. Deletions are ordinary SQLite `DELETE`s and file unlinks, not secure
overwrites.

## Backup and retention

- Stop long-running commands before copying the database, or copy the `-wal` and
  `-shm` files together with the main file.
- The JSONL audit file can be copied independently.
- `storage.retention_days` (or `RECONFORGE_STORAGE_RETENTION_DAYS`) supplies the
  default cutoff days for `workspace cleanup`, but cleanup still previews unless
  `--confirm` is passed; the default is unset (keep data until deleted).
- Workspace deletion cascades through the database. Files are removed separately
  by the workspace service.

## Current limitations

- No connection pooling, replication, or multi-process writer coordination.
- No encryption at rest; file permissions and full-disk encryption are the
  protection boundary.
- Provider responses are cached through `Storage.get_cached_payload`,
  `Storage.put_cached_payload`, and `Storage.prune_provider_cache`.
- Rendered report and comparison bytes are stored only as files; SQLite records
  their metadata and paths.
- The `scan` command persists through this storage layer; checkpoint and resume
  behaviour is covered by the engine and CLI tests.
