# Workspaces

A workspace is the durable home of one engagement. It groups a scope, scan
records, assets, findings, and audit events, so results from different clients or
targets never mix.

Workspaces are created from a validated scope file. The scope is the
authoritative statement of what the operator may touch; creating a workspace
does not widen it, and discovered assets never widen it automatically.

## Lifecycle

```bash
# Create and select a workspace.
reconforge workspace create "Acme Lab" --scope acme-scope.yml \
  --authorization-ref TICKET-42

# Inspect.
reconforge workspace list
reconforge workspace show acme-lab
reconforge --json workspace show acme-lab

# Select a different workspace for subsequent commands.
reconforge workspace use other-lab
reconforge workspace current

# Replace the scope after an explicit review. This is audited.
reconforge workspace update acme-lab --scope new-scope.yml \
  --authorization-ref TICKET-43

# Remove the record and files. Use --keep-files to retain documents.
reconforge workspace remove acme-lab
```

`create` selects the new workspace by default. Use `--no-use` when preparing
several workspaces in a row.

An explicit `--workspace SLUG` applies to one invocation and overrides the
current pointer:

```bash
reconforge --workspace acme-lab --json config validate
```

A missing explicit workspace is an error; the CLI does not fall back to the
current workspace silently.

## On-disk layout

Workspace documents live under the data directory:

```text
${XDG_DATA_HOME:-~/.local/share}/reconforge/
├── reconforge.db
└── workspaces/
    └── acme-lab/
        ├── workspace.yml   # metadata + workspace config, 0600
        └── scope.yml       # authoritative scope, 0600
```

The directory is created with mode `0700`; files are written atomically with mode
`0600` on POSIX systems. The current selection is stored separately in:

```text
${XDG_STATE_HOME:-~/.local/state}/reconforge/current-workspace
```

The pointer holds a slug only. Deleting a workspace clears the pointer when it
referenced that workspace.

## `workspace.yml`

```yaml
version: 1
name: Acme Lab
slug: acme-lab
created_at: "2026-11-06T10:00:00.000000Z"
updated_at: "2026-11-06T10:00:00.000000Z"
authorization_ref: TICKET-42
config:
  profile: safe
  http:
    timeout_s: 5
```

- `version` must be `1`.
- `name`, `slug`, and timestamps are managed by ReconForge.
- `config` is merged below environment variables and CLI flags. See
  [CONFIGURATION.md](CONFIGURATION.md).
- `config` must not move the storage directory or database file.

Hand-editing `name` or `slug` in this file does not rename the workspace; the
database record remains authoritative. Editing `config` is supported and is read
on the next invocation.

## Scope immutability

`scope.yml` is parsed and hashed when the workspace is created. Opening a
workspace recomputes the digest and refuses to continue if the file changed:

```text
error: scope file changed since workspace acme-lab was created
       (run 'reconforge workspace update <slug> --scope <file>' to accept it)
```

This is deliberate. Silently accepting an edited scope would let an accidental
or malicious file change alter what the tool may contact. `workspace update`
writes both the database record and the on-disk document inside the same
operation and records `workspace.scope_updated` in the audit trail.

The workspace scope is separate from configuration. There is no generic config
key such as `scope:` that can replace it.

## Audit events

Workspace operations write to both the SQLite `audit_log` table and the
append-only JSONL audit file:

| Action | When |
| --- | --- |
| `workspace.created` | A workspace record and documents are written. |
| `workspace.selected` | The current pointer changes. |
| `workspace.scope_updated` | A new scope is accepted. |
| `workspace.deleted` | A workspace is removed. |

Audit records contain the workspace ID, target path or slug, the scope digest,
and the authorization reference. They never contain credentials or full scope
contents.

## Current limitations

- `workspace export` is planned with the reporting work.
- The CLI `scan` command consumes a workspace and its stored scope; passive,
  subdomain discovery, `subdomain.merge`, and `subdomain.alive` modules are
  implemented, while broader active scanning and reporting are not.
- Renaming a workspace is not supported; create a new one and update the scope.
- There is no multi-user access control. Database and file permissions are the
  local protection boundary.
