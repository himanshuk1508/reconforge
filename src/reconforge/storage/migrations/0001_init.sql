-- ReconForge storage schema, version 1.
--
-- Values are stored normalized. Original representations and provider-specific
-- details belong in the *_json columns, which are redacted before they are
-- written by the storage layer. Foreign keys cascade so deleting a workspace
-- cannot leave orphaned scans, assets, or findings behind.

CREATE TABLE workspaces (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    scope_json TEXT NOT NULL,
    scope_digest TEXT NOT NULL,
    authorization_ref TEXT
);

CREATE TABLE scans (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    command TEXT NOT NULL,
    profile TEXT NOT NULL,
    target TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    checkpoint_json TEXT,
    profile_json TEXT NOT NULL,
    scope_json TEXT NOT NULL,
    options_json TEXT,
    scope_digest TEXT NOT NULL,
    authorization_ref TEXT,
    config_digest TEXT,
    tool_version TEXT,
    error_json TEXT
);

CREATE INDEX scans_workspace_started
    ON scans(workspace_id, started_at DESC);
CREATE INDEX scans_status
    ON scans(status);

CREATE TABLE module_runs (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    module TEXT NOT NULL,
    category TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    metrics_json TEXT,
    error_json TEXT,
    UNIQUE(scan_id, module)
);

CREATE INDEX module_runs_scan
    ON module_runs(scan_id);

CREATE TABLE assets (
    id INTEGER PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    normalized TEXT NOT NULL,
    in_scope INTEGER NOT NULL DEFAULT 0 CHECK (in_scope IN (0, 1)),
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    attributes_json TEXT,
    UNIQUE(workspace_id, kind, normalized)
);

CREATE INDEX assets_workspace_kind
    ON assets(workspace_id, kind);

CREATE TABLE asset_sources (
    asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    scan_id TEXT REFERENCES scans(id) ON DELETE CASCADE,
    module TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    PRIMARY KEY (asset_id, scan_id, module)
);

CREATE TABLE asset_edges (
    src_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    dst_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    relation TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    PRIMARY KEY (src_id, dst_id, relation)
);

CREATE TABLE observations (
    id INTEGER PRIMARY KEY,
    asset_id INTEGER REFERENCES assets(id) ON DELETE CASCADE,
    scan_id TEXT REFERENCES scans(id) ON DELETE CASCADE,
    module TEXT NOT NULL,
    kind TEXT NOT NULL,
    data_json TEXT,
    observed_at TEXT NOT NULL
);

CREATE INDEX observations_asset
    ON observations(asset_id, observed_at DESC);

CREATE TABLE findings (
    id INTEGER PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    scan_id TEXT REFERENCES scans(id) ON DELETE SET NULL,
    asset_id INTEGER REFERENCES assets(id) ON DELETE SET NULL,
    module TEXT NOT NULL,
    type TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    asset_key TEXT,
    evidence_json TEXT,
    references_json TEXT,
    tags_json TEXT,
    dedupe_key TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    UNIQUE(workspace_id, dedupe_key)
);

CREATE INDEX findings_workspace_severity
    ON findings(workspace_id, severity);

CREATE TABLE cache (
    provider TEXT NOT NULL,
    cache_key TEXT NOT NULL,
    status_code INTEGER,
    payload_json TEXT,
    fetched_at TEXT NOT NULL,
    expires_at TEXT,
    PRIMARY KEY (provider, cache_key)
);

CREATE INDEX cache_expiry
    ON cache(expires_at);

CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    workspace_id TEXT,
    scan_id TEXT,
    actor TEXT,
    action TEXT NOT NULL,
    target TEXT,
    decision TEXT,
    reason TEXT,
    detail_json TEXT
);

CREATE INDEX audit_log_scan
    ON audit_log(scan_id, ts);
CREATE INDEX audit_log_action
    ON audit_log(action, ts);

CREATE TABLE reports (
    id TEXT PRIMARY KEY,
    workspace_id TEXT REFERENCES workspaces(id) ON DELETE CASCADE,
    scan_id TEXT REFERENCES scans(id) ON DELETE SET NULL,
    format TEXT NOT NULL,
    path TEXT NOT NULL,
    created_at TEXT NOT NULL
);
