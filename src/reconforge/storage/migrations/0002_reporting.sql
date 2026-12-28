-- ReconForge storage schema, version 2.
--
-- Adds indexes used by reporting, scan comparison, report retention, and
-- cleanup queries. No table shape changes are required: report metadata lives
-- in the existing ``reports`` table and comparison is a query over scans,
-- assets, asset_sources, and findings.

CREATE INDEX IF NOT EXISTS findings_workspace_order
    ON findings(workspace_id, severity, title, id);

CREATE INDEX IF NOT EXISTS findings_workspace_scan
    ON findings(workspace_id, scan_id);

CREATE INDEX IF NOT EXISTS findings_workspace_last_seen
    ON findings(workspace_id, last_seen);

CREATE INDEX IF NOT EXISTS asset_sources_scan
    ON asset_sources(scan_id, asset_id);

CREATE INDEX IF NOT EXISTS assets_workspace_last_seen
    ON assets(workspace_id, last_seen);

CREATE INDEX IF NOT EXISTS scans_workspace_status_finished
    ON scans(workspace_id, status, finished_at);

CREATE INDEX IF NOT EXISTS audit_log_workspace
    ON audit_log(workspace_id, ts);

CREATE INDEX IF NOT EXISTS reports_workspace_created
    ON reports(workspace_id, created_at DESC);

CREATE INDEX IF NOT EXISTS reports_scan
    ON reports(scan_id);
