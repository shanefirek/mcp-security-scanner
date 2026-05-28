-- MCP Security Scanner — SQLite Schema
-- Tracks scan history, findings, and baselines across projects and time.
-- Why SQLite: local-first, no server needed, portable, queryable.
-- Upgrade path: migrate to Neon Postgres when multi-tenant/agency model needs it.

CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_path TEXT NOT NULL,          -- absolute path to scanned project
  project_name TEXT,                   -- derived or user-provided name
  scan_type TEXT NOT NULL DEFAULT 'full', -- full | config-only | code-only | diff
  started_at TEXT NOT NULL DEFAULT (datetime('now')),
  completed_at TEXT,
  status TEXT NOT NULL DEFAULT 'running', -- running | completed | failed
  summary_json TEXT,                   -- rolled-up counts by severity
  scanner_version TEXT DEFAULT '1.0',
  config_hash TEXT                     -- hash of scanned MCP config for change detection
);

CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id INTEGER NOT NULL REFERENCES scans(id),
  threat_category TEXT NOT NULL,       -- matches vulnerability-reference.md categories
  severity TEXT NOT NULL,              -- CRITICAL | HIGH | MEDIUM | LOW | INFO
  title TEXT NOT NULL,                 -- one-line finding title
  description TEXT NOT NULL,           -- what was found
  evidence TEXT,                       -- file path, config snippet, or code reference
  location TEXT,                       -- file:line or config key path
  recommendation TEXT NOT NULL,        -- what to do about it
  cwe TEXT,                            -- CWE identifier if applicable
  status TEXT NOT NULL DEFAULT 'open', -- open | accepted | mitigated | false_positive
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS baselines (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_path TEXT NOT NULL,
  finding_hash TEXT NOT NULL,          -- hash of (threat_category + title + location)
  status TEXT NOT NULL DEFAULT 'accepted', -- accepted | false_positive
  reason TEXT,                         -- why this was baselined
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE(project_path, finding_hash)
);

CREATE TABLE IF NOT EXISTS mcp_servers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id INTEGER NOT NULL REFERENCES scans(id),
  server_name TEXT NOT NULL,
  server_type TEXT,                    -- stdio | sse | streamable-http
  source TEXT,                         -- npm package, github url, local path
  version TEXT,                        -- pinned version if detectable
  tool_count INTEGER,
  resource_count INTEGER,
  config_json TEXT                     -- raw server config as found
);

-- Indexes for common queries
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_scans_project ON scans(project_path);
CREATE INDEX IF NOT EXISTS idx_baselines_project ON baselines(project_path);
CREATE INDEX IF NOT EXISTS idx_mcp_servers_scan ON mcp_servers(scan_id);

-- Example queries:
-- Latest scan for a project:
--   SELECT * FROM scans WHERE project_path = ? ORDER BY started_at DESC LIMIT 1;
--
-- All critical findings for latest scan:
--   SELECT f.* FROM findings f
--   JOIN scans s ON f.scan_id = s.id
--   WHERE s.project_path = ? AND f.severity = 'CRITICAL'
--   ORDER BY s.started_at DESC;
--
-- Diff between two scans (new findings):
--   SELECT f.* FROM findings f
--   WHERE f.scan_id = ?
--   AND NOT EXISTS (
--     SELECT 1 FROM baselines b
--     WHERE b.project_path = ? AND b.finding_hash = (f.threat_category || f.title || f.location)
--   );
--
-- Trend: findings over time:
--   SELECT s.started_at, f.severity, COUNT(*) as count
--   FROM findings f JOIN scans s ON f.scan_id = s.id
--   WHERE s.project_path = ?
--   GROUP BY s.started_at, f.severity;
