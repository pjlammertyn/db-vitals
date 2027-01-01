package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite" // Pure-Go SQLite driver (CGO_ENABLED=0).

	"db-vitals/server/internal/security"
)

// Store owns the hot SQLite database, optional envelope cipher, and cold Parquet archive.
type Store struct {
	DB      *sql.DB
	DBPath  string
	DataDir string
	Cipher  *security.Cipher
	Parquet *ParquetStore
}

// Open initializes SQLite (WAL, 0600), runs schema migrations, seeds default alarm template,
// and opens the symlink-confined Parquet archive store.
func Open(dataDir string, cipher *security.Cipher) (*Store, error) {
	if err := security.EnsureSecureDir(dataDir); err != nil {
		return nil, fmt.Errorf("ensure data dir: %w", err)
	}
	dbPath := filepath.Join(dataDir, "db-vitals.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// Single connection prevents SQLITE_BUSY under concurrent collectors & -race tests.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	pragmas := []string{
		"PRAGMA journal_mode = WAL;",
		"PRAGMA synchronous = NORMAL;",
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA foreign_keys = ON;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("apply pragma %q: %w", p, err)
		}
	}

	if _, err := db.Exec(schemaDDL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init schema: %w", err)
	}
	if err := migrateConfigSnapshotsScope(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate config_snapshots: %w", err)
	}

	for _, suffix := range []string{"", "-wal", "-shm"} {
		p := dbPath + suffix
		if _, err := os.Lstat(p); err == nil {
			if err := security.EnforceFilePerm(p); err != nil {
				_ = db.Close()
				return nil, fmt.Errorf("chmod %s: %w", p, err)
			}
		}
	}

	if cipher == nil {
		cipher, _ = security.NewCipher(nil)
	}

	pq, err := OpenParquetStore(filepath.Join(dataDir, "history"))
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("open parquet store: %w", err)
	}

	s := &Store{
		DB:      db,
		DBPath:  dbPath,
		DataDir: dataDir,
		Cipher:  cipher,
		Parquet: pq,
	}
	if err := s.seedDefaultAlarmTemplate(context.Background()); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("seed default alarm template: %w", err)
	}
	return s, nil
}

func (s *Store) Close() error {
	var firstErr error
	if s.Parquet != nil {
		if err := s.Parquet.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.DB != nil {
		if err := s.DB.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func migrateConfigSnapshotsScope(db *sql.DB) error {
	var ddl string
	err := db.QueryRow(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'config_snapshots'`).Scan(&ddl)
	if err != nil || strings.Contains(ddl, "'schema_object'") {
		return nil
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmts := []string{
		`CREATE TABLE config_snapshots_new (
			id              INTEGER PRIMARY KEY AUTOINCREMENT,
			target_id       TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
			ts_ms           INTEGER NOT NULL,
			scope           TEXT NOT NULL CHECK (scope IN (
								'server_config', 'database_config', 'trace_flags',
								'server_properties', 'pg_settings', 'schema_object'
							)),
			entity_name     TEXT NOT NULL DEFAULT '',
			config_key      TEXT NOT NULL,
			config_value    TEXT NOT NULL,
			prev_value      TEXT
		)`,
		`INSERT INTO config_snapshots_new (id, target_id, ts_ms, scope, entity_name, config_key, config_value, prev_value)
		 SELECT id, target_id, ts_ms, scope, entity_name, config_key, config_value, prev_value FROM config_snapshots`,
		`DROP TABLE config_snapshots`,
		`ALTER TABLE config_snapshots_new RENAME TO config_snapshots`,
		`CREATE INDEX IF NOT EXISTS idx_config_snapshots_lookup ON config_snapshots(target_id, scope, ts_ms DESC)`,
	}
	for _, stmt := range stmts {
		if _, err := tx.Exec(stmt); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) seedDefaultAlarmTemplate(ctx context.Context) error {
	rules := []DefaultThresholdRule{
		{Metric: "cpu_pct", Category: "cpu", Comparator: "gt", WarnValue: 75, CritValue: 90, DurationS: 60, Enabled: true},
		{Metric: "host_cpu_pct", Category: "cpu", Comparator: "gt", WarnValue: 85, CritValue: 95, DurationS: 60, Enabled: true},
		{Metric: "cpu_ready_ms", Category: "cpu", Comparator: "gt", WarnValue: 20, CritValue: 50, DurationS: 60, Enabled: true},
		{Metric: "mem_pct", Category: "memory", Comparator: "gt", WarnValue: 85, CritValue: 95, DurationS: 60, Enabled: true},
		{Metric: "ple_sec", Category: "memory", Comparator: "lt", WarnValue: 300, CritValue: 120, DurationS: 60, Enabled: true},
		{Metric: "memory_grants_pending", Category: "memory", Comparator: "gt", WarnValue: 1, CritValue: 5, DurationS: 0, Enabled: true},
		{Metric: "poison_wait_ms", Category: "wait", Comparator: "gt", WarnValue: 1000, CritValue: 5000, DurationS: 0, Enabled: true},
		{Metric: "blocked_count", Category: "blocking", Comparator: "gt", WarnValue: 1, CritValue: 5, DurationS: 0, Enabled: true},
		{Metric: "max_block_sec", Category: "blocking", Comparator: "gt", WarnValue: 30, CritValue: 120, DurationS: 0, Enabled: true},
		{Metric: "deadlocks_per_min", Category: "blocking", Comparator: "gt", WarnValue: 1, CritValue: 5, DurationS: 0, Enabled: true},
		{Metric: "io_read_stall_ms", Category: "io", Comparator: "gt", WarnValue: 20, CritValue: 50, DurationS: 30, Enabled: true},
		{Metric: "io_write_stall_ms", Category: "io", Comparator: "gt", WarnValue: 20, CritValue: 50, DurationS: 30, Enabled: true},
		{Metric: "tempdb_used_pct", Category: "tempdb", Comparator: "gt", WarnValue: 75, CritValue: 90, DurationS: 60, Enabled: true},
		{Metric: "db_data_free_pct", Category: "database", Comparator: "lt", WarnValue: 15, CritValue: 5, DurationS: 0, Enabled: true},
		{Metric: "db_log_free_pct", Category: "database", Comparator: "lt", WarnValue: 15, CritValue: 5, DurationS: 0, Enabled: true},
		{Metric: "vlf_count", Category: "database", Comparator: "gt", WarnValue: 500, CritValue: 1000, DurationS: 0, Enabled: true},
		{Metric: "backup_full_age_h", Category: "backup", Comparator: "gt", WarnValue: 26, CritValue: 48, DurationS: 0, Enabled: true},
		{Metric: "backup_log_age_m", Category: "backup", Comparator: "gt", WarnValue: 30, CritValue: 60, DurationS: 0, Enabled: true},
		{Metric: "hadr_redo_queue_kb", Category: "hadr", Comparator: "gt", WarnValue: 51200, CritValue: 102400, DurationS: 60, Enabled: true},
		{Metric: "hadr_rpo_sec", Category: "hadr", Comparator: "gt", WarnValue: 60, CritValue: 300, DurationS: 60, Enabled: true},
		{Metric: "agent_job_p95_ratio", Category: "job", Comparator: "gt", WarnValue: 2.0, CritValue: 3.0, DurationS: 0, Enabled: true},
		{Metric: "error_log_severity", Category: "error_log", Comparator: "gt", WarnValue: 17, CritValue: 20, DurationS: 0, Enabled: true},
		{Metric: "pg_xid_age_pct", Category: "database", Comparator: "gt", WarnValue: 50, CritValue: 75, DurationS: 0, Enabled: true},
		{Metric: "pg_dead_tuples_pct", Category: "database", Comparator: "gt", WarnValue: 20, CritValue: 40, DurationS: 0, Enabled: true},
		{Metric: "collector_degraded", Category: "collector", Comparator: "gt", WarnValue: 3, CritValue: 10, DurationS: 0, Enabled: true},
	}
	b, err := json.Marshal(rules)
	if err != nil {
		return err
	}
	_, err = s.DB.ExecContext(ctx, `
		INSERT OR IGNORE INTO alarm_templates (id, name, engine, rules_json, is_default, created_at)
		VALUES ('default-all', 'Default Fleet Template', 'all', ?, 1, ?)
	`, string(b), time.Now().UnixMilli())
	return err
}

const schemaDDL = `
CREATE TABLE IF NOT EXISTS target_groups (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    created_at      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS targets (
    id                   TEXT PRIMARY KEY,
    group_id             TEXT REFERENCES target_groups(id) ON DELETE SET NULL,
    name                 TEXT NOT NULL,
    engine               TEXT NOT NULL CHECK (engine IN ('mssql', 'postgres')),
    platform             TEXT NOT NULL DEFAULT 'onprem'
                         CHECK (platform IN ('onprem', 'azure_sql_db', 'azure_sql_mi', 'aws_rds', 'gcp_cloudsql', 'other')),
    dsn_env_var          TEXT NOT NULL,
    tls_mode             TEXT NOT NULL DEFAULT 'verify-full'
                         CHECK (tls_mode IN ('verify-full', 'verify-ca', 'require', 'trust-cert-unsafe')),
    host_telemetry_kind  TEXT NOT NULL DEFAULT 'none'
                         CHECK (host_telemetry_kind IN ('none', 'linux_ssh', 'windows_winrm', 'vmware', 'hyperv')),
    host_endpoint        TEXT NOT NULL DEFAULT '',
    host_cred_env_var    TEXT NOT NULL DEFAULT '',
    host_key_fingerprint TEXT NOT NULL DEFAULT '',
    poll_interval_s      INTEGER NOT NULL DEFAULT 5 CHECK (poll_interval_s BETWEEN 2 AND 60),
    enabled              INTEGER NOT NULL DEFAULT 1,
    created_at           INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS collector_schedules (
    target_id       TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    collector_name  TEXT NOT NULL,
    enabled         INTEGER NOT NULL DEFAULT 1,
    interval_s      INTEGER NOT NULL CHECK (interval_s >= 1),
    run_at_hhmm     TEXT,
    spread_max_m    INTEGER NOT NULL DEFAULT 60 CHECK (spread_max_m BETWEEN 0 AND 120),
    timeout_ms      INTEGER NOT NULL DEFAULT 5000 CHECK (timeout_ms BETWEEN 200 AND 60000),
    PRIMARY KEY (target_id, collector_name)
);

CREATE TABLE IF NOT EXISTS collector_runs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id       TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    collector_name  TEXT NOT NULL,
    started_at_ms   INTEGER NOT NULL,
    duration_ms     INTEGER NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('ok', 'error', 'skipped', 'timeout')),
    rows_collected  INTEGER NOT NULL DEFAULT 0,
    error_code      TEXT NOT NULL DEFAULT '',
    error_message   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_collector_runs_lookup
    ON collector_runs(target_id, collector_name, started_at_ms DESC);

CREATE TABLE IF NOT EXISTS alarm_templates (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    engine          TEXT NOT NULL CHECK (engine IN ('mssql', 'postgres', 'all')),
    rules_json      TEXT NOT NULL,
    is_default      INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS thresholds (
    target_id       TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    metric          TEXT NOT NULL,
    comparator      TEXT NOT NULL DEFAULT 'gt' CHECK (comparator IN ('gt', 'lt', 'baseline_sigma')),
    warn_value      REAL NOT NULL,
    crit_value      REAL NOT NULL,
    duration_s      INTEGER NOT NULL DEFAULT 0,
    enabled         INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (target_id, metric)
);

CREATE TABLE IF NOT EXISTS blackout_windows (
    id              TEXT PRIMARY KEY,
    target_id       TEXT REFERENCES targets(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    day_of_week     INTEGER,
    cron_expr       TEXT NOT NULL DEFAULT '',
    start_hhmm      TEXT NOT NULL,
    duration_m      INTEGER NOT NULL CHECK (duration_m > 0),
    timezone        TEXT NOT NULL DEFAULT 'UTC',
    enabled         INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS alarms (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id        TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    alarm_key        TEXT NOT NULL,
    category         TEXT NOT NULL,
    severity         TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    state            TEXT NOT NULL CHECK (state IN ('active', 'snoozed', 'acknowledged', 'resolved')),
    first_seen_ms    INTEGER NOT NULL,
    last_seen_ms     INTEGER NOT NULL,
    resolved_at_ms   INTEGER,
    snoozed_until_ms INTEGER,
    ack_note         TEXT NOT NULL DEFAULT '',
    metric_value     REAL,
    threshold_value  REAL,
    baseline_value   REAL,
    summary          TEXT NOT NULL,
    detail_json      TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_alarms_active ON alarms(target_id, state, severity, last_seen_ms DESC);

CREATE TABLE IF NOT EXISTS notification_channels (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    kind            TEXT NOT NULL CHECK (kind IN ('smtp', 'slack', 'teams', 'pagerduty', 'webhook')),
    endpoint        TEXT NOT NULL,
    secret_env_var  TEXT NOT NULL DEFAULT '',
    min_severity    TEXT NOT NULL DEFAULT 'medium' CHECK (min_severity IN ('info', 'low', 'medium', 'high', 'critical')),
    enabled         INTEGER NOT NULL DEFAULT 1,
    config_json     TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS baselines (
    target_id       TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    metric          TEXT NOT NULL,
    day_of_week     INTEGER NOT NULL CHECK (day_of_week BETWEEN 0 AND 6),
    hour_of_day     INTEGER NOT NULL CHECK (hour_of_day BETWEEN 0 AND 23),
    sample_count    INTEGER NOT NULL,
    mean_val        REAL NOT NULL,
    stddev_val      REAL NOT NULL,
    p50_val         REAL NOT NULL,
    p95_val         REAL NOT NULL,
    p99_val         REAL NOT NULL,
    updated_at_ms   INTEGER NOT NULL,
    PRIMARY KEY (target_id, metric, day_of_week, hour_of_day)
);

CREATE TABLE IF NOT EXISTS snapshots (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id               TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    ts_ms                   INTEGER NOT NULL,
    cpu_pct                 REAL NOT NULL,
    host_cpu_pct            REAL,
    mem_used_pct            REAL NOT NULL,
    ple_sec                 REAL,
    buffer_hit_ratio        REAL,
    active_sessions         INTEGER NOT NULL,
    blocked_count           INTEGER NOT NULL,
    max_block_sec           REAL NOT NULL DEFAULT 0,
    io_read_stall_ms        REAL NOT NULL,
    io_write_stall_ms       REAL NOT NULL,
    batch_req_sec           REAL NOT NULL,
    tempdb_used_mb          REAL,
    memory_grants_pending   INTEGER NOT NULL DEFAULT 0,
    payload_json            TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_snapshots_target_ts ON snapshots(target_id, ts_ms DESC);

CREATE TABLE IF NOT EXISTS sql_dictionary (
    target_id       TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    sql_hash        TEXT NOT NULL,
    sql_text        TEXT NOT NULL,
    database_name   TEXT NOT NULL DEFAULT '',
    first_seen_ms   INTEGER NOT NULL,
    last_seen_ms    INTEGER NOT NULL,
    PRIMARY KEY (target_id, sql_hash)
);

CREATE TABLE IF NOT EXISTS query_plans (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id            TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    sql_hash             TEXT NOT NULL,
    plan_hash            TEXT NOT NULL,
    captured_at_ms       INTEGER NOT NULL,
    plan_kind            TEXT NOT NULL DEFAULT 'estimated' CHECK (plan_kind IN ('estimated', 'actual')),
    plan_format          TEXT NOT NULL CHECK (plan_format IN ('mssql_xml', 'pg_json')),
    compiled_params_json TEXT NOT NULL DEFAULT '[]',
    plan_payload         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_query_plans_lookup ON query_plans(target_id, sql_hash, captured_at_ms DESC);

CREATE TABLE IF NOT EXISTS diagnostic_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id       TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    ts_ms           INTEGER NOT NULL,
    event_type      TEXT NOT NULL CHECK (event_type IN (
                        'deadlock', 'blocked_process', 'autogrowth', 'autoshrink',
                        'config_change', 'spill', 'error_log', 'failover',
                        'job_anomaly', 'config_warning'
                    )),
    severity        TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
    fingerprint     TEXT NOT NULL DEFAULT '',
    summary         TEXT NOT NULL,
    detail_json     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_diag_events_lookup ON diagnostic_events(target_id, event_type, ts_ms DESC);

CREATE TABLE IF NOT EXISTS config_snapshots (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id       TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    ts_ms           INTEGER NOT NULL,
    scope           TEXT NOT NULL CHECK (scope IN (
                        'server_config', 'database_config', 'trace_flags',
                        'server_properties', 'pg_settings', 'schema_object'
                    )),
    entity_name     TEXT NOT NULL DEFAULT '',
    config_key      TEXT NOT NULL,
    config_value    TEXT NOT NULL,
    prev_value      TEXT
);
CREATE INDEX IF NOT EXISTS idx_config_snapshots_lookup ON config_snapshots(target_id, scope, ts_ms DESC);

CREATE TABLE IF NOT EXISTS health_checks (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id       TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    ts_ms           INTEGER NOT NULL,
    category        TEXT NOT NULL CHECK (category IN (
                        'security', 'config', 'storage', 'backups', 'hadr', 'indexing', 'maintenance'
                    )),
    rule_id         TEXT NOT NULL,
    severity        TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    score_impact    REAL NOT NULL DEFAULT 0,
    title           TEXT NOT NULL,
    finding         TEXT NOT NULL,
    recommendation  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_health_checks_lookup ON health_checks(target_id, ts_ms DESC);

CREATE TABLE IF NOT EXISTS finops_profiles (
    target_id           TEXT PRIMARY KEY REFERENCES targets(id) ON DELETE CASCADE,
    provider            TEXT NOT NULL CHECK (provider IN ('onprem', 'azure_sql', 'aws_rds', 'gcp_cloudsql')),
    tier_sku            TEXT NOT NULL DEFAULT '',
    vcores              REAL NOT NULL DEFAULT 0,
    storage_gb          REAL NOT NULL DEFAULT 0,
    monthly_compute_usd REAL NOT NULL DEFAULT 0,
    monthly_storage_usd REAL NOT NULL DEFAULT 0,
    currency            TEXT NOT NULL DEFAULT 'USD',
    updated_at_ms       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS security_audit_log (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms           INTEGER NOT NULL,
    actor           TEXT NOT NULL,
    source_ip       TEXT NOT NULL DEFAULT '',
    action          TEXT NOT NULL,
    resource_type   TEXT NOT NULL DEFAULT '',
    resource_id     TEXT NOT NULL DEFAULT '',
    outcome         TEXT NOT NULL CHECK (outcome IN ('ok', 'denied', 'error')),
    detail_json     TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_audit_log_ts ON security_audit_log(ts_ms DESC);
CREATE INDEX IF NOT EXISTS idx_audit_log_action ON security_audit_log(action, ts_ms DESC);

CREATE TABLE IF NOT EXISTS index_cache (
    target_id       TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    view_kind       TEXT NOT NULL CHECK (view_kind IN ('missing', 'unused', 'duplicate')),
    ts_ms           INTEGER NOT NULL,
    payload_json    TEXT NOT NULL,
    PRIMARY KEY (target_id, view_kind)
);
`
