package intelligence

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"db-vitals/server/internal/storage"
)

func TestHealthChecksReportsAndFinOps(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	s, err := storage.Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ctx := context.Background()

	tgt, err := s.CreateTarget(ctx, storage.Target{
		ID: "pg1", Name: "PG1", Engine: "postgres", DSNEnvVar: "DB_VITALS_TARGET_PG_DSN", TLSMode: "trust-cert-unsafe", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	hs, err := RunHealthChecks(ctx, s, tgt)
	if err != nil || hs.OverallScore >= 100 {
		t.Fatalf("expected SEC_TLS_UNSAFE deduction, got score=%.1f err=%v", hs.OverallScore, err)
	}

	rd, err := GenerateReport(ctx, s, tgt, "health_audit", 0, time.Now().UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	csvBytes, err := RenderReportCSV(rd)
	if err != nil || !strings.Contains(string(csvBytes), "SEC_TLS_UNSAFE") {
		t.Fatalf("expected SEC_TLS_UNSAFE in CSV report, got %q err=%v", string(csvBytes), err)
	}
	htmlBytes, err := RenderReportHTML(rd)
	if err != nil || !strings.Contains(string(htmlBytes), "@media print") {
		t.Fatalf("expected print CSS in HTML report")
	}

	_, err = s.UpsertFinOpsProfile(ctx, storage.FinOpsProfile{TargetID: "pg1", Provider: "aws_rds", VCores: 4, StorageGB: 100, MonthlyComputeUSD: 400, MonthlyStorageUSD: 20})
	if err != nil {
		t.Fatal(err)
	}
	ins, err := AnalyzeFinOps(ctx, s, "pg1", 0, 0)
	if err != nil || !ins.HasProfile {
		t.Fatalf("expected FinOps profile in insights, got %+v err=%v", ins, err)
	}
}

func TestPostgresHappinessHintsAndPGHealthcheckRules(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	s, err := storage.Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ctx := context.Background()

	tgt, err := s.CreateTarget(ctx, storage.Target{
		ID: "pg-audit", Name: "PG Audit", Engine: "postgres", DSNEnvVar: "DB_VITALS_TARGET_PG_DSN", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Insert historical bad value then resolved value for ssl to confirm latest-wins dedupe.
	_, err = s.InsertConfigSnapshots(ctx, tgt.ID, "pg_settings", []storage.ConfigSnapshot{
		{ConfigKey: "ssl", ConfigValue: "off"},
		{ConfigKey: "statement_timeout", ConfigValue: "0"},
		{ConfigKey: "data_checksums", ConfigValue: "off"},
		{ConfigKey: "log_lock_waits", ConfigValue: "off"},
		{ConfigKey: "shared_preload_libraries", ConfigValue: ""},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Resolve ssl to "on".
	_, err = s.InsertConfigSnapshots(ctx, tgt.ID, "pg_settings", []storage.ConfigSnapshot{
		{ConfigKey: "ssl", ConfigValue: "on"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.InsertConfigSnapshots(ctx, tgt.ID, "database_config", []storage.ConfigSnapshot{
		{ConfigKey: "unindexed_foreign_keys", ConfigValue: "3"},
		{ConfigKey: "json_columns", ConfigValue: "2"},
		{ConfigKey: "max_table_xid_age", ConfigValue: "1200000000"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.InsertConfigSnapshots(ctx, tgt.ID, "server_properties", []storage.ConfigSnapshot{
		{ConfigKey: "hba_remote_trust_rules", ConfigValue: "1"},
		{ConfigKey: "inactive_repl_slots", ConfigValue: "2"},
		{ConfigKey: "archiver_last_failed_age_sec", ConfigValue: "120"}, // < 1h -> critical
	})
	if err != nil {
		t.Fatal(err)
	}

	hs, err := RunHealthChecks(ctx, s, tgt)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, f := range hs.Findings {
		found[f.RuleID] = true
	}
	if found["PG_SSL_OFF"] {
		t.Fatal("expected resolved ssl=on NOT to trigger PG_SSL_OFF")
	}
	for _, want := range []string{
		"PG_STATEMENT_TIMEOUT_ZERO",
		"PG_CHECKSUMS_OFF",
		"PG_LOG_LOCK_WAITS_OFF",
		"PG_PGSS_NOT_PRELOADED",
		"PG_UNINDEXED_FOREIGN_KEYS",
		"PG_DISCOURAGED_DATA_TYPES",
		"PG_XID_WRAPAROUND_RISK",
		"PG_HBA_TRUST_REMOTE",
		"PG_INACTIVE_REPL_SLOTS",
		"PG_ARCHIVER_FAILED_RECENT",
	} {
		if !found[want] {
			t.Errorf("expected rule %s to fire, got %v", want, found)
		}
	}

	// Old archiver failure (> 24h) should not trigger PG_ARCHIVER_FAILED_RECENT (G14-010 recency).
	_, _ = s.InsertConfigSnapshots(ctx, tgt.ID, "server_properties", []storage.ConfigSnapshot{
		{ConfigKey: "archiver_last_failed_age_sec", ConfigValue: "172800"},
	})
	hs2, err := RunHealthChecks(ctx, s, tgt)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range hs2.Findings {
		if f.RuleID == "PG_ARCHIVER_FAILED_RECENT" {
			t.Fatal("expected stale (>24h) archiver failure NOT to trigger PG_ARCHIVER_FAILED_RECENT")
		}
	}
}

func TestPostgresMemorySustainedLoadAndCheckpointRules(t *testing.T) {
	var fired []string
	add := func(_, ruleID, _ string, _ float64, _, _, _ string) {
		fired = append(fired, ruleID)
	}
	cfg := map[string]string{
		"shared_buffers":                  "4194304", // 32 GB in 8kB blocks (50% of 64 GB RAM -> double buffer)
		"effective_cache_size":            "1048576", // 8 GB < shared_buffers
		"work_mem":                        "262144",  // 256 MB * 200 * 2 = 100 GB > 64 GB RAM
		"max_connections":                 "200",
		"max_wal_size":                    "1024",
		"log_checkpoints":                 "off",
		"checkpoints_requested_delta_pct": "65.0",
		"checkpoint_avg_sync_ms":          "6200",
		"max_buffercache_obj_pct":         "42.5",
		"buffercache_index_share_pct":     "70.0",
		"cache_hit_ratio_pct":             "89.5",
		"autovacuum_workers_active":       "3",
		"autovacuum_max_workers":          "3",
		"max_index_to_table_ratio":        "2.6",
	}
	evalPostgresChecks(cfg, 65536, add)
	set := map[string]bool{}
	for _, id := range fired {
		set[id] = true
	}
	for _, want := range []string{
		"PG_SHARED_BUFFERS_DOUBLE_BUFFER",
		"PG_EFFECTIVE_CACHE_SIZE_MISCONFIG",
		"PG_WORK_MEM_RISK",
		"PG_MAX_WAL_SIZE_SMALL",
		"PG_LOG_CHECKPOINTS_OFF",
		"PG_REQUESTED_CHECKPOINTS_HIGH",
		"PG_CHECKPOINT_SYNC_TIME_HIGH",
		"PG_BUFFERCACHE_OBJECT_CROWDING",
		"PG_BUFFERCACHE_INDEX_DOMINATED",
		"PG_CACHE_HIT_RATIO_LOW",
		"PG_AUTOVACUUM_WORKERS_SATURATED",
		"PG_INDEX_TO_TABLE_RATIO_HIGH",
	} {
		if !set[want] {
			t.Errorf("expected rule %s to fire, got %v", want, fired)
		}
	}
}

func TestMSSQLIntegrityAndOlaHealthCheckRules(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	s, err := storage.Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ctx := context.Background()

	tgt, err := s.CreateTarget(ctx, storage.Target{
		ID: "mssql-audit", Name: "MSSQL Audit", Engine: "mssql", DSNEnvVar: "DB_VITALS_TARGET_MSSQL_DSN", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = s.InsertConfigSnapshots(ctx, tgt.ID, "server_config", []storage.ConfigSnapshot{
		{ConfigKey: "max server memory (MB)", ConfigValue: "2147483647"},
		{ConfigKey: "max degree of parallelism", ConfigValue: "0"},
		{ConfigKey: "cost threshold for parallelism", ConfigValue: "5"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.InsertConfigSnapshots(ctx, tgt.ID, "database_config", []storage.ConfigSnapshot{
		{ConfigKey: "suspect_pages_count", ConfigValue: "2"},
		{ConfigKey: "non_online_dbs", ConfigValue: "1"},
		{ConfigKey: "page_verify_not_checksum_dbs", ConfigValue: "2"},
		{ConfigKey: "auto_shrink_dbs", ConfigValue: "1"},
		{ConfigKey: "auto_close_dbs", ConfigValue: "1"},
		{ConfigKey: "trustworthy_user_dbs", ConfigValue: "1"},
		{ConfigKey: "checkdb_never_dbs", ConfigValue: "1"},
		{ConfigKey: "checkdb_stale_14d_dbs", ConfigValue: "1"},
		{ConfigKey: "ag_secondary_dbs", ConfigValue: "1"},
		{ConfigKey: "ola_commandlog_present", ConfigValue: "true"},
		{ConfigKey: "ola_checkdb_errors_7d", ConfigValue: "1"},
		{ConfigKey: "ola_checkdb_physical_only_runs_30d", ConfigValue: "3"},
		{ConfigKey: "ola_checkdb_full_runs_30d", ConfigValue: "0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.InsertConfigSnapshots(ctx, tgt.ID, "server_properties", []storage.ConfigSnapshot{
		{ConfigKey: "failed_agent_jobs", ConfigValue: "2"},
		{ConfigKey: "failed_integrity_jobs", ConfigValue: "1"},
		{ConfigKey: "errorlog_corruption_events_7d", ConfigValue: "1"},
		{ConfigKey: "errorlog_checkdb_errors_7d", ConfigValue: "0"},
	})
	if err != nil {
		t.Fatal(err)
	}

	hs, err := RunHealthChecks(ctx, s, tgt)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]storage.HealthCheck{}
	for _, f := range hs.Findings {
		found[f.RuleID] = f
	}
	for _, want := range []string{
		"MSSQL_CTFP_DEFAULT",
		"MSSQL_MAX_MEM_UNBOUNDED",
		"MSSQL_MAXDOP_UNBOUNDED",
		"MSSQL_SUSPECT_PAGES",
		"MSSQL_ERRORLOG_CORRUPTION",
		"MSSQL_DB_NOT_ONLINE",
		"MSSQL_PAGE_VERIFY_NOT_CHECKSUM",
		"MSSQL_AUTO_SHRINK_ON",
		"MSSQL_AUTO_CLOSE_ON",
		"MSSQL_TRUSTWORTHY_ON",
		"MSSQL_CHECKDB_NEVER",
		"MSSQL_CHECKDB_STALE",
		"MSSQL_INTEGRITY_JOB_FAILED",
		"MSSQL_AGENT_JOB_FAILED",
		"MSSQL_OLA_CHECKDB_ERROR",
		"MSSQL_OLA_PHYSICAL_ONLY",
	} {
		if _, ok := found[want]; !ok {
			t.Errorf("expected rule %s to fire, got %v", want, found)
		}
	}
	if !strings.Contains(found["MSSQL_CHECKDB_NEVER"].Recommendation, "Availability Groups") {
		t.Errorf("expected AG caveat in MSSQL_CHECKDB_NEVER recommendation, got %q", found["MSSQL_CHECKDB_NEVER"].Recommendation)
	}
	if found["MSSQL_SUSPECT_PAGES"].Severity != "critical" {
		t.Errorf("expected MSSQL_SUSPECT_PAGES severity critical, got %q", found["MSSQL_SUSPECT_PAGES"].Severity)
	}

	// Verify latest-wins resolution clears suspect_pages and single integrity job failure does not also fire MSSQL_AGENT_JOB_FAILED.
	_, _ = s.InsertConfigSnapshots(ctx, tgt.ID, "database_config", []storage.ConfigSnapshot{
		{ConfigKey: "suspect_pages_count", ConfigValue: "0"},
		{ConfigKey: "checkdb_stale_14d_dbs", ConfigValue: "0"},
		{ConfigKey: "checkdb_stale_7d_dbs", ConfigValue: "1"},
	})
	_, _ = s.InsertConfigSnapshots(ctx, tgt.ID, "server_properties", []storage.ConfigSnapshot{
		{ConfigKey: "failed_agent_jobs", ConfigValue: "1"},
		{ConfigKey: "failed_integrity_jobs", ConfigValue: "1"},
	})
	hs2, err := RunHealthChecks(ctx, s, tgt)
	if err != nil {
		t.Fatal(err)
	}
	found2 := map[string]storage.HealthCheck{}
	for _, f := range hs2.Findings {
		found2[f.RuleID] = f
	}
	if _, ok := found2["MSSQL_SUSPECT_PAGES"]; ok {
		t.Fatal("expected resolved suspect_pages_count=0 NOT to trigger MSSQL_SUSPECT_PAGES")
	}
	if _, ok := found2["MSSQL_AGENT_JOB_FAILED"]; ok {
		t.Fatal("expected single failed integrity job NOT to double-fire MSSQL_AGENT_JOB_FAILED")
	}
	if stale, ok := found2["MSSQL_CHECKDB_STALE"]; !ok || stale.Severity != "medium" {
		t.Fatalf("expected 7d-only stale CHECKDB to fire medium severity, got %+v", stale)
	}
}

func TestMSSQLIndexAndStatsHealthCheckRules(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	s, err := storage.Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ctx := context.Background()

	tgt, err := s.CreateTarget(ctx, storage.Target{
		ID: "mssql-idx", Name: "MSSQL Idx", Engine: "mssql", DSNEnvVar: "DB_VITALS_TARGET_MSSQL_DSN", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = s.InsertConfigSnapshots(ctx, tgt.ID, "database_config", []storage.ConfigSnapshot{
		{ConfigKey: "auto_stats_off_dbs", ConfigValue: "1"},
		{ConfigKey: "stale_stats_count", ConfigValue: "4"},
		{ConfigKey: "norecompute_stats_count", ConfigValue: "2"},
		{ConfigKey: "paused_resumable_indexes", ConfigValue: "1"},
		{ConfigKey: "paused_resumable_indexes_24h", ConfigValue: "1"},
		{ConfigKey: "duplicate_index_groups", ConfigValue: "2"},
		{ConfigKey: "low_fill_factor_indexes", ConfigValue: "3"},
		{ConfigKey: "disabled_indexes", ConfigValue: "1"},
		{ConfigKey: "large_heaps", ConfigValue: "1"},
		{ConfigKey: "ola_index_opt_present", ConfigValue: "true"},
		{ConfigKey: "ola_index_opt_errors_7d", ConfigValue: "2"},
		{ConfigKey: "ola_index_rebuilds_30d", ConfigValue: "5"},
		{ConfigKey: "ola_stats_updates_30d", ConfigValue: "0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.InsertConfigSnapshots(ctx, tgt.ID, "server_properties", []storage.ConfigSnapshot{
		{ConfigKey: "failed_agent_jobs", ConfigValue: "1"},
		{ConfigKey: "failed_integrity_jobs", ConfigValue: "0"},
		{ConfigKey: "failed_index_opt_jobs", ConfigValue: "1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// MSSQL unused index JSON must trigger both IDX_UNUSED_PRESENT and FinOps waste calculation.
	if err := s.PutIndexCache(ctx, tgt.ID, "unused", `[{"table":"dbo.Orders","index":"IX_Old","scans":0,"updates":500,"size_mb":2048}]`); err != nil {
		t.Fatal(err)
	}

	hs, err := RunHealthChecks(ctx, s, tgt)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]storage.HealthCheck{}
	for _, f := range hs.Findings {
		found[f.RuleID] = f
	}
	for _, want := range []string{
		"MSSQL_AUTO_STATS_OFF",
		"MSSQL_STATS_STALE",
		"MSSQL_STATS_NORECOMPUTE",
		"MSSQL_PAUSED_RESUMABLE_INDEX",
		"MSSQL_DUPLICATE_INDEXES",
		"MSSQL_LOW_FILL_FACTOR",
		"MSSQL_DISABLED_INDEXES",
		"MSSQL_LARGE_HEAPS",
		"MSSQL_INDEX_JOB_FAILED",
		"MSSQL_OLA_INDEX_OPT_ERROR",
		"MSSQL_OLA_STATS_OPT_STALE",
		"IDX_UNUSED_PRESENT",
	} {
		if _, ok := found[want]; !ok {
			t.Errorf("expected rule %s to fire, got %v", want, found)
		}
	}
	if _, ok := found["MSSQL_AGENT_JOB_FAILED"]; ok {
		t.Fatal("expected single failed index/stats job NOT to double-fire MSSQL_AGENT_JOB_FAILED")
	}
	if found["MSSQL_PAUSED_RESUMABLE_INDEX"].Severity != "high" {
		t.Errorf("expected >=24h paused resumable index to be high, got %q", found["MSSQL_PAUSED_RESUMABLE_INDEX"].Severity)
	}

	// Verify FinOps picks up MSSQL unused index size_mb (2048 MB = 2.0 GB).
	ins, err := AnalyzeFinOps(ctx, s, tgt.ID, 0, 0)
	if err != nil || ins.UnusedIndexWasteGB != 2.0 {
		t.Fatalf("expected UnusedIndexWasteGB=2.0, got %.2f err=%v", ins.UnusedIndexWasteGB, err)
	}

	// Resolving paused_resumable_indexes_24h to 0 downgrades MSSQL_PAUSED_RESUMABLE_INDEX to medium.
	_, _ = s.InsertConfigSnapshots(ctx, tgt.ID, "database_config", []storage.ConfigSnapshot{
		{ConfigKey: "paused_resumable_indexes_24h", ConfigValue: "0"},
		{ConfigKey: "paused_resumable_indexes", ConfigValue: "1"},
	})
	hs2, err := RunHealthChecks(ctx, s, tgt)
	if err != nil {
		t.Fatal(err)
	}
	var paused storage.HealthCheck
	for _, f := range hs2.Findings {
		if f.RuleID == "MSSQL_PAUSED_RESUMABLE_INDEX" {
			paused = f
		}
	}
	if paused.Severity != "medium" {
		t.Fatalf("expected <24h paused resumable index to be medium, got %+v", paused)
	}
}

func TestMSSQLDBADashTierAAndTierBRules(t *testing.T) {
	var fired []storage.HealthCheck
	add := func(cat, ruleID, sev string, impact float64, title, finding, rec string) {
		fired = append(fired, storage.HealthCheck{Category: cat, RuleID: ruleID, Severity: sev, ScoreImpact: impact, Title: title, Finding: finding, Recommendation: rec})
	}
	cfg := map[string]string{
		"backup_full_crit_48h_dbs":           "1",
		"backup_log_missing_or_stale_dbs":    "2",
		"vlf_critical_dbs":                   "1",
		"drive_crit_5_count":                 "1",
		"memory_dumps_30d":                   "2",
		"ifi_disabled":                       "true",
		"sql_memory_model_desc":              "CONVENTIONAL",
		"agent_service_stopped":              "true",
		"identity_crit_90_count":             "1",
		"tempdb_allocation_contention_tasks": "3",
		"query_store_readonly_mismatch":      "true",
		"query_store_regressions":            "2",
		"sa_enabled":                         "1",
		"sysadmin_login_count":               "5",
		"weak_sql_logins":                    "2",
		"unencrypted_connections":            "4",
		"expiring_certs_30d":                 "1",
		"failed_logins_24h":                  "75",
	}
	evalMSSQLConfig(cfg, add)
	got := map[string]storage.HealthCheck{}
	for _, f := range fired {
		got[f.RuleID] = f
	}
	for _, want := range []string{
		"MSSQL_BACKUP_FULL_STALE",
		"MSSQL_BACKUP_LOG_MISSING",
		"MSSQL_VLF_HIGH",
		"MSSQL_DRIVE_SPACE_LOW",
		"MSSQL_MEMORY_DUMPS",
		"MSSQL_IFI_DISABLED",
		"MSSQL_LPIM_DISABLED",
		"MSSQL_AGENT_STOPPED",
		"MSSQL_IDENTITY_EXHAUSTION",
		"MSSQL_TEMPDB_ALLOC_CONTENTION",
		"MSSQL_QUERY_STORE_ERROR",
		"MSSQL_PLAN_REGRESSIONS",
		"MSSQL_SA_ENABLED",
		"MSSQL_EXCESS_SYSADMINS",
		"MSSQL_WEAK_LOGIN_POLICY",
		"MSSQL_UNENCRYPTED_CLIENTS",
		"MSSQL_CERT_EXPIRING",
		"MSSQL_FAILED_LOGINS_SPIKE",
	} {
		if _, ok := got[want]; !ok {
			t.Errorf("expected rule %s to fire, got %v", want, got)
		}
	}
	if got["MSSQL_BACKUP_FULL_STALE"].Severity != "critical" {
		t.Errorf("expected 48h overdue full backup critical, got %q", got["MSSQL_BACKUP_FULL_STALE"].Severity)
	}
	if got["MSSQL_IDENTITY_EXHAUSTION"].Severity != "critical" {
		t.Errorf("expected >=90%% identity exhaustion critical, got %q", got["MSSQL_IDENTITY_EXHAUSTION"].Severity)
	}

	// Verify downgraded warn-tier severities when critical counts are 0.
	fired = nil
	evalMSSQLConfig(map[string]string{
		"backup_full_crit_48h_dbs":         "0",
		"backup_full_missing_or_stale_dbs": "1",
		"vlf_critical_dbs":                 "0",
		"vlf_high_dbs":                     "1",
		"drive_crit_5_count":               "0",
		"drive_low_15_count":               "1",
		"identity_crit_90_count":           "0",
		"identity_warn_75_count":           "1",
	}, add)
	got2 := map[string]string{}
	for _, f := range fired {
		got2[f.RuleID] = f.Severity
	}
	if got2["MSSQL_BACKUP_FULL_STALE"] != "high" || got2["MSSQL_VLF_HIGH"] != "medium" || got2["MSSQL_DRIVE_SPACE_LOW"] != "high" || got2["MSSQL_IDENTITY_EXHAUSTION"] != "high" {
		t.Fatalf("unexpected warn-tier severities: %+v", got2)
	}
}

func TestLatestConfigMapSameMillisecondTiebreak(t *testing.T) {
	const ts = int64(1700000000000)
	asc := []storage.ConfigSnapshot{
		{ID: 1, TsMs: ts, ConfigKey: "ssl", ConfigValue: "off"},
		{ID: 2, TsMs: ts, ConfigKey: "ssl", ConfigValue: "on"},
	}
	desc := []storage.ConfigSnapshot{asc[1], asc[0]}
	for name, in := range map[string][]storage.ConfigSnapshot{"asc": asc, "desc": desc} {
		got := latestConfigMap(in)
		if got["ssl"] != "on" {
			t.Fatalf("%s: expected highest ID ('on') to win equal ts_ms, got %q", name, got["ssl"])
		}
	}

	// End-to-end RunHealthChecks with identical ts_ms rows (ssl=off then ssl=on).
	dir := filepath.Join(t.TempDir(), "data")
	s, err := storage.Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ctx := context.Background()

	tgt, err := s.CreateTarget(ctx, storage.Target{
		ID: "pg-same-ms", Name: "PG Same MS", Engine: "postgres", DSNEnvVar: "DB_VITALS_TARGET_PG_DSN", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.ExecContext(ctx, `
		INSERT INTO config_snapshots (target_id, ts_ms, scope, entity_name, config_key, config_value, prev_value)
		VALUES (?, ?, 'server_config', '', 'ssl', 'off', NULL),
		       (?, ?, 'server_config', '', 'ssl', 'on', 'off')
	`, tgt.ID, ts, tgt.ID, ts); err != nil {
		t.Fatal(err)
	}
	hs, err := RunHealthChecks(ctx, s, tgt)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range hs.Findings {
		if f.RuleID == "PG_SSL_OFF" {
			t.Fatalf("expected resolved ssl=on NOT to trigger PG_SSL_OFF, got %+v", f)
		}
	}
}
