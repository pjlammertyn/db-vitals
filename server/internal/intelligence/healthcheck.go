package intelligence

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"db-vitals/server/internal/storage"
)

// HealthScore summarizes overall and per-category 0–100 best-practices scores.
type HealthScore struct {
	OverallScore   float64               `json:"overall_score"`
	CategoryScores map[string]float64    `json:"category_scores"`
	EvaluatedAtMs  int64                 `json:"evaluated_at_ms"`
	Findings       []storage.HealthCheck `json:"findings"`
}

var healthCategories = []string{"security", "config", "storage", "backups", "hadr", "indexing", "maintenance"}

// RunHealthChecks evaluates best-practices rules against stored target metadata, config snapshots, and telemetry.
func RunHealthChecks(ctx context.Context, store *storage.Store, target storage.Target) (HealthScore, error) {
	now := time.Now().UnixMilli()
	var findings []storage.HealthCheck

	add := func(cat, ruleID, sev string, impact float64, title, finding, rec string) {
		findings = append(findings, storage.HealthCheck{
			TargetID:       target.ID,
			TsMs:           now,
			Category:       cat,
			RuleID:         ruleID,
			Severity:       sev,
			ScoreImpact:    impact,
			Title:          title,
			Finding:        finding,
			Recommendation: rec,
		})
	}

	// Transport security check (both engines).
	if target.TLSMode == "trust-cert-unsafe" {
		add("security", "SEC_TLS_UNSAFE", "high", 20,
			"TLS Certificate Verification Disabled",
			"Target is configured with tls_mode='trust-cert-unsafe', permitting MITM interception.",
			"Switch tls_mode to 'verify-full' and install the target CA certificate.")
	}
	if target.HostTelemetryKind == "linux_ssh" && target.HostKeyFingerprint == "" {
		add("security", "SEC_SSH_UNPINNED", "critical", 25,
			"SSH Host Key Fingerprint Missing",
			"Opt-in linux_ssh telemetry has no pinned host_key_fingerprint.",
			"Configure the target SHA-256 SSH host key fingerprint.")
	}

	// Keep only the latest value per (scope, entity_name, config_key) so resolved drift does not stick
	// and older baseline keys are never evicted by historical drift rows.
	cfgs, _ := store.ListLatestConfigSnapshots(ctx, target.ID)
	latest := latestConfigMap(cfgs)

	if target.Engine == "mssql" {
		evalMSSQLConfig(latest, add)
	} else {
		var hostMemMB float64
		if hosts, err := storage.ReadStreamRange(store.Parquet, target.ID, "host_telemetry", now-3600*1000, now, func(r storage.HostTelemetryRow) int64 { return r.TsMs }); err == nil && len(hosts) > 0 {
			hostMemMB = hosts[len(hosts)-1].HostMemTotalMB
		}
		evalPostgresChecks(latest, hostMemMB, add)
	}

	// Indexing cache checks.
	if miss, _, err := store.GetIndexCache(ctx, target.ID, "missing"); err == nil && len(miss) > 10 {
		add("indexing", "IDX_MISSING_PRESENT", "medium", 10,
			"High-Impact Missing Indexes Detected", "Daily index advisor recorded missing index recommendations.",
			"Review the Index Advisor tab and validate proposed indexes in staging.")
	}
	if unused, _, err := store.GetIndexCache(ctx, target.ID, "unused"); err == nil && len(unused) > 10 {
		add("indexing", "IDX_UNUSED_PRESENT", "low", 5,
			"Unused Indexes Consuming Storage", "Unused indexes with zero seeks/scans were detected.",
			"Audit unused indexes to reduce write overhead and storage cost.")
	}

	// Recent snapshot checks.
	if snap, _ := store.LatestSnapshot(ctx, target.ID); snap != nil {
		if snap.PLESec != nil && *snap.PLESec > 0 && *snap.PLESec < 300 {
			add("storage", "MEM_LOW_PLE", "high", 15,
				"Low Page Life Expectancy", "Current PLE is below 300 seconds.",
				"Investigate memory grants, missing indexes, and max server memory.")
		}
		if snap.IOReadStallMs >= 20 || snap.IOWriteStallMs >= 20 {
			add("storage", "IO_HIGH_STALL", "high", 15,
				"Elevated Storage I/O Latency", "Observed file I/O stalls exceed 20 ms.",
				"Review File I/O stats for hot files and storage throttling.")
		}
	}

	if err := store.ReplaceHealthChecks(ctx, target.ID, now, findings); err != nil {
		return HealthScore{}, err
	}
	return ScoreFindings(findings, now), nil
}

type addFindingFunc func(cat, ruleID, sev string, impact float64, title, finding, rec string)

func latestConfigMap(cfgs []storage.ConfigSnapshot) map[string]string {
	type entry struct {
		tsMs int64
		id   int64
		val  string
	}
	best := make(map[string]entry, len(cfgs))
	for _, c := range cfgs {
		key := strings.ToLower(c.ConfigKey)
		cur, exists := best[key]
		if !exists || c.TsMs > cur.tsMs || (c.TsMs == cur.tsMs && c.ID > cur.id) {
			best[key] = entry{tsMs: c.TsMs, id: c.ID, val: strings.TrimSpace(c.ConfigValue)}
		}
	}
	out := make(map[string]string, len(best))
	for k, e := range best {
		out[k] = e.val
	}
	return out
}

func evalMSSQLConfig(cfg map[string]string, add addFindingFunc) {
	// --- Security & Server Config ---
	if strings.EqualFold(cfg["xp_cmdshell"], "1") {
		add("security", "MSSQL_XP_CMDSHELL", "critical", 25,
			"xp_cmdshell Enabled", "xp_cmdshell is active on SQL Server.",
			"Disable xp_cmdshell unless strictly required and isolated.")
	}
	if strings.EqualFold(cfg["clr enabled"], "1") {
		add("security", "MSSQL_CLR_ENABLED", "medium", 8,
			"CLR Integration Enabled", "SQL Server CLR is enabled.",
			"Verify only signed, required assemblies are deployed.")
	}
	if cfg["cost threshold for parallelism"] == "5" {
		add("config", "MSSQL_CTFP_DEFAULT", "low", 5,
			"Default Cost Threshold for Parallelism", "Cost threshold is left at the legacy default of 5.",
			"Evaluate raising to 25–50 based on workload testing.")
	}
	if cfg["max server memory (mb)"] == "2147483647" {
		add("config", "MSSQL_MAX_MEM_UNBOUNDED", "high", 12,
			"max server memory Unbounded", "max server memory (MB) is left at the default 2147483647 MB.",
			"Cap max server memory to leave OS headroom for Windows/Linux, drivers, and DBCC snapshots.")
	}
	if cfg["max degree of parallelism"] == "0" {
		add("config", "MSSQL_MAXDOP_UNBOUNDED", "medium", 6,
			"MAXDOP Unbounded", "max degree of parallelism is set to 0 (all schedulers).",
			"Set MAXDOP per Microsoft NUMA guidance to reduce parallelism and CHECKDB contention.")
	}

	// --- Storage & Corruption ---
	if n, ok := cfgInt(cfg, "suspect_pages_count"); ok && n > 0 {
		add("storage", "MSSQL_SUSPECT_PAGES", "critical", 30,
			"Suspect Pages Detected", fmt.Sprintf("%d suspect page(s) recorded in msdb.dbo.suspect_pages.", n),
			"Investigate storage immediately, run DBCC CHECKDB in your maintenance window, and prepare verified backups.")
	}
	errCorr, _ := cfgInt(cfg, "errorlog_corruption_events_7d")
	errCheckDB, _ := cfgInt(cfg, "errorlog_checkdb_errors_7d")
	if errCorr > 0 || errCheckDB > 0 {
		add("storage", "MSSQL_ERRORLOG_CORRUPTION", "critical", 30,
			"Corruption or DBCC Errors in Error Log", fmt.Sprintf("%d I/O corruption event(s) (823/824/825) and %d DBCC error(s) in the last 7 days.", errCorr, errCheckDB),
			"Inspect the SQL Server Error Log and diagnostic events immediately and verify backup recoverability.")
	}
	if n, ok := cfgInt(cfg, "non_online_dbs"); ok && n > 0 {
		add("storage", "MSSQL_DB_NOT_ONLINE", "critical", 25,
			"Databases Not ONLINE", fmt.Sprintf("%d database(s) are not in ONLINE state.", n),
			"Inspect database state (SUSPECT, EMERGENCY, RECOVERY_PENDING, OFFLINE) immediately.")
	}
	if n, ok := cfgInt(cfg, "page_verify_not_checksum_dbs"); ok && n > 0 {
		add("storage", "MSSQL_PAGE_VERIFY_NOT_CHECKSUM", "high", 12,
			"PAGE_VERIFY Not Set to CHECKSUM", fmt.Sprintf("%d online database(s) do not use PAGE_VERIFY CHECKSUM.", n),
			"Set PAGE_VERIFY CHECKSUM (required for reliable DBCC CHECKDB ... PHYSICAL_ONLY and torn-page detection).")
	}
	if n, ok := cfgInt(cfg, "auto_shrink_dbs"); ok && n > 0 {
		add("storage", "MSSQL_AUTO_SHRINK_ON", "medium", 6,
			"AUTO_SHRINK Enabled", fmt.Sprintf("%d database(s) have AUTO_SHRINK enabled.", n),
			"Disable AUTO_SHRINK to prevent index fragmentation, allocation contention, and I/O spikes.")
	}

	// --- Database Config & Security ---
	if n, ok := cfgInt(cfg, "auto_close_dbs"); ok && n > 0 {
		add("config", "MSSQL_AUTO_CLOSE_ON", "medium", 6,
			"AUTO_CLOSE Enabled", fmt.Sprintf("%d database(s) have AUTO_CLOSE enabled.", n),
			"Disable AUTO_CLOSE to avoid plan-cache churn and inaccessible LastGoodCheckDbTime metadata.")
	}
	if n, ok := cfgInt(cfg, "trustworthy_user_dbs"); ok && n > 0 {
		add("security", "MSSQL_TRUSTWORTHY_ON", "high", 12,
			"TRUSTWORTHY Enabled on User Database", fmt.Sprintf("%d user database(s) have TRUSTWORTHY enabled.", n),
			"Disable TRUSTWORTHY and use module signing or certificates for cross-database privileges.")
	}
	if n, ok := cfgInt(cfg, "auto_stats_off_dbs"); ok && n > 0 {
		add("config", "MSSQL_AUTO_STATS_OFF", "high", 10,
			"Automatic Statistics Disabled", fmt.Sprintf("%d online read-write database(s) have AUTO_CREATE_STATISTICS or AUTO_UPDATE_STATISTICS disabled.", n),
			"Enable AUTO_CREATE_STATISTICS and AUTO_UPDATE_STATISTICS so the optimizer keeps accurate cardinality estimates.")
	}

	// --- Maintenance & Ola Hallengren-Aware Integrity / IndexOptimize ---
	agSec, _ := cfgInt(cfg, "ag_secondary_dbs")
	if n, ok := cfgInt(cfg, "checkdb_never_dbs"); ok && n > 0 {
		rec := "Schedule regular DBCC CHECKDB (e.g., via Ola Hallengren DatabaseIntegrityCheck in SQL Agent)."
		if agSec > 0 {
			rec += " Note: in Availability Groups, offloading CHECKDB to secondaries does not update primary LastGoodCheckDbTime unless logged in CommandLog."
		}
		add("maintenance", "MSSQL_CHECKDB_NEVER", "high", 12,
			"Databases Never Checked with DBCC CHECKDB", fmt.Sprintf("%d online read-write database(s) have no recorded LastGoodCheckDbTime.", n),
			rec)
	}
	if n14, ok := cfgInt(cfg, "checkdb_stale_14d_dbs"); ok && n14 > 0 {
		add("maintenance", "MSSQL_CHECKDB_STALE", "high", 10,
			"Stale DBCC CHECKDB (> 14 Days)", fmt.Sprintf("%d online read-write database(s) have not passed DBCC CHECKDB in over 14 days.", n14),
			"Verify integrity check schedules and ensure large databases complete within your maintenance window.")
	} else if n7, ok := cfgInt(cfg, "checkdb_stale_7d_dbs"); ok && n7 > 0 {
		add("maintenance", "MSSQL_CHECKDB_STALE", "medium", 6,
			"Stale DBCC CHECKDB (> 7 Days)", fmt.Sprintf("%d online read-write database(s) have not passed DBCC CHECKDB in over 7 days.", n7),
			"Review weekly DBCC CHECKDB job scheduling and duration.")
	}
	if n, ok := cfgInt(cfg, "stale_stats_count"); ok && n > 0 {
		add("maintenance", "MSSQL_STATS_STALE", "medium", 6,
			"Stale Table/Index Statistics", fmt.Sprintf("%d statistic object(s) exceed Ola's modification threshold (SQRT(rows*1000) or >= 20%%).", n),
			"Schedule targeted UPDATE STATISTICS (e.g., Ola IndexOptimize with OnlyModifiedStatistics='Y').")
	}
	if n, ok := cfgInt(cfg, "norecompute_stats_count"); ok && n > 0 {
		add("maintenance", "MSSQL_STATS_NORECOMPUTE", "low", 3,
			"Statistics With NORECOMPUTE Enabled", fmt.Sprintf("%d statistic object(s) have no_recompute = 1.", n),
			"Verify whether NORECOMPUTE is intentional; otherwise re-enable automatic statistics updates.")
	}
	if p24, ok := cfgInt(cfg, "paused_resumable_indexes_24h"); ok && p24 > 0 {
		add("maintenance", "MSSQL_PAUSED_RESUMABLE_INDEX", "high", 10,
			"Paused Resumable Index Operation (> 24h)", fmt.Sprintf("%d resumable index rebuild(s) have been paused for over 24 hours.", p24),
			"Resume or abort abandoned resumable index operations to reclaim space and release version-store pressure.")
	} else if p, ok := cfgInt(cfg, "paused_resumable_indexes"); ok && p > 0 {
		add("maintenance", "MSSQL_PAUSED_RESUMABLE_INDEX", "medium", 6,
			"Paused Resumable Index Operation", fmt.Sprintf("%d resumable index rebuild(s) are currently paused.", p),
			"Confirm the rebuild is scheduled to resume on the next maintenance window.")
	}
	failedInt, _ := cfgInt(cfg, "failed_integrity_jobs")
	failedIdx, _ := cfgInt(cfg, "failed_index_opt_jobs")
	failedAll, _ := cfgInt(cfg, "failed_agent_jobs")
	if failedInt > 0 {
		add("maintenance", "MSSQL_INTEGRITY_JOB_FAILED", "high", 12,
			"SQL Agent Integrity Check Job Failed", fmt.Sprintf("%d integrity-check Agent job(s) failed on last run.", failedInt),
			"Review SQL Agent job history and DBCC output immediately.")
	}
	if failedIdx > 0 {
		add("maintenance", "MSSQL_INDEX_JOB_FAILED", "high", 10,
			"SQL Agent Index/Stats Maintenance Job Failed", fmt.Sprintf("%d index/statistics maintenance Agent job(s) failed on last run.", failedIdx),
			"Review SQL Agent job history and IndexOptimize logs for lock timeouts or errors.")
	}
	if nonSpec := failedAll - failedInt - failedIdx; nonSpec > 0 {
		add("maintenance", "MSSQL_AGENT_JOB_FAILED", "medium", 6,
			"SQL Agent Job Failed", fmt.Sprintf("%d SQL Agent job(s) failed on last run.", nonSpec),
			"Inspect failed SQL Agent job history in Operations.")
	}
	if n, ok := cfgInt(cfg, "ola_checkdb_errors_7d"); ok && n > 0 {
		add("maintenance", "MSSQL_OLA_CHECKDB_ERROR", "critical", 20,
			"Ola CommandLog Recorded DBCC Errors", fmt.Sprintf("%d DBCC_* command error(s) logged in master.dbo.CommandLog in the last 7 days.", n),
			"Inspect master.dbo.CommandLog ErrorNumber/ErrorMessage for affected databases immediately.")
	}
	if v, ok := cfgLower(cfg, "ola_commandlog_present"); ok && v == "true" {
		physRuns, _ := cfgInt(cfg, "ola_checkdb_physical_only_runs_30d")
		fullRuns, _ := cfgInt(cfg, "ola_checkdb_full_runs_30d")
		if physRuns > 0 && fullRuns == 0 {
			add("maintenance", "MSSQL_OLA_PHYSICAL_ONLY", "low", 3,
				"Only PHYSICAL_ONLY / NOINDEX CHECKDB Runs Logged", fmt.Sprintf("%d restricted DBCC run(s) logged in 30 days with 0 full logical DBCC CHECKDB successes.", physRuns),
				"Schedule periodic full logical DBCC CHECKDB (with DATA_PURITY) alongside PHYSICAL_ONLY runs.")
		}
	}
	if n, ok := cfgInt(cfg, "ola_index_opt_errors_7d"); ok && n > 0 {
		add("maintenance", "MSSQL_OLA_INDEX_OPT_ERROR", "high", 10,
			"Ola CommandLog Recorded Index/Stats Errors", fmt.Sprintf("%d ALTER_INDEX / UPDATE_STATISTICS error(s) logged in master.dbo.CommandLog in the last 7 days.", n),
			"Inspect master.dbo.CommandLog ErrorNumber/ErrorMessage for lock timeouts or failed rebuilds.")
	}
	if v, ok := cfgLower(cfg, "ola_index_opt_present"); ok && v == "true" {
		rebuilds, _ := cfgInt(cfg, "ola_index_rebuilds_30d")
		statsUpd, _ := cfgInt(cfg, "ola_stats_updates_30d")
		if rebuilds > 0 && statsUpd == 0 {
			add("maintenance", "MSSQL_OLA_STATS_OPT_STALE", "low", 3,
				"Ola IndexOptimize Missing Statistics Updates", fmt.Sprintf("%d index maintenance command(s) logged in 30 days with 0 UPDATE_STATISTICS successes.", rebuilds),
				"Enable @UpdateStatistics='ALL' and @OnlyModifiedStatistics='Y' in your maintenance job.")
		}
	}

	// --- Indexing Hygiene ---
	if n, ok := cfgInt(cfg, "duplicate_index_groups"); ok && n > 0 {
		add("indexing", "MSSQL_DUPLICATE_INDEXES", "medium", 5,
			"Duplicate Indexes Detected", fmt.Sprintf("%d duplicate index key group(s) found on user tables.", n),
			"Consolidate redundant indexes to lower write amplification, storage, and maintenance duration.")
	}
	if n, ok := cfgInt(cfg, "low_fill_factor_indexes"); ok && n > 0 {
		add("indexing", "MSSQL_LOW_FILL_FACTOR", "low", 3,
			"Low Index Fill Factor (<= 70%)", fmt.Sprintf("%d large index(es) (>= 1000 pages) use fill_factor between 1 and 70.", n),
			"Review whether low fill factors are justified; excessive free space bloats the buffer pool and increases I/O.")
	}
	if n, ok := cfgInt(cfg, "disabled_indexes"); ok && n > 0 {
		add("indexing", "MSSQL_DISABLED_INDEXES", "info", 1,
			"Disabled Indexes Present", fmt.Sprintf("%d nonclustered index(es) are disabled.", n),
			"Rebuild needed disabled indexes or drop obsolete definitions during a change window.")
	}
	if n, ok := cfgInt(cfg, "large_heaps"); ok && n > 0 {
		add("indexing", "MSSQL_LARGE_HEAPS", "info", 1,
			"Large Heap Tables (>= 1000 Pages)", fmt.Sprintf("%d user table(s) have no clustered index and >= 1000 pages.", n),
			"Evaluate adding a clustered index to avoid forwarded records and un-reclaimed space (unless purely staging/append-only).")
	}

	// --- Backups, VLFs, Drives, Server Properties, Services & Identity (DBA Dash / SQLWATCH) ---
	if crit48, ok := cfgInt(cfg, "backup_full_crit_48h_dbs"); ok && crit48 > 0 {
		add("backups", "MSSQL_BACKUP_FULL_STALE", "critical", 25,
			"Full Backups Missing or Overdue (> 48h)", fmt.Sprintf("%d online database(s) have no full backup in the last 48 hours.", crit48),
			"Verify backup jobs immediately and confirm recoverability of affected databases.")
	} else if stale26, ok := cfgInt(cfg, "backup_full_missing_or_stale_dbs"); ok && stale26 > 0 {
		add("backups", "MSSQL_BACKUP_FULL_STALE", "high", 12,
			"Full Backups Overdue (> 26h)", fmt.Sprintf("%d online database(s) have not had a full backup in over 26 hours.", stale26),
			"Check backup schedule SLA and job history.")
	}
	if n, ok := cfgInt(cfg, "backup_log_missing_or_stale_dbs"); ok && n > 0 {
		add("backups", "MSSQL_BACKUP_LOG_MISSING", "high", 15,
			"Transaction Log Backups Missing or Stale (> 60m)", fmt.Sprintf("%d FULL-recovery database(s) have no log backup in the last 60 minutes.", n),
			"Verify transaction log backup jobs to protect RPO and prevent unbounded log growth.")
	}
	if vc, ok := cfgInt(cfg, "vlf_critical_dbs"); ok && vc > 0 {
		add("storage", "MSSQL_VLF_HIGH", "high", 10,
			"Excessive Transaction Log VLF Count (> 1000)", fmt.Sprintf("%d database(s) exceed 1000 virtual log files.", vc),
			"Right-size transaction log autogrowth increments and shrink/regrow during maintenance to reduce crash recovery time.")
	} else if vh, ok := cfgInt(cfg, "vlf_high_dbs"); ok && vh > 0 {
		add("storage", "MSSQL_VLF_HIGH", "medium", 6,
			"Elevated Transaction Log VLF Count (> 500)", fmt.Sprintf("%d database(s) exceed 500 virtual log files.", vh),
			"Plan transaction log resizing to prevent excessive VLF fragmentation.")
	}
	if dc, ok := cfgInt(cfg, "drive_crit_5_count"); ok && dc > 0 {
		add("storage", "MSSQL_DRIVE_SPACE_LOW", "critical", 25,
			"Critical OS Volume Free Space (< 5%)", fmt.Sprintf("%d database volume(s) have less than 5%% free space.", dc),
			"Expand storage or reclaim space immediately to prevent database write failures.")
	} else if dl, ok := cfgInt(cfg, "drive_low_15_count"); ok && dl > 0 {
		add("storage", "MSSQL_DRIVE_SPACE_LOW", "high", 12,
			"Low OS Volume Free Space (< 15%)", fmt.Sprintf("%d database volume(s) have less than 15%% free space.", dl),
			"Plan capacity expansion or archive old data/backups.")
	}
	if n, ok := cfgInt(cfg, "memory_dumps_30d"); ok && n > 0 {
		add("storage", "MSSQL_MEMORY_DUMPS", "high", 15,
			"Recent SQL Server Crash Dumps", fmt.Sprintf("%d SQL Server memory dump(s) generated in the last 30 days.", n),
			"Review SQL Server Error Log and patching level; investigate root cause with Microsoft Support if recurring.")
	}
	if v, ok := cfgLower(cfg, "ifi_disabled"); ok && v == "true" {
		add("storage", "MSSQL_IFI_DISABLED", "low", 4,
			"Instant File Initialization Disabled", "SQL Server service does not have Perform Volume Maintenance Tasks (IFI) enabled.",
			"Grant IFI to the SQL Server service account to speed data-file growth and restores.")
	}
	if strings.EqualFold(cfg["sql_memory_model_desc"], "CONVENTIONAL") {
		add("config", "MSSQL_LPIM_DISABLED", "info", 2,
			"Locked Pages in Memory Disabled", "SQL Server is using the CONVENTIONAL memory model (LPIM not enabled).",
			"Evaluate Lock Pages in Memory on dedicated Windows hosts experiencing working-set trimming.")
	}
	if v, ok := cfgLower(cfg, "agent_service_stopped"); ok && v == "true" {
		add("maintenance", "MSSQL_AGENT_STOPPED", "high", 10,
			"SQL Server Agent Service Stopped", "SQL Server Agent is not running; scheduled backups, integrity checks, and alerts will not execute.",
			"Verify why SQL Server Agent stopped and restart it if this instance runs scheduled jobs.")
	}
	if ic, ok := cfgInt(cfg, "identity_crit_90_count"); ok && ic > 0 {
		add("storage", "MSSQL_IDENTITY_EXHAUSTION", "critical", 25,
			"Identity Column Near Exhaustion (>= 90%)", fmt.Sprintf("%d user table identity column(s) have consumed >= 90%% of their integer range.", ic),
			"Plan immediate migration to BIGINT or reseeding before arithmetic overflow interrupts writes.")
	} else if iw, ok := cfgInt(cfg, "identity_warn_75_count"); ok && iw > 0 {
		add("storage", "MSSQL_IDENTITY_EXHAUSTION", "high", 12,
			"Identity Column Approaching Exhaustion (>= 75%)", fmt.Sprintf("%d user table identity column(s) have consumed >= 75%% of their integer range.", iw),
			"Schedule schema widening to BIGINT before reaching capacity.")
	}
	if n, ok := cfgInt(cfg, "tempdb_allocation_contention_tasks"); ok && n > 0 {
		add("storage", "MSSQL_TEMPDB_ALLOC_CONTENTION", "high", 10,
			"TempDB Allocation Contention (PFS/GAM/SGAM)", fmt.Sprintf("%d waiting task(s) detected on TempDB PFS/GAM/SGAM pages.", n),
			"Ensure multiple equal-sized TempDB data files and evaluate metadata contention mitigations.")
	}
	if v, ok := cfgLower(cfg, "query_store_readonly_mismatch"); ok && v == "true" {
		add("config", "MSSQL_QUERY_STORE_ERROR", "high", 10,
			"Query Store State Mismatch", "Query Store actual_state differs from desired_state (e.g., READ_ONLY or ERROR).",
			"Check Query Store storage limit and readonly_reason.")
	}
	if n, ok := cfgInt(cfg, "query_store_regressions"); ok && n > 0 {
		add("config", "MSSQL_PLAN_REGRESSIONS", "medium", 6,
			"Active Automatic Tuning Plan Regressions", fmt.Sprintf("%d active FORCE_LAST_GOOD_PLAN recommendation(s) detected.", n),
			"Inspect regressed queries in Query Analytics and compare captured execution plans.")
	}

	// --- Security Posture (DBA Dash) ---
	if n, ok := cfgInt(cfg, "sa_enabled"); ok && n > 0 {
		add("security", "MSSQL_SA_ENABLED", "high", 12,
			"Built-in sa Login Enabled", "The built-in sa SQL login is enabled.",
			"Disable sa and use named least-privilege or integrated admin accounts.")
	}
	if n, ok := cfgInt(cfg, "sysadmin_login_count"); ok && n > 3 {
		add("security", "MSSQL_EXCESS_SYSADMINS", "medium", 6,
			"Excess sysadmin Principals", fmt.Sprintf("%d non-service principal(s) hold sysadmin membership.", n),
			"Review sysadmin membership and apply least-privilege roles.")
	}
	if n, ok := cfgInt(cfg, "weak_sql_logins"); ok && n > 0 {
		add("security", "MSSQL_WEAK_LOGIN_POLICY", "medium", 6,
			"SQL Logins Without Password Policy/Expiration", fmt.Sprintf("%d active SQL login(s) have CHECK_POLICY or CHECK_EXPIRATION disabled.", n),
			"Enable password policy enforcement on all human/interactive SQL logins.")
	}
	if n, ok := cfgInt(cfg, "unencrypted_connections"); ok && n > 0 {
		add("security", "MSSQL_UNENCRYPTED_CLIENTS", "high", 10,
			"Unencrypted Client Connections", fmt.Sprintf("%d active non-shared-memory connection(s) are unencrypted.", n),
			"Enforce Force Encryption with a valid TLS certificate on SQL Server.")
	}
	if n, ok := cfgInt(cfg, "expiring_certs_30d"); ok && n > 0 {
		add("security", "MSSQL_CERT_EXPIRING", "high", 12,
			"SQL Server Certificate Expiring (< 30 Days)", fmt.Sprintf("%d user certificate(s) expire within 30 days.", n),
			"Renew expiring TLS/signing certificates before outages occur.")
	}
	if n, ok := cfgInt(cfg, "failed_logins_24h"); ok && n >= 50 {
		add("security", "MSSQL_FAILED_LOGINS_SPIKE", "medium", 6,
			"High Failed Login Volume (24h)", fmt.Sprintf("%d failed login event(s) logged in the last 24 hours.", n),
			"Audit error log Error 18456 entries for brute-force attempts or misconfigured service credentials.")
	}
}

func cfgInt(cfg map[string]string, key string) (int64, bool) {
	raw, ok := cfg[key]
	if !ok || raw == "" {
		return 0, false
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	return v, err == nil
}

func cfgFloat(cfg map[string]string, key string) (float64, bool) {
	raw, ok := cfg[key]
	if !ok || raw == "" {
		return 0, false
	}
	v, err := strconv.ParseFloat(raw, 64)
	return v, err == nil
}

func cfgLower(cfg map[string]string, key string) (string, bool) {
	raw, ok := cfg[key]
	return strings.ToLower(raw), ok
}

// evalPostgresChecks implements Postgres Happiness Hints + pgEdge pg-healthcheck (G01–G15) rules
// plus memory double-buffering, pg_buffercache concentration, sustained-load, and forced-checkpoint checks.
func evalPostgresChecks(cfg map[string]string, hostMemMB float64, add addFindingFunc) {
	// --- Security (G01-009, G11) ---
	if v, ok := cfgLower(cfg, "ssl"); ok && (v == "off" || v == "false") {
		add("security", "PG_SSL_OFF", "critical", 25,
			"PostgreSQL SSL Disabled", "PostgreSQL setting ssl is off.",
			"Enable TLS/SSL on the database server.")
	}
	if v, ok := cfgLower(cfg, "password_encryption"); ok && v == "md5" {
		add("security", "PG_MD5_AUTH", "high", 15,
			"Legacy MD5 Password Hashing", "password_encryption is set to md5.",
			"Migrate to scram-sha-256.")
	}
	if n, ok := cfgInt(cfg, "hba_remote_trust_rules"); ok && n > 0 {
		add("security", "PG_HBA_TRUST_REMOTE", "critical", 25,
			"Remote TRUST Rules in pg_hba.conf (G01-009)", fmt.Sprintf("%d non-loopback trust rule(s) found.", n),
			"Replace trust auth with scram-sha-256 or cert auth on all non-loopback entries.")
	}
	if n, ok := cfgInt(cfg, "hba_md5_rules"); ok && n > 0 {
		add("security", "PG_HBA_MD5_ENTRIES", "medium", 8,
			"MD5 Entries in pg_hba.conf (G11-002)", fmt.Sprintf("%d md5 authentication rule(s) found.", n),
			"Migrate pg_hba.conf entries from md5 to scram-sha-256.")
	}
	if v, ok := cfgLower(cfg, "public_schema_create"); ok && v == "true" {
		add("security", "PG_PUBLIC_SCHEMA_CREATE", "medium", 10,
			"PUBLIC Role Can Create in public Schema (G11-003)", "Role PUBLIC holds CREATE privilege on schema public.",
			"Revoke CREATE on schema public from PUBLIC (default on PG 15+).")
	}
	if n, ok := cfgInt(cfg, "superuser_logins"); ok && n > 2 {
		add("security", "PG_EXCESS_SUPERUSERS", "medium", 6,
			"Multiple Login Superusers (G11-009)", fmt.Sprintf("%d superuser roles can log in.", n),
			"Limit login superusers to break-glass administration accounts.")
	}
	if n, ok := cfgInt(cfg, "unencrypted_remote_clients"); ok && n > 0 {
		add("security", "PG_UNENCRYPTED_CLIENTS", "high", 10,
			"Unencrypted Remote Client Connections (G11-011)", fmt.Sprintf("%d remote session(s) connected without TLS.", n),
			"Enforce hostssl rules in pg_hba.conf.")
	}

	// --- Timeouts & Limits (G04, Happiness Hints) ---
	if n, ok := cfgInt(cfg, "statement_timeout"); ok && n == 0 {
		add("config", "PG_STATEMENT_TIMEOUT_ZERO", "medium", 6,
			"statement_timeout Unbounded (G04-005)", "statement_timeout is set to 0 (no limit).",
			"Set a default statement_timeout in minutes (override per session when needed).")
	}
	if n, ok := cfgInt(cfg, "lock_timeout"); ok && n == 0 {
		add("config", "PG_LOCK_TIMEOUT_ZERO", "medium", 6,
			"lock_timeout Unbounded (G04-010)", "lock_timeout is set to 0 (no limit).",
			"Set lock_timeout in seconds to prevent cascading lock queues.")
	}
	if n, ok := cfgInt(cfg, "idle_in_transaction_session_timeout"); ok && n == 0 {
		add("config", "PG_IDLE_TX_TIMEOUT_ZERO", "medium", 6,
			"idle_in_transaction_session_timeout Unbounded (G04-006)", "idle_in_transaction_session_timeout is 0.",
			"Configure an idle-in-transaction timeout to protect vacuum and locks.")
	}
	if n, ok := cfgInt(cfg, "temp_file_limit"); ok && n < 0 {
		add("config", "PG_TEMP_FILE_LIMIT_UNBOUNDED", "low", 3,
			"temp_file_limit Unbounded", "temp_file_limit is -1 (unlimited temp disk usage).",
			"Set temp_file_limit to cap runaway sort/hash spills.")
	}

	// --- Logging (G04-009, G11-005, Happiness Hints) ---
	if n, ok := cfgInt(cfg, "log_autovacuum_min_duration"); ok && (n < 0 || n > 10000) {
		add("config", "PG_LOG_AUTOVACUUM_HIGH", "low", 3,
			"log_autovacuum_min_duration Too High", fmt.Sprintf("log_autovacuum_min_duration is %d ms (> 10s or disabled).", n),
			"Set log_autovacuum_min_duration <= 10000 (10s) to catch slow vacuums.")
	}
	if v, ok := cfgLower(cfg, "log_lock_waits"); ok && v == "off" {
		add("config", "PG_LOG_LOCK_WAITS_OFF", "low", 3,
			"log_lock_waits Disabled", "Lock waits are not logged.",
			"Enable log_lock_waits = on.")
	}
	if n, ok := cfgInt(cfg, "log_temp_files"); ok && n < 0 {
		add("config", "PG_LOG_TEMP_FILES_OFF", "low", 2,
			"log_temp_files Disabled", "Temporary file spills are not logged.",
			"Set log_temp_files to a KB threshold to observe spills.")
	}
	if v, ok := cfgLower(cfg, "log_connections"); ok && v == "off" {
		add("security", "PG_LOG_CONNECTIONS_OFF", "low", 3,
			"Connection Logging Disabled (G11-005)", "log_connections is off.",
			"Enable log_connections = on (and consider pgaudit) for forensic visibility.")
	}

	// --- Misc Setup & Performance (G03, G07, G13, G14, Happiness Hints) ---
	if v, ok := cfgLower(cfg, "data_checksums"); ok && v == "off" {
		add("storage", "PG_CHECKSUMS_OFF", "high", 12,
			"Data Checksums Disabled (G07-001)", "data_checksums is off; silent page corruption cannot be detected.",
			"Enable checksums on cluster init (initdb --data-checksums) or during maintenance via pg_checksums.")
	}
	if n, ok := cfgInt(cfg, "checksum_failures"); ok && n > 0 {
		add("storage", "PG_CHECKSUM_FAILURES", "critical", 30,
			"Checksum Failures Detected (G07-002)", fmt.Sprintf("%d data checksum failure(s) recorded.", n),
			"Investigate storage integrity immediately and verify backups.")
	}
	if v, ok := cfgLower(cfg, "track_io_timing"); ok && v == "off" {
		add("config", "PG_TRACK_IO_TIMING_OFF", "low", 3,
			"track_io_timing Disabled (G03-017)", "track_io_timing is off.",
			"Enable track_io_timing = on to expose I/O latency in pg_stat_io and EXPLAIN.")
	}
	if v, ok := cfgLower(cfg, "huge_pages"); ok && v == "off" {
		add("config", "PG_HUGE_PAGES_OFF", "info", 1,
			"Huge Pages Disabled (G13-004)", "huge_pages is off.",
			"Consider huge_pages = try/on for large shared_buffers instances.")
	}
	if v, ok := cfgLower(cfg, "shared_preload_libraries"); ok && !strings.Contains(v, "pg_stat_statements") {
		add("config", "PG_PGSS_NOT_PRELOADED", "medium", 8,
			"pg_stat_statements Not Preloaded (G04-007)", "shared_preload_libraries does not include pg_stat_statements.",
			"Add pg_stat_statements to shared_preload_libraries and restart.")
	}
	if n, ok := cfgInt(cfg, "max_connections"); ok && n > 500 {
		add("config", "PG_MAX_CONNECTIONS_HIGH", "medium", 5,
			"High max_connections Setting (G13-007)", fmt.Sprintf("max_connections is %d (> 500).", n),
			"Use a transaction connection pooler (e.g. PgBouncer) and keep server connections in the hundreds.")
	}
	if f, ok := cfgFloat(cfg, "checkpoint_completion_target"); ok && f < 0.8 {
		add("config", "PG_CHECKPOINT_COMPLETION_LOW", "low", 3,
			"Low checkpoint_completion_target (G03-007)", fmt.Sprintf("checkpoint_completion_target is %.2f (< 0.8).", f),
			"Raise checkpoint_completion_target to 0.9 to smooth checkpoint I/O spikes.")
	}
	if v, ok := cfgLower(cfg, "wal_compression"); ok && v == "off" {
		add("storage", "PG_WAL_COMPRESSION_OFF", "info", 1,
			"WAL Compression Disabled (G03-009, G14-007)", "wal_compression is off.",
			"Consider wal_compression = zstd or lz4 to reduce WAL and FPI write volume.")
	}
	if n, ok := cfgInt(cfg, "max_slot_wal_keep_size"); ok && n < 0 {
		add("hadr", "PG_MAX_SLOT_WAL_UNBOUNDED", "medium", 6,
			"max_slot_wal_keep_size Unbounded (G09-010)", "max_slot_wal_keep_size is -1.",
			"Set max_slot_wal_keep_size so a stalled replication slot cannot fill pg_wal.")
	}
	if n, ok := cfgInt(cfg, "db_count"); ok && n > 3 {
		add("config", "PG_MULTI_DB_INSTANCE", "info", 1,
			"Multiple User Databases on Instance", fmt.Sprintf("%d non-template databases present.", n),
			"Prefer a single primary database per instance when practical for cleaner isolation and tuning.")
	}
	if n, ok := cfgInt(cfg, "non_builtin_collation_dbs"); ok && n > 0 {
		add("config", "PG_COLLATION_NOT_BUILTIN", "info", 1,
			"Non-Builtin Database Collation (G10-012)", fmt.Sprintf("%d database(s) do not use C/C.UTF-8/pg_c_utf8.", n),
			"Prefer built-in pg_c_utf8 collation for upgrade safety; apply linguistic collations per column/expression.")
	}

	// --- Connections & Activity (G01, G04, Happiness Hints) ---
	if total, ok1 := cfgInt(cfg, "total_connections"); ok1 {
		if maxC, ok2 := cfgInt(cfg, "max_connections"); ok2 && maxC > 0 {
			pct := 100.0 * float64(total) / float64(maxC)
			if pct >= 85 {
				add("config", "PG_CONN_SATURATION", "critical", 15,
					"Connection Saturation (G01-005)", fmt.Sprintf("Using %d / %d connections (%.1f%%).", total, maxC, pct),
					"Introduce or tune transaction connection pooling immediately.")
			} else if pct >= 70 {
				add("config", "PG_CONN_SATURATION", "medium", 8,
					"Elevated Connection Usage (G01-005)", fmt.Sprintf("Using %d / %d connections (%.1f%%).", total, maxC, pct),
					"Review pool sizing and idle connection lifetimes.")
			}
		}
	}
	if n, ok := cfgInt(cfg, "idle_in_tx_count"); ok && n >= 5 {
		add("config", "PG_IDLE_IN_TX_SESSIONS", "medium", 6,
			"Idle-in-Transaction Sessions (G01-004, G04-002)", fmt.Sprintf("%d idle-in-transaction sessions detected.", n),
			"Investigate application transaction boundaries and set idle_in_transaction_session_timeout.")
	}
	if n, ok := cfgInt(cfg, "long_running_queries"); ok && n > 0 {
		add("config", "PG_LONG_RUNNING_QUERIES", "medium", 6,
			"Long-Running Active Queries (G04-001)", fmt.Sprintf("%d active query(s) running > 5 minutes.", n),
			"Inspect active queries in Activity & ASH and verify statement_timeout.")
	}
	if n, ok := cfgInt(cfg, "interactive_gui_clients"); ok && n > 0 {
		add("maintenance", "PG_INTERACTIVE_DDL_CLIENT", "info", 1,
			"Interactive GUI Client Connected", fmt.Sprintf("%d pgAdmin/DBeaver session(s) active.", n),
			"Manage schema DDL via version-controlled migrations at the app tier rather than GUI tools.")
	}

	// --- Vacuum & Wraparound (G05, Happiness Hints) ---
	if v, ok := cfgLower(cfg, "autovacuum"); ok && (v == "off" || v == "false") {
		add("maintenance", "PG_AUTOVACUUM_OFF", "critical", 30,
			"Autovacuum Disabled", "PostgreSQL autovacuum is disabled.",
			"Enable autovacuum immediately to prevent XID wraparound and bloat.")
	}
	if xid, ok := cfgInt(cfg, "max_table_xid_age"); ok {
		pct := 100.0 * float64(xid) / 2_147_483_647.0
		if pct >= 75 {
			add("maintenance", "PG_XID_WRAPAROUND_RISK", "critical", 25,
				"Critical Table XID Wraparound Risk (G05-002)", fmt.Sprintf("Oldest relfrozenxid age is %d (%.1f%% of wraparound).", xid, pct),
				"Run manual VACUUM FREEZE on offending tables and tune autovacuum.")
		} else if pct >= 50 {
			add("maintenance", "PG_XID_WRAPAROUND_RISK", "high", 12,
				"Elevated Table XID Age (G05-002)", fmt.Sprintf("Oldest relfrozenxid age is %d (%.1f%% of wraparound).", xid, pct),
				"Check autovacuum progress and blocking long transactions.")
		}
	}
	if mxid, ok := cfgInt(cfg, "max_table_mxid_age"); ok && mxid > 500_000_000 {
		add("maintenance", "PG_MXID_WRAPAROUND_RISK", "high", 12,
			"Elevated Multixact ID Age (G05-010)", fmt.Sprintf("Max relminmxid age is %d.", mxid),
			"Schedule targeted VACUUM FREEZE and monitor autovacuum_multixact_freeze_max_age.")
	}
	if n, ok := cfgInt(cfg, "high_dead_tuple_tables"); ok && n > 0 {
		add("maintenance", "PG_DEAD_TUPLES_HIGH", "medium", 6,
			"Tables With High Dead Tuple Ratio (G05-003)", fmt.Sprintf("%d table(s) exceed 20%% dead tuples.", n),
			"Lower per-table autovacuum_vacuum_scale_factor on hot tables.")
	}
	if n, ok := cfgInt(cfg, "never_autovacuumed_tables"); ok && n > 0 {
		add("maintenance", "PG_TABLES_NEVER_VACUUMED", "medium", 5,
			"Modified Tables Never Autovacuumed (G05-009)", fmt.Sprintf("%d table(s) with > 1000 updates/deletes have never been autovacuumed.", n),
			"Verify autovacuum workers, cost delay, and long-running transactions.")
	}

	// --- Indexes, Data Types, Scaling & Upgrades (G06, G10, Happiness Hints) ---
	if n, ok := cfgInt(cfg, "unindexed_foreign_keys"); ok && n > 0 {
		add("indexing", "PG_UNINDEXED_FOREIGN_KEYS", "medium", 6,
			"Unindexed Foreign Keys (G06-008)", fmt.Sprintf("%d foreign key(s) lack a supporting index.", n),
			"Add indexes on FK columns to speed joins and parent DELETE/UPDATE checks.")
	}
	if n, ok := cfgInt(cfg, "invalid_indexes"); ok && n > 0 {
		add("indexing", "PG_INVALID_INDEXES", "high", 10,
			"Invalid Indexes Present (G06-003)", fmt.Sprintf("%d invalid index(es) exist (likely failed concurrent build).", n),
			"Rebuild or drop invalid indexes cleanly.")
	}
	if n, ok := cfgInt(cfg, "duplicate_indexes"); ok && n > 0 {
		add("indexing", "PG_DUPLICATE_INDEXES", "medium", 5,
			"Duplicate Indexes Detected (G06-002)", fmt.Sprintf("%d duplicate index group(s) found.", n),
			"Review and drop redundant indexes to save storage and write overhead.")
	}
	if n, ok := cfgInt(cfg, "missing_primary_keys"); ok && n > 0 {
		add("indexing", "PG_MISSING_PRIMARY_KEYS", "low", 3,
			"Tables Without Primary Keys (G06-005)", fmt.Sprintf("%d user table(s) have no primary key.", n),
			"Add primary keys (prefer bigint) for replication and safe updates.")
	}
	if n, ok := cfgInt(cfg, "tables_excess_indexes"); ok && n > 0 {
		add("indexing", "PG_EXCESS_INDEXES_PER_TABLE", "low", 3,
			"Tables With >= 10 Indexes", fmt.Sprintf("%d table(s) have double-digit index counts.", n),
			"Consolidate overlapping indexes to reduce write amplification.")
	}
	if jsonC, _ := cfgInt(cfg, "json_columns"); jsonC > 0 {
		add("config", "PG_DISCOURAGED_DATA_TYPES", "info", 1,
			"Discouraged json Columns Found", fmt.Sprintf("%d column(s) use json instead of jsonb.", jsonC),
			"Prefer jsonb over json for indexing, storage efficiency, and query performance.")
	}
	if loC, _ := cfgInt(cfg, "large_objects"); loC > 0 {
		add("storage", "PG_LARGE_OBJECTS_PRESENT", "info", 1,
			"PostgreSQL Large Objects Present (G10-005)", fmt.Sprintf("%d large object(s) stored in pg_largeobject.", loC),
			"Consider text/bytea or external object storage; audit for orphan large objects.")
	}
	if oidC, _ := cfgInt(cfg, "oid_columns"); oidC > 0 {
		add("config", "PG_OID_COLUMNS_USED", "low", 3,
			"User oid Columns Found (G10-008)", fmt.Sprintf("%d user column(s) use oid type.", oidC),
			"Verify upgrade compatibility and prefer bigint identifiers.")
	}
	if unlogged, _ := cfgInt(cfg, "unlogged_tables"); unlogged > 0 {
		add("storage", "PG_UNLOGGED_TABLES", "info", 1,
			"UNLOGGED Tables Present (G14-011)", fmt.Sprintf("%d UNLOGGED table(s) exist.", unlogged),
			"Confirm these tables hold purely ephemeral data (truncated on crash/failover).")
	}
	if tbls, _ := cfgInt(cfg, "user_table_count"); tbls > 10000 {
		add("storage", "PG_SCALING_LIMITS", "low", 3,
			"High Table Count", fmt.Sprintf("%d user tables present (> 10,000).", tbls),
			"Watch catalog bloat and consider sharding across instances.")
	}
	if relGB, ok := cfgFloat(cfg, "max_relation_gb"); ok && relGB >= 1000 {
		add("storage", "PG_RELATION_TB_SCALE", "medium", 5,
			"Multi-TB Relation Detected", fmt.Sprintf("Largest relation is %.1f GB (>= 1 TB).", relGB),
			"Carefully partition or shard large relations to keep vacuum and maintenance predictable.")
	}
	if ext, ok := cfgInt(cfg, "outdated_extensions"); ok && ext > 0 {
		add("maintenance", "PG_OUTDATED_EXTENSIONS", "low", 3,
			"Outdated Extensions Installed", fmt.Sprintf("%d extension(s) have a newer default version available.", ext),
			"Remember to upgrade extensions after minor/major upgrades.")
	}

	// --- WAL, Archiver, Checkpoints & Replication (G02, G03, G09, G14, G15, Happiness Hints) ---
	if failAge, ok := cfgInt(cfg, "archiver_last_failed_age_sec"); ok && failAge >= 0 {
		if failAge < 3600 {
			add("backups", "PG_ARCHIVER_FAILED_RECENT", "critical", 20,
				"Recent WAL Archive Failure (G14-010)", fmt.Sprintf("WAL archiving failed %ds ago (< 1h).", failAge),
				"Inspect archive_command / pgBackRest logs immediately.")
		} else if failAge < 86400 {
			add("backups", "PG_ARCHIVER_FAILED_RECENT", "high", 10,
				"WAL Archive Failure in Last 24h (G14-010)", fmt.Sprintf("WAL archiving last failed %ds ago (< 24h).", failAge),
				"Confirm archiving has caught up cleanly.")
		}
	}
	if n, ok := cfgInt(cfg, "inactive_repl_slots"); ok && n > 0 {
		add("hadr", "PG_INACTIVE_REPL_SLOTS", "critical", 15,
			"Inactive Replication Slots (G09-001, G15-002)", fmt.Sprintf("%d inactive replication slot(s) found.", n),
			"Reconnect standbys/consumers or drop abandoned slots before pg_wal fills.")
	}
	if n, ok := cfgInt(cfg, "invalidated_repl_slots"); ok && n > 0 {
		add("hadr", "PG_INVALIDATED_REPL_SLOTS", "critical", 20,
			"Invalidated Replication Slots (G09-009)", fmt.Sprintf("%d slot(s) report wal_status='lost'.", n),
			"Re-seed affected replicas immediately.")
	}
	if mb, ok := cfgInt(cfg, "max_slot_retained_wal_mb"); ok && mb >= 10240 {
		add("hadr", "PG_SLOT_RETAINED_WAL_HIGH", "high", 10,
			"Excessive WAL Retained by Slot (G09-002)", fmt.Sprintf("Largest slot retains %d MB of WAL.", mb),
			"Investigate lagging subscribers/standbys and verify max_slot_wal_keep_size.")
	}
	if n, ok := cfgInt(cfg, "async_physical_standbys"); ok && n > 0 {
		add("hadr", "PG_ASYNC_PHYSICAL_REPL", "low", 3,
			"Asynchronous Physical Replication", fmt.Sprintf("%d async physical standby(s) detected.", n),
			"Use synchronous physical replication when HA requires zero data loss (RPO=0).")
	}
	if inRec, ok := cfgLower(cfg, "in_recovery"); ok && inRec == "true" {
		if recv, ok2 := cfgInt(cfg, "wal_receiver_count"); ok2 && recv == 0 {
			add("hadr", "PG_WAL_RECEIVER_DOWN", "critical", 20,
				"Standby WAL Receiver Missing (G15-001)", "Node is in recovery with no active WAL receiver process.",
				"Check primary connectivity, credentials, and replication slot state.")
		} else if lag, ok3 := cfgInt(cfg, "wal_receiver_lag_sec"); ok3 && lag > 300 {
			add("hadr", "PG_WAL_RECEIVER_DOWN", "high", 10,
				"Standby WAL Receiver Stale (G15-001)", fmt.Sprintf("No message received from primary for %ds (> 5m).", lag),
				"Verify network stability and primary availability.")
		}
		if conf, ok4 := cfgInt(cfg, "standby_conflicts_sum"); ok4 && conf > 0 {
			add("hadr", "PG_STANDBY_CONFLICTS", "low", 3,
				"Standby Query Conflicts Observed (G15-003)", fmt.Sprintf("%d cumulative standby conflicts recorded.", conf),
				"Consider hot_standby_feedback=on for snapshot conflicts or shorter standby queries.")
		}
	}
	if pct, ok := cfgFloat(cfg, "checkpoints_requested_delta_pct"); ok && pct > 20 {
		sev := "medium"
		impact := 6.0
		if pct > 50 {
			sev = "high"
			impact = 10.0
		}
		add("storage", "PG_REQUESTED_CHECKPOINTS_HIGH", sev, impact,
			"High Forced Checkpoint Ratio (G03-008, G14-012)", fmt.Sprintf("%.1f%% of recent checkpoints were WAL-forced.", pct),
			"Increase max_wal_size (e.g. 10–20 GB for OLTP) so checkpoints stay timed.")
	} else if pct, ok := cfgFloat(cfg, "checkpoints_requested_pct"); ok && pct > 50 {
		add("storage", "PG_REQUESTED_CHECKPOINTS_HIGH", "medium", 6,
			"High Requested Checkpoint Ratio (G03-008, G14-012)", fmt.Sprintf("%.1f%% of checkpoints were forced/requested.", pct),
			"Increase max_wal_size to reduce forced checkpoint frequency.")
	}
	if syncMs, ok := cfgFloat(cfg, "checkpoint_avg_sync_ms"); ok && syncMs > 5000 {
		add("storage", "PG_CHECKPOINT_SYNC_TIME_HIGH", "high", 10,
			"Elevated Checkpoint Sync Time (G13-001)", fmt.Sprintf("Average checkpoint sync time is %.0f ms (> 5s).", syncMs),
			"Storage subsystem is saturated during checkpoint flushes; inspect disk IOPS and checkpoint_completion_target.")
	}
	if v, ok := cfgLower(cfg, "log_checkpoints"); ok && v == "off" {
		add("config", "PG_LOG_CHECKPOINTS_OFF", "low", 3,
			"log_checkpoints Disabled", "log_checkpoints is off; forced checkpoint warnings are hidden.",
			"Enable log_checkpoints = on to capture checkpoint write/sync durations and 'starting: wal' spikes.")
	}
	if maxWALMB, ok := cfgFloat(cfg, "max_wal_size"); ok && maxWALMB <= 1024 {
		ckPct, hasDelta := cfgFloat(cfg, "checkpoints_requested_delta_pct")
		if !hasDelta {
			ckPct, _ = cfgFloat(cfg, "checkpoints_requested_pct")
		}
		if ckPct > 10 {
			add("storage", "PG_MAX_WAL_SIZE_SMALL", "medium", 6,
				"max_wal_size Too Small for Write Load", fmt.Sprintf("max_wal_size is %.0f MB with %.1f%% forced checkpoints.", maxWALMB, ckPct),
				"Raise max_wal_size toward 10–20 GB (balancing crash-recovery time and WAL volume headroom).")
		}
	}

	// --- Memory Layers, Double Buffering & pg_buffercache Concentration ---
	// Standard pg_settings base units: shared_buffers & effective_cache_size = 8kB blocks; work_mem = kB.
	if sbBlocks, ok := cfgFloat(cfg, "shared_buffers"); ok {
		sbMB := sbBlocks * 8.0 / 1024.0
		if sbMB > 128*1024 {
			add("config", "PG_SHARED_BUFFERS_CEILING", "info", 2,
				"shared_buffers Exceeds 128 GB Ceiling", fmt.Sprintf("shared_buffers is %.0f GB (> 128 GB).", sbMB/1024.0),
				"Benchmark carefully: buffer-mapping overhead can erode gains above 128–256 GB; let OS page cache handle headroom.")
		}
		if hostMemMB > 0 {
			ratio := sbMB / hostMemMB
			if ratio > 0.40 {
				add("config", "PG_SHARED_BUFFERS_DOUBLE_BUFFER", "high", 10,
					"shared_buffers Risks Double Buffering", fmt.Sprintf("shared_buffers is %.1f%% of host RAM (%.0f / %.0f MB).", ratio*100, sbMB, hostMemMB),
					"Follow the 25% rule to leave OS page cache headroom for writes, checkpoints, and WAL.")
			} else if hostMemMB >= 4096 && ratio < 0.10 {
				add("config", "PG_SHARED_BUFFERS_DOUBLE_BUFFER", "info", 2,
					"shared_buffers Below 25% Guideline", fmt.Sprintf("shared_buffers is %.1f%% of host RAM.", ratio*100),
					"Consider sizing shared_buffers near 25% of host RAM (up to 128 GB).")
			}
		}
		if ecsBlocks, ok2 := cfgFloat(cfg, "effective_cache_size"); ok2 {
			ecsMB := ecsBlocks * 8.0 / 1024.0
			if ecsMB < sbMB {
				add("config", "PG_EFFECTIVE_CACHE_SIZE_MISCONFIG", "medium", 5,
					"effective_cache_size Smaller Than shared_buffers", fmt.Sprintf("effective_cache_size (%.0f MB) < shared_buffers (%.0f MB).", ecsMB, sbMB),
					"Set effective_cache_size to 50–75% of total RAM (shared_buffers + OS page cache).")
			} else if hostMemMB > 0 && (ecsMB/hostMemMB < 0.50 || ecsMB/hostMemMB > 0.80) {
				add("config", "PG_EFFECTIVE_CACHE_SIZE_MISCONFIG", "info", 2,
					"effective_cache_size Outside 50–75% of RAM (G03-006)", fmt.Sprintf("effective_cache_size is %.1f%% of host RAM.", 100.0*ecsMB/hostMemMB),
					"Tune effective_cache_size to 50–75% of host RAM so the planner prices index scans accurately.")
			}
		}
	}
	if wmKB, ok := cfgFloat(cfg, "work_mem"); ok {
		wmMB := wmKB / 1024.0
		if maxC, ok2 := cfgFloat(cfg, "max_connections"); ok2 && maxC > 0 {
			worstMB := wmMB * maxC * 2.0
			if hostMemMB > 0 && worstMB > hostMemMB {
				add("config", "PG_WORK_MEM_RISK", "medium", 6,
					"work_mem * max_connections Exceeds RAM (G03-004)", fmt.Sprintf("Potential sort/hash memory %.0f MB exceeds host RAM %.0f MB.", worstMB, hostMemMB),
					"Start near RAM / (max_connections * 2) and adjust with pooling or per-session overrides.")
			}
		}
	}
	if objPct, ok := cfgFloat(cfg, "max_buffercache_obj_pct"); ok && objPct > 30 {
		add("storage", "PG_BUFFERCACHE_OBJECT_CROWDING", "medium", 6,
			"Single Object Crowding shared_buffers", fmt.Sprintf("One relation/index holds %.1f%% of shared_buffers (> 30%%).", objPct),
			"Partition the hot relation or tighten query indexes instead of blindly raising shared_buffers.")
	}
	if idxPct, ok := cfgFloat(cfg, "buffercache_index_share_pct"); ok && idxPct > 60 {
		add("indexing", "PG_BUFFERCACHE_INDEX_DOMINATED", "info", 2,
			"Index Pages Dominate shared_buffers", fmt.Sprintf("Indexes occupy %.1f%% of user pages in shared_buffers.", idxPct),
			"Check for unused or bloated indexes displacing table data.")
	}
	if hitPct, ok := cfgFloat(cfg, "cache_hit_ratio_pct"); ok && hitPct < 95 {
		add("storage", "PG_CACHE_HIT_RATIO_LOW", "medium", 6,
			"Low Cache Hit Ratio (G03-016)", fmt.Sprintf("Database cache hit ratio is %.2f%% (< 95%%).", hitPct),
			"Investigate whether the hot working set has outgrown shared_buffers + OS page cache.")
	}
	if avActive, ok := cfgInt(cfg, "autovacuum_workers_active"); ok {
		avMax, okMax := cfgInt(cfg, "autovacuum_max_workers")
		avWrap, _ := cfgInt(cfg, "autovacuum_wraparound_active")
		if avWrap > 0 {
			add("maintenance", "PG_AUTOVACUUM_WORKERS_SATURATED", "high", 12,
				"Autovacuum Running Wraparound Prevention", fmt.Sprintf("%d active wraparound-prevention autovacuum worker(s).", avWrap),
				"Verify long-running transactions are not blocking freezing and check I/O headroom.")
		} else if okMax && avMax > 0 && avActive >= avMax {
			add("maintenance", "PG_AUTOVACUUM_WORKERS_SATURATED", "medium", 6,
				"All Autovacuum Workers Busy", fmt.Sprintf("%d / %d autovacuum workers currently active.", avActive, avMax),
				"Autovacuum may be falling behind sustained write load; monitor dead tuples and worker limits.")
		}
	}
	if idxRatio, ok := cfgFloat(cfg, "max_index_to_table_ratio"); ok && idxRatio > 2.0 {
		add("indexing", "PG_INDEX_TO_TABLE_RATIO_HIGH", "medium", 5,
			"High Index-to-Table Size Ratio (G06-009)", fmt.Sprintf("A table >= 100 MB has index size %.2fx its heap size.", idxRatio),
			"Audit for fragmented, bloated, duplicate, or unused indexes.")
	}
	if dealloc, ok := cfgInt(cfg, "pgss_dealloc_count"); ok && dealloc > 0 {
		add("config", "PG_PGSS_DEALLOC_HIGH", "low", 2,
			"pg_stat_statements Deallocations Occurred", fmt.Sprintf("%d pg_stat_statements evictions recorded.", dealloc),
			"Increase pg_stat_statements.max or schedule periodic pg_stat_statements_reset().")
	}
}

func ScoreFindings(findings []storage.HealthCheck, evaluatedAt int64) HealthScore {
	scores := make(map[string]float64, len(healthCategories))
	for _, c := range healthCategories {
		scores[c] = 100
	}
	totalImpact := 0.0
	for _, f := range findings {
		totalImpact += f.ScoreImpact
		if _, ok := scores[f.Category]; ok {
			scores[f.Category] -= f.ScoreImpact
			if scores[f.Category] < 0 {
				scores[f.Category] = 0
			}
		}
	}
	overall := 100 - totalImpact
	if overall < 0 {
		overall = 0
	}
	return HealthScore{
		OverallScore:   overall,
		CategoryScores: scores,
		EvaluatedAtMs:  evaluatedAt,
		Findings:       findings,
	}
}
