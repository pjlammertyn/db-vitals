package collectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"db-vitals/server/internal/config"
	"db-vitals/server/internal/security"
	"db-vitals/server/internal/storage"
)

// PostgresDriver implements strictly read-only PostgreSQL collection (PG 12–17+).
type PostgresDriver struct {
	target        storage.Target
	store         *storage.Store
	deltas        *DeltaTracker
	hostAllowlist []string
}

func NewPostgresDriver(target storage.Target, store *storage.Store) *PostgresDriver {
	return &PostgresDriver{target: target, store: store, deltas: NewDeltaTracker()}
}

func (p *PostgresDriver) connect(ctx context.Context, timeoutMs int) (*pgx.Conn, error) {
	dsn, err := config.ResolveSecretWithPrefix(p.target.DSNEnvVar, security.EnvPrefixTargetDSN)
	if err != nil || dsn == "" {
		return nil, fmt.Errorf("target DSN env var %q is unset, invalid, or unreadable", p.target.DSNEnvVar)
	}
	if timeoutMs <= 0 {
		timeoutMs = 5000
	}
	dsn, err = enforcePGReadOnlyDSN(dsn, p.target.TLSMode)
	if err != nil {
		return nil, err
	}
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return nil, err
	}
	guardSQL := fmt.Sprintf(sqlPGSessionGuard, timeoutMs)
	if _, err := conn.Exec(ctx, guardSQL); err != nil {
		_ = conn.Close(ctx)
		return nil, err
	}
	return conn, nil
}

func enforcePGReadOnlyDSN(dsn, tlsMode string) (string, error) {
	if strings.TrimSpace(dsn) == "" {
		return "", errors.New("empty PostgreSQL DSN")
	}
	sslMode := "verify-full"
	switch tlsMode {
	case "verify-ca":
		sslMode = "verify-ca"
	case "require", "trust-cert-unsafe":
		sslMode = "require"
	}
	lower := strings.ToLower(strings.TrimSpace(dsn))
	if strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil {
			return "", fmt.Errorf("invalid PostgreSQL DSN URL: %w", err)
		}
		q := u.Query()
		for k := range q {
			kl := strings.ToLower(k)
			if kl == "sslmode" || kl == "default_transaction_read_only" || kl == "application_name" {
				q.Del(k)
			}
		}
		q.Set("sslmode", sslMode)
		q.Set("default_transaction_read_only", "on")
		q.Set("application_name", CollectorAppName)
		u.RawQuery = q.Encode()
		return u.String(), nil
	}
	// Keyword/value DSN: validate parseability and strip conflicting keys before appending enforced values.
	if _, err := pgx.ParseConfig(dsn); err != nil {
		return "", fmt.Errorf("invalid PostgreSQL keyword DSN: %w", err)
	}
	cleaned := stripPGKeywordPairs(dsn, map[string]bool{
		"sslmode":                       true,
		"default_transaction_read_only": true,
		"application_name":              true,
	})
	enforced := strings.TrimSpace(cleaned) + " default_transaction_read_only=on sslmode=" + sslMode + " application_name=" + CollectorAppName
	if _, err := pgx.ParseConfig(enforced); err != nil {
		return "", fmt.Errorf("failed to enforce PostgreSQL read-only/TLS settings: %w", err)
	}
	return enforced, nil
}

func stripPGKeywordPairs(dsn string, drop map[string]bool) string {
	var parts []string
	i := 0
	n := len(dsn)
	for i < n {
		for i < n && (dsn[i] == ' ' || dsn[i] == '\t' || dsn[i] == '\r' || dsn[i] == '\n') {
			i++
		}
		if i >= n {
			break
		}
		keyStart := i
		for i < n && dsn[i] != '=' && dsn[i] != ' ' && dsn[i] != '\t' {
			i++
		}
		key := strings.ToLower(dsn[keyStart:i])
		for i < n && (dsn[i] == ' ' || dsn[i] == '\t') {
			i++
		}
		if i < n && dsn[i] == '=' {
			i++
			for i < n && (dsn[i] == ' ' || dsn[i] == '\t') {
				i++
			}
			if i < n && dsn[i] == '\'' {
				i++
				for i < n {
					if dsn[i] == '\\' && i+1 < n {
						i += 2
						continue
					}
					if dsn[i] == '\'' {
						i++
						break
					}
					i++
				}
			} else {
				for i < n && dsn[i] != ' ' && dsn[i] != '\t' && dsn[i] != '\r' && dsn[i] != '\n' {
					i++
				}
			}
		}
		if !drop[key] {
			parts = append(parts, strings.TrimSpace(dsn[keyStart:i]))
		}
	}
	return strings.Join(parts, " ")
}

func (p *PostgresDriver) TestConnection(ctx context.Context) TestResult {
	start := time.Now()
	res := TestResult{Engine: "postgres", Platform: p.target.Platform, TLSMode: p.target.TLSMode}
	conn, err := p.connect(ctx, 5000)
	if err != nil {
		res.Error = security.ScrubLogString(err.Error())
		return res
	}
	defer func() { _ = conn.Close(ctx) }()

	var ver string
	if err := conn.QueryRow(ctx, sqlPGTestVersion).Scan(&ver); err != nil {
		res.Error = security.ScrubLogString(err.Error())
		return res
	}
	res.OK = true
	res.Version = ver
	res.Platform = p.detectPlatformConn(ctx, conn)
	res.LatencyMs = elapsedMs(start)
	if p.target.TLSMode == "trust-cert-unsafe" {
		res.Warnings = append(res.Warnings, "tls_mode=trust-cert-unsafe disables strict TLS hostname verification")
	}
	return res
}

func (p *PostgresDriver) detectPlatformConn(ctx context.Context, conn *pgx.Conn) string {
	var hasRDS, hasCloudSQL, hasAzure int
	_ = conn.QueryRow(ctx, sqlPGDetectRole, "rdsadmin").Scan(&hasRDS)
	if hasRDS > 0 {
		return "aws_rds"
	}
	_ = conn.QueryRow(ctx, sqlPGDetectRole, "cloudsqladmin").Scan(&hasCloudSQL)
	if hasCloudSQL > 0 {
		return "gcp_cloudsql"
	}
	_ = conn.QueryRow(ctx, sqlPGDetectRole, "azure_pg_admin").Scan(&hasAzure)
	if hasAzure > 0 {
		return "other"
	}
	return "onprem"
}

func (p *PostgresDriver) DetectPlatform(ctx context.Context) string {
	conn, err := p.connect(ctx, 5000)
	if err != nil {
		return p.target.Platform
	}
	defer func() { _ = conn.Close(ctx) }()
	return p.detectPlatformConn(ctx, conn)
}

func (p *PostgresDriver) RunCollector(ctx context.Context, name string, redact bool) (CollectorResult, error) {
	if name == "host_telemetry" {
		row, err := CollectHostTelemetry(ctx, p.target, p.hostAllowlist)
		if err != nil {
			return CollectorResult{}, err
		}
		if row == nil {
			return CollectorResult{SkippedReason: "host_telemetry_disabled"}, nil
		}
		_ = storage.AppendStream(p.store.Parquet, p.target.ID, "host_telemetry", []storage.HostTelemetryRow{*row}, func(r storage.HostTelemetryRow) int64 { return r.TsMs })
		return CollectorResult{RowsCollected: 1, Payload: row}, nil
	}
	if reason := PlatformSkipReason("postgres", p.target.Platform, name); reason != "" {
		return CollectorResult{SkippedReason: reason}, nil
	}
	spec, _ := SpecByName(name)
	conn, err := p.connect(ctx, spec.TimeoutMs)
	if err != nil {
		return CollectorResult{}, err
	}
	defer func() { _ = conn.Close(ctx) }()

	now := time.Now().UnixMilli()
	switch name {
	case "ash_sampler":
		return p.collectASH(ctx, conn, now, redact)
	case "overview_snapshot":
		return p.collectOverview(ctx, conn, now)
	case "wait_stats":
		return p.collectWaitStats(ctx, conn, now)
	case "perfmon_stats":
		return p.collectPerfmon(ctx, conn, now)
	case "session_stats":
		return p.collectSessionStats(ctx, conn)
	case "file_io_stats":
		return p.collectFileIO(ctx, conn, now)
	case "memory_clerks":
		return p.collectMemoryClerks(ctx, conn, now)
	case "tempdb_stats":
		return p.collectTempDB(ctx, conn, now)
	case "query_stats":
		return p.collectQueryStats(ctx, conn, now, redact)
	case "database_space":
		return p.collectDatabaseSpace(ctx, conn, now)
	case "table_growth":
		return p.collectTableGrowth(ctx, conn, now)
	case "schema_objects":
		return p.collectSchemaObjects(ctx, conn)
	case "index_usage_history":
		return p.collectIndexUsageHistory(ctx, conn, now)
	case "hadr_status":
		return p.collectHADR(ctx, conn, now)
	case "server_config":
		return p.collectSettings(ctx, conn)
	case "database_config":
		return p.collectDatabaseAudit(ctx, conn)
	case "server_properties":
		return p.collectServerProperties(ctx, conn)
	case "missing_indexes":
		return p.collectMissingIndexes(ctx, conn)
	case "unused_duplicate_indexes":
		return p.collectUnusedAndDuplicateIndexes(ctx, conn)
	default:
		return CollectorResult{RowsCollected: 0}, nil
	}
}

func (p *PostgresDriver) collectASH(ctx context.Context, conn *pgx.Conn, now int64, redact bool) (CollectorResult, error) {
	rows, err := conn.Query(ctx, sqlPGASHSampler)
	if err != nil {
		return CollectorResult{}, err
	}
	defer rows.Close()
	var samples []storage.AshSample
	for rows.Next() {
		var pid, block int32
		var waitType, waitEv, dbName, user, app, host, q string
		var dur int64
		if err := rows.Scan(&pid, &block, &waitType, &waitEv, &dbName, &user, &app, &host, &dur, &q); err != nil {
			continue
		}
		sqlHash := security.NormalizeAndHashSQL(q)
		if q != "" {
			stored := q
			if redact {
				stored = security.RedactSQL(q)
			}
			_ = p.store.UpsertSQLText(ctx, p.target.ID, sqlHash, stored, dbName)
		}
		samples = append(samples, storage.AshSample{
			TsMs: now, SessionID: pid, BlockingPID: block, SQLHash: sqlHash,
			WaitCategory: ClassifyWait(waitType), WaitEvent: waitEv, DatabaseName: dbName,
			LoginName: user, AppName: app, HostName: host, DurationMs: dur,
		})
	}
	p.store.Parquet.AddASHSamples(p.target.ID, samples)
	return CollectorResult{RowsCollected: len(samples)}, rows.Err()
}

func (p *PostgresDriver) collectOverview(ctx context.Context, conn *pgx.Conn, now int64) (CollectorResult, error) {
	snap := storage.Snapshot{TargetID: p.target.ID, TsMs: now, PayloadJSON: "{}"}
	var selfActive, totalConns, selfConns int
	_ = conn.QueryRow(ctx, sqlPGOverviewActivity).Scan(&snap.ActiveSessions, &snap.BlockedCount, &snap.MaxBlockSec, &selfActive, &totalConns, &selfConns)

	var xacts, blksRead int64
	var hitRatio, tempMB, blkReadTimeMs, blkWriteTimeMs float64
	_ = conn.QueryRow(ctx, sqlPGOverviewDatabase).Scan(&xacts, &hitRatio, &tempMB, &blksRead, &blkReadTimeMs, &blkWriteTimeMs)
	hitClamped := clampPct(hitRatio)
	snap.BufferHitRatio = &hitClamped
	snap.TempDBUsedMB = &tempMB
	if d, dt, ok := p.deltas.Delta("pg:xacts", xacts, now); ok && dt > 0 {
		snap.BatchReqSec = float64(d) / dt
	}

	payload := map[string]any{
		"self_active_sessions": selfActive,
		"total_connections":    totalConns,
		"self_connections":     selfConns,
	}
	dBlksRead, dtRead, okBlks := p.deltas.Delta("pg:blks_read", blksRead, now)
	dReadUs, _, okReadTime := p.deltas.Delta("pg:blk_read_ms", int64(blkReadTimeMs*1000), now)
	_, _, _ = p.deltas.Delta("pg:blk_write_ms", int64(blkWriteTimeMs*1000), now)
	if okBlks && dtRead > 0 {
		payload["read_iops"] = float64(dBlksRead) / dtRead
		payload["read_mb_s"] = float64(dBlksRead*8192) / (1024 * 1024 * dtRead)
		if okReadTime && dBlksRead > 0 && dReadUs >= 0 {
			snap.IOReadStallMs = (float64(dReadUs) / 1000.0) / float64(dBlksRead)
		}
	}
	if b, err := json.Marshal(payload); err == nil {
		snap.PayloadJSON = string(b)
	}
	if _, err := p.store.InsertSnapshot(ctx, snap); err != nil {
		return CollectorResult{}, err
	}
	return CollectorResult{RowsCollected: 1, Snapshot: &snap}, nil
}

func (p *PostgresDriver) collectWaitStats(ctx context.Context, conn *pgx.Conn, now int64) (CollectorResult, error) {
	rows, err := conn.Query(ctx, sqlPGWaitStats)
	if err != nil {
		return CollectorResult{}, err
	}
	defer rows.Close()
	var out []storage.WaitStatRow
	for rows.Next() {
		var wt, we string
		var cnt int64
		if err := rows.Scan(&wt, &we, &cnt); err != nil {
			continue
		}
		out = append(out, storage.WaitStatRow{
			TsMs: now, WaitType: we, WaitCategory: ClassifyWait(wt), IsPoison: IsPoisonWait(we),
			WaitingTasksDelta: cnt, WaitTimeMsDelta: cnt * 1000,
		})
	}
	_ = storage.AppendStream(p.store.Parquet, p.target.ID, "wait_stats", out, func(r storage.WaitStatRow) int64 { return r.TsMs })
	return CollectorResult{RowsCollected: len(out)}, rows.Err()
}

func (p *PostgresDriver) collectTempDB(ctx context.Context, conn *pgx.Conn, now int64) (CollectorResult, error) {
	var tempMB float64
	if err := conn.QueryRow(ctx, sqlPGTempDBStats).Scan(&tempMB); err != nil {
		return CollectorResult{}, err
	}
	row := storage.TempDBStatRow{TsMs: now, InternalObjectsMB: tempMB}
	_ = storage.AppendStream(p.store.Parquet, p.target.ID, "tempdb_stats", []storage.TempDBStatRow{row}, func(r storage.TempDBStatRow) int64 { return r.TsMs })
	return CollectorResult{RowsCollected: 1}, nil
}

func (p *PostgresDriver) collectQueryStats(ctx context.Context, conn *pgx.Conn, now int64, redact bool) (CollectorResult, error) {
	rows, err := conn.Query(ctx, sqlPGQueryStats)
	if err != nil {
		return CollectorResult{}, nil // pg_stat_statements extension is optional.
	}
	defer rows.Close()
	var out []storage.QueryStatRow
	for rows.Next() {
		var dbName, q string
		var r storage.QueryStatRow
		r.TsMs = now
		r.Source = "pg_stat_statements"
		if err := rows.Scan(&dbName, &q, &r.ExecCountDelta, &r.TotalDurationMs, &r.TotalLogicalReads, &r.TotalPhysicalReads, &r.TotalWrites, &r.TotalSpills); err != nil {
			continue
		}
		r.DatabaseName = dbName
		r.SQLHash = security.NormalizeAndHashSQL(q)
		stored := q
		if redact {
			stored = security.RedactSQL(q)
		}
		_ = p.store.UpsertSQLText(ctx, p.target.ID, r.SQLHash, stored, dbName)
		out = append(out, r)
	}
	if len(out) > 0 {
		_ = storage.AppendStream(p.store.Parquet, p.target.ID, "query_stats", out, func(r storage.QueryStatRow) int64 { return r.TsMs })
	}
	return CollectorResult{RowsCollected: len(out)}, rows.Err()
}

func (p *PostgresDriver) collectDatabaseSpace(ctx context.Context, conn *pgx.Conn, now int64) (CollectorResult, error) {
	rows, err := conn.Query(ctx, sqlPGDatabaseSpace)
	if err != nil {
		return CollectorResult{}, err
	}
	defer rows.Close()
	var out []storage.DatabaseSpaceRow
	for rows.Next() {
		var r storage.DatabaseSpaceRow
		r.TsMs = now
		r.StateDesc = "ONLINE"
		if err := rows.Scan(&r.DatabaseName, &r.DataSizeMB, &r.AutovacuumAge); err != nil {
			continue
		}
		out = append(out, r)
	}
	_ = storage.AppendStream(p.store.Parquet, p.target.ID, "database_space", out, func(r storage.DatabaseSpaceRow) int64 { return r.TsMs })
	return CollectorResult{RowsCollected: len(out)}, rows.Err()
}

func (p *PostgresDriver) collectPerfmon(ctx context.Context, conn *pgx.Conn, now int64) (CollectorResult, error) {
	var out []storage.PerfmonCounterRow
	addCounter := func(obj, name string, val int64) {
		d, dt, ok := p.deltas.Delta("pg_pm:"+obj+":"+name, val, now)
		dps := 0.0
		if ok && dt > 0 {
			dps = float64(d) / dt
		}
		out = append(out, storage.PerfmonCounterRow{TsMs: now, ObjectName: obj, CounterName: name, CntrValue: val, DeltaPerSec: dps})
	}

	var tupFetch, tupRet, deadlocks, tempFiles, tempBytes, blksHit, blksRead, conflicts, checksumFails int64
	if err := conn.QueryRow(ctx, sqlPGPerfmonDatabase).Scan(&tupFetch, &tupRet, &deadlocks, &tempFiles, &tempBytes, &blksHit, &blksRead, &conflicts, &checksumFails); err != nil {
		return CollectorResult{}, err
	}
	addCounter("pg_stat_database", "tup_fetched", tupFetch)
	addCounter("pg_stat_database", "tup_returned", tupRet)
	addCounter("pg_stat_database", "deadlocks", deadlocks)
	addCounter("pg_stat_database", "temp_files", tempFiles)
	addCounter("pg_stat_database", "temp_bytes", tempBytes)
	addCounter("pg_stat_database", "conflicts", conflicts)
	addCounter("pg_stat_database", "checksum_failures", checksumFails)

	hitRatio := 100.0
	if blksHit+blksRead > 0 {
		hitRatio = 100.0 * float64(blksHit) / float64(blksHit+blksRead)
	}
	auditItems := []storage.ConfigSnapshot{
		{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "checksum_failures", ConfigValue: fmt.Sprintf("%d", checksumFails)},
		{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "temp_bytes_total", ConfigValue: fmt.Sprintf("%d", tempBytes)},
		{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "deadlocks_total", ConfigValue: fmt.Sprintf("%d", deadlocks)},
		{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "cache_hit_ratio_pct", ConfigValue: fmt.Sprintf("%.2f", hitRatio)},
		{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "standby_conflicts_total", ConfigValue: fmt.Sprintf("%d", conflicts)},
	}

	// Optional PG 14+ pg_stat_wal.
	var walRecords, walFPI, walBytes int64
	if err := conn.QueryRow(ctx, sqlPGPerfmonWAL).Scan(&walRecords, &walFPI, &walBytes); err == nil {
		addCounter("pg_stat_wal", "wal_records", walRecords)
		addCounter("pg_stat_wal", "wal_fpi", walFPI)
		addCounter("pg_stat_wal", "wal_bytes", walBytes)
		if walRecords > 0 {
			auditItems = append(auditItems, storage.ConfigSnapshot{
				TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "wal_fpi_ratio_pct",
				ConfigValue: fmt.Sprintf("%.2f", 100.0*float64(walFPI)/float64(walRecords)),
			})
		}
	}

	// PG 17+ pg_stat_checkpointer, falling back to pg_stat_bgwriter on PG <= 16.
	var ckTimed, ckReq, ckBuffers int64
	var ckWriteMs, ckSyncMs float64
	if err := conn.QueryRow(ctx, sqlPGPerfmonCheckpointer).Scan(&ckTimed, &ckReq, &ckWriteMs, &ckSyncMs, &ckBuffers); err != nil {
		var bufClean, maxClean, bufAlloc int64
		if err2 := conn.QueryRow(ctx, sqlPGPerfmonBGWriter).Scan(&ckTimed, &ckReq, &ckWriteMs, &ckSyncMs, &ckBuffers, &bufClean, &maxClean, &bufAlloc); err2 == nil {
			addCounter("pg_stat_bgwriter", "buffers_clean", bufClean)
			addCounter("pg_stat_bgwriter", "maxwritten_clean", maxClean)
			addCounter("pg_stat_bgwriter", "buffers_alloc", bufAlloc)
		}
	}
	if ckTimed+ckReq > 0 {
		auditItems = append(auditItems, storage.ConfigSnapshot{
			TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "checkpoints_requested_pct",
			ConfigValue: fmt.Sprintf("%.2f", 100.0*float64(ckReq)/float64(ckTimed+ckReq)),
		})
	}
	dTimed, _, okT := p.deltas.Delta("pg_ck:timed", ckTimed, now)
	dReq, _, okR := p.deltas.Delta("pg_ck:req", ckReq, now)
	dSync, _, _ := p.deltas.Delta("pg_ck:sync_ms", int64(ckSyncMs), now)
	if (okT || okR) && dTimed+dReq > 0 {
		auditItems = append(auditItems,
			storage.ConfigSnapshot{
				TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "checkpoints_requested_delta_pct",
				ConfigValue: fmt.Sprintf("%.2f", 100.0*float64(dReq)/float64(dTimed+dReq)),
			},
			storage.ConfigSnapshot{
				TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "checkpoint_avg_sync_ms",
				ConfigValue: fmt.Sprintf("%.2f", float64(dSync)/float64(dTimed+dReq)),
			},
		)
	}
	addCounter("checkpointer", "checkpoints_timed", ckTimed)
	addCounter("checkpointer", "checkpoints_req", ckReq)
	addCounter("checkpointer", "checkpoint_write_time_ms", int64(ckWriteMs))
	addCounter("checkpointer", "checkpoint_sync_time_ms", int64(ckSyncMs))
	addCounter("checkpointer", "checkpoint_buffers_written", ckBuffers)

	// Optional PG 14+ pg_stat_statements_info dealloc count.
	var dealloc int64
	if err := conn.QueryRow(ctx, sqlPGSSInfo).Scan(&dealloc); err == nil {
		addCounter("pg_stat_statements_info", "dealloc", dealloc)
		auditItems = append(auditItems, storage.ConfigSnapshot{
			TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "pgss_dealloc_count", ConfigValue: fmt.Sprintf("%d", dealloc),
		})
	}

	_ = storage.AppendStream(p.store.Parquet, p.target.ID, "perfmon_counters", out, func(r storage.PerfmonCounterRow) int64 { return r.TsMs })
	_, _ = p.store.InsertConfigSnapshots(ctx, p.target.ID, "server_properties", auditItems)
	return CollectorResult{RowsCollected: len(out)}, nil
}

func (p *PostgresDriver) collectSessionStats(ctx context.Context, conn *pgx.Conn) (CollectorResult, error) {
	var totalConns, activeConns, idleTxCount, idleTxMaxSec, longRunning, guiClients, unencRemote int64
	var avWorkers, avMaxAgeSec, avWraparound int64
	if err := conn.QueryRow(ctx, sqlPGSessionStats).Scan(
		&totalConns, &activeConns, &idleTxCount, &idleTxMaxSec, &longRunning, &guiClients, &unencRemote,
		&avWorkers, &avMaxAgeSec, &avWraparound,
	); err != nil {
		return CollectorResult{}, err
	}
	items := []storage.ConfigSnapshot{
		{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "total_connections", ConfigValue: fmt.Sprintf("%d", totalConns)},
		{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "active_connections", ConfigValue: fmt.Sprintf("%d", activeConns)},
		{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "idle_in_tx_count", ConfigValue: fmt.Sprintf("%d", idleTxCount)},
		{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "idle_in_tx_max_sec", ConfigValue: fmt.Sprintf("%d", idleTxMaxSec)},
		{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "long_running_queries", ConfigValue: fmt.Sprintf("%d", longRunning)},
		{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "interactive_gui_clients", ConfigValue: fmt.Sprintf("%d", guiClients)},
		{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "unencrypted_remote_clients", ConfigValue: fmt.Sprintf("%d", unencRemote)},
		{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "autovacuum_workers_active", ConfigValue: fmt.Sprintf("%d", avWorkers)},
		{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "autovacuum_max_age_sec", ConfigValue: fmt.Sprintf("%d", avMaxAgeSec)},
		{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "autovacuum_wraparound_active", ConfigValue: fmt.Sprintf("%d", avWraparound)},
	}
	_, err := p.store.InsertConfigSnapshots(ctx, p.target.ID, "server_properties", items)
	return CollectorResult{RowsCollected: len(items)}, err
}

func (p *PostgresDriver) collectMemoryClerks(ctx context.Context, conn *pgx.Conn, now int64) (CollectorResult, error) {
	rows, err := conn.Query(ctx, sqlPGMemoryClerks)
	if err != nil {
		return CollectorResult{}, nil // pg_buffercache extension is optional.
	}
	defer rows.Close()
	var out []storage.MemoryClerkRow
	var maxObjPct, totalPct, indexPct float64
	for rows.Next() {
		var name, relkind string
		var pages int64
		var mb, pct float64
		if err := rows.Scan(&name, &relkind, &pages, &mb, &pct); err != nil {
			continue
		}
		if pct > maxObjPct {
			maxObjPct = pct
		}
		totalPct += pct
		if relkind == "i" || relkind == "I" {
			indexPct += pct
		}
		out = append(out, storage.MemoryClerkRow{
			TsMs:      now,
			ClerkType: fmt.Sprintf("%s:%s", relkind, name),
			PagesMB:   mb,
		})
	}
	if len(out) > 0 {
		_ = storage.AppendStream(p.store.Parquet, p.target.ID, "memory_clerks", out, func(r storage.MemoryClerkRow) int64 { return r.TsMs })
		idxShare := 0.0
		if totalPct > 0 {
			idxShare = (indexPct / totalPct) * 100.0
		}
		_, _ = p.store.InsertConfigSnapshots(ctx, p.target.ID, "database_config", []storage.ConfigSnapshot{
			{TargetID: p.target.ID, Scope: "database_config", ConfigKey: "max_buffercache_obj_pct", ConfigValue: fmt.Sprintf("%.2f", maxObjPct)},
			{TargetID: p.target.ID, Scope: "database_config", ConfigKey: "buffercache_index_share_pct", ConfigValue: fmt.Sprintf("%.2f", idxShare)},
		})
	}
	return CollectorResult{RowsCollected: len(out)}, nil
}

func (p *PostgresDriver) collectFileIO(ctx context.Context, conn *pgx.Conn, now int64) (CollectorResult, error) {
	rows, err := conn.Query(ctx, sqlPGFileIOStats)
	if err != nil {
		return CollectorResult{}, err
	}
	defer rows.Close()
	var out []storage.FileIORow
	for rows.Next() {
		var dbName, fType, objName string
		var fileID int32
		var reads, hits int64
		var sizeMB float64
		if err := rows.Scan(&dbName, &fileID, &fType, &objName, &reads, &hits, &sizeMB); err != nil {
			continue
		}
		dr, _, ok := p.deltas.Delta(fmt.Sprintf("pgio:%s:%d:r", fType, fileID), reads, now)
		if !ok {
			continue
		}
		out = append(out, storage.FileIORow{
			TsMs:           now,
			DatabaseName:   dbName,
			FileID:         fileID,
			FileType:       fType,
			PhysicalName:   objName,
			ReadsDelta:     dr,
			ReadBytesDelta: dr * 8192,
			SizeMB:         sizeMB,
		})
	}
	if len(out) > 0 {
		_ = storage.AppendStream(p.store.Parquet, p.target.ID, "file_io_stats", out, func(r storage.FileIORow) int64 { return r.TsMs })
	}
	return CollectorResult{RowsCollected: len(out)}, rows.Err()
}

func (p *PostgresDriver) collectHADR(ctx context.Context, conn *pgx.Conn, now int64) (CollectorResult, error) {
	var out []storage.HADRStatusRow
	asyncCount := 0

	rows, err := conn.Query(ctx, sqlPGHADRStatus)
	if err == nil {
		for rows.Next() {
			var r storage.HADRStatusRow
			var lagBytes int64
			r.TsMs = now
			r.HAKind = "pg_replication"
			r.Role = "standby"
			if err := rows.Scan(&r.ReplicaName, &r.HealthState, &r.SyncState, &r.LagMs, &lagBytes); err != nil {
				continue
			}
			r.RedoQueueKB = lagBytes / 1024
			if strings.EqualFold(r.SyncState, "async") {
				asyncCount++
			}
			out = append(out, r)
		}
		rows.Close()
	}

	var inactiveSlots, invalidatedSlots int
	var maxSlotWALBytes int64
	sRows, err := conn.Query(ctx, sqlPGReplicationSlots)
	if err == nil {
		for sRows.Next() {
			var name, slotType, walStatus string
			var active bool
			var retained int64
			if err := sRows.Scan(&name, &slotType, &active, &walStatus, &retained); err != nil {
				continue
			}
			if !active {
				inactiveSlots++
			}
			if strings.EqualFold(walStatus, "lost") {
				invalidatedSlots++
			}
			if retained > maxSlotWALBytes {
				maxSlotWALBytes = retained
			}
			state := "active"
			if !active {
				state = "inactive"
			}
			out = append(out, storage.HADRStatusRow{
				TsMs: now, HAKind: "pg_slot", GroupName: slotType, ReplicaName: name,
				Role: "slot", SyncState: walStatus, LogSendQueueKB: retained / 1024, HealthState: state,
			})
		}
		sRows.Close()
	}

	var inRecovery bool
	var walRecvCount, walRecvLagSec, standbyConflicts int64
	_ = conn.QueryRow(ctx, sqlPGWALReceiverConflicts).Scan(&inRecovery, &walRecvCount, &walRecvLagSec, &standbyConflicts)

	var archCount, archFailed, lastFailSec, lastArchSec int64
	_ = conn.QueryRow(ctx, sqlPGArchiverStatus).Scan(&archCount, &archFailed, &lastFailSec, &lastArchSec)

	items := []storage.ConfigSnapshot{
		{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "async_physical_standbys", ConfigValue: fmt.Sprintf("%d", asyncCount)},
		{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "inactive_repl_slots", ConfigValue: fmt.Sprintf("%d", inactiveSlots)},
		{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "invalidated_repl_slots", ConfigValue: fmt.Sprintf("%d", invalidatedSlots)},
		{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "max_slot_retained_wal_mb", ConfigValue: fmt.Sprintf("%d", maxSlotWALBytes/(1024*1024))},
		{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "in_recovery", ConfigValue: fmt.Sprintf("%t", inRecovery)},
		{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "wal_receiver_count", ConfigValue: fmt.Sprintf("%d", walRecvCount)},
		{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "wal_receiver_lag_sec", ConfigValue: fmt.Sprintf("%d", walRecvLagSec)},
		{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "standby_conflicts_sum", ConfigValue: fmt.Sprintf("%d", standbyConflicts)},
		{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "archiver_failed_count", ConfigValue: fmt.Sprintf("%d", archFailed)},
		{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "archiver_last_failed_age_sec", ConfigValue: fmt.Sprintf("%d", lastFailSec)},
		{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "archiver_last_archived_age_sec", ConfigValue: fmt.Sprintf("%d", lastArchSec)},
	}
	_, _ = p.store.InsertConfigSnapshots(ctx, p.target.ID, "server_properties", items)

	if len(out) > 0 {
		_ = storage.AppendStream(p.store.Parquet, p.target.ID, "hadr_status", out, func(r storage.HADRStatusRow) int64 { return r.TsMs })
	}
	return CollectorResult{RowsCollected: len(out) + len(items)}, nil
}

func (p *PostgresDriver) collectSettings(ctx context.Context, conn *pgx.Conn) (CollectorResult, error) {
	rows, err := conn.Query(ctx, sqlPGServerConfig)
	if err != nil {
		return CollectorResult{}, err
	}
	defer rows.Close()
	var items []storage.ConfigSnapshot
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			continue
		}
		items = append(items, storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "pg_settings", ConfigKey: k, ConfigValue: v})
	}
	_, err = p.store.InsertConfigSnapshots(ctx, p.target.ID, "pg_settings", items)
	return CollectorResult{RowsCollected: len(items)}, err
}

func (p *PostgresDriver) collectMissingIndexes(ctx context.Context, conn *pgx.Conn) (CollectorResult, error) {
	rows, err := conn.Query(ctx, sqlPGMissingIndexes)
	if err != nil {
		return CollectorResult{}, err
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var tbl string
		var seqScan, seqTup, idxScan int64
		if err := rows.Scan(&tbl, &seqScan, &seqTup, &idxScan); err != nil {
			continue
		}
		list = append(list, map[string]any{"table": tbl, "seq_scan": seqScan, "seq_tup_read": seqTup, "idx_scan": idxScan})
	}
	b, _ := json.Marshal(list)
	return CollectorResult{RowsCollected: len(list)}, p.store.PutIndexCache(ctx, p.target.ID, "missing", string(b))
}

func (p *PostgresDriver) collectDatabaseAudit(ctx context.Context, conn *pgx.Conn) (CollectorResult, error) {
	var items []storage.ConfigSnapshot

	var jsonCols, varcharCols, floatCols, enumCols, oidCols, largeObjs, unlogged int64
	if err := conn.QueryRow(ctx, sqlPGAuditDatatypes).Scan(&jsonCols, &varcharCols, &floatCols, &enumCols, &oidCols, &largeObjs, &unlogged); err == nil {
		items = append(items,
			storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "database_config", ConfigKey: "json_columns", ConfigValue: fmt.Sprintf("%d", jsonCols)},
			storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "database_config", ConfigKey: "varchar_columns", ConfigValue: fmt.Sprintf("%d", varcharCols)},
			storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "database_config", ConfigKey: "float_columns", ConfigValue: fmt.Sprintf("%d", floatCols)},
			storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "database_config", ConfigKey: "enum_columns", ConfigValue: fmt.Sprintf("%d", enumCols)},
			storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "database_config", ConfigKey: "oid_columns", ConfigValue: fmt.Sprintf("%d", oidCols)},
			storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "database_config", ConfigKey: "large_objects", ConfigValue: fmt.Sprintf("%d", largeObjs)},
			storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "database_config", ConfigKey: "unlogged_tables", ConfigValue: fmt.Sprintf("%d", unlogged)},
		)
	}

	var unindexedFKs, dupIdx, invalidIdx, missingPKs, excessIdx int64
	var totalIdxRatio, maxIdxRatio float64
	if err := conn.QueryRow(ctx, sqlPGAuditIndexes).Scan(&unindexedFKs, &dupIdx, &invalidIdx, &missingPKs, &excessIdx, &totalIdxRatio, &maxIdxRatio); err == nil {
		items = append(items,
			storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "database_config", ConfigKey: "unindexed_foreign_keys", ConfigValue: fmt.Sprintf("%d", unindexedFKs)},
			storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "database_config", ConfigKey: "duplicate_indexes", ConfigValue: fmt.Sprintf("%d", dupIdx)},
			storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "database_config", ConfigKey: "invalid_indexes", ConfigValue: fmt.Sprintf("%d", invalidIdx)},
			storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "database_config", ConfigKey: "missing_primary_keys", ConfigValue: fmt.Sprintf("%d", missingPKs)},
			storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "database_config", ConfigKey: "tables_excess_indexes", ConfigValue: fmt.Sprintf("%d", excessIdx)},
			storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "database_config", ConfigKey: "total_index_to_table_ratio", ConfigValue: fmt.Sprintf("%.2f", totalIdxRatio)},
			storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "database_config", ConfigKey: "max_index_to_table_ratio", ConfigValue: fmt.Sprintf("%.2f", maxIdxRatio)},
		)
	}

	var tableCount, maxXID, maxMXID, highDead, neverVac, dbCount, nonBuiltinCollate int64
	var maxRelGB float64
	if err := conn.QueryRow(ctx, sqlPGAuditScalingVacuum).Scan(&tableCount, &maxRelGB, &maxXID, &maxMXID, &highDead, &neverVac, &dbCount, &nonBuiltinCollate); err == nil {
		items = append(items,
			storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "database_config", ConfigKey: "user_table_count", ConfigValue: fmt.Sprintf("%d", tableCount)},
			storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "database_config", ConfigKey: "max_relation_gb", ConfigValue: fmt.Sprintf("%.2f", maxRelGB)},
			storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "database_config", ConfigKey: "max_table_xid_age", ConfigValue: fmt.Sprintf("%d", maxXID)},
			storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "database_config", ConfigKey: "max_table_mxid_age", ConfigValue: fmt.Sprintf("%d", maxMXID)},
			storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "database_config", ConfigKey: "high_dead_tuple_tables", ConfigValue: fmt.Sprintf("%d", highDead)},
			storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "database_config", ConfigKey: "never_autovacuumed_tables", ConfigValue: fmt.Sprintf("%d", neverVac)},
			storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "database_config", ConfigKey: "db_count", ConfigValue: fmt.Sprintf("%d", dbCount)},
			storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "database_config", ConfigKey: "non_builtin_collation_dbs", ConfigValue: fmt.Sprintf("%d", nonBuiltinCollate)},
		)
	}

	_, err := p.store.InsertConfigSnapshots(ctx, p.target.ID, "database_config", items)
	return CollectorResult{RowsCollected: len(items)}, err
}

func (p *PostgresDriver) collectServerProperties(ctx context.Context, conn *pgx.Conn) (CollectorResult, error) {
	var items []storage.ConfigSnapshot

	var superusers, outdatedExt, hasPGAudit int64
	var pubCreate bool
	if err := conn.QueryRow(ctx, sqlPGAuditSecurityExtensions).Scan(&superusers, &pubCreate, &outdatedExt, &hasPGAudit); err == nil {
		items = append(items,
			storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "superuser_logins", ConfigValue: fmt.Sprintf("%d", superusers)},
			storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "public_schema_create", ConfigValue: fmt.Sprintf("%t", pubCreate)},
			storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "outdated_extensions", ConfigValue: fmt.Sprintf("%d", outdatedExt)},
			storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "has_pgaudit", ConfigValue: fmt.Sprintf("%d", hasPGAudit)},
		)
	}

	// pg_hba_file_rules requires pg_read_all_file / superuser; skip cleanly on permission error.
	var remoteTrust, md5Rules int64
	if err := conn.QueryRow(ctx, sqlPGAuditHBA).Scan(&remoteTrust, &md5Rules); err == nil {
		items = append(items,
			storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "hba_remote_trust_rules", ConfigValue: fmt.Sprintf("%d", remoteTrust)},
			storage.ConfigSnapshot{TargetID: p.target.ID, Scope: "server_properties", ConfigKey: "hba_md5_rules", ConfigValue: fmt.Sprintf("%d", md5Rules)},
		)
	}

	_, err := p.store.InsertConfigSnapshots(ctx, p.target.ID, "server_properties", items)
	return CollectorResult{RowsCollected: len(items)}, err
}

func (p *PostgresDriver) collectUnusedAndDuplicateIndexes(ctx context.Context, conn *pgx.Conn) (CollectorResult, error) {
	rows, err := conn.Query(ctx, sqlPGUnusedIndexes)
	if err != nil {
		return CollectorResult{}, err
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var tbl, idx string
		var scans int64
		var sizeMB float64
		if err := rows.Scan(&tbl, &idx, &scans, &sizeMB); err != nil {
			continue
		}
		list = append(list, map[string]any{"table": tbl, "index": idx, "scans": scans, "size_mb": sizeMB})
	}
	b, _ := json.Marshal(list)
	if err := p.store.PutIndexCache(ctx, p.target.ID, "unused", string(b)); err != nil {
		return CollectorResult{}, err
	}

	var dupList []map[string]any
	if dRows, err := conn.Query(ctx, sqlPGAuditDuplicateIndexes); err == nil {
		for dRows.Next() {
			var tbl, dupNames string
			var cnt int64
			var sizeMB float64
			if err := dRows.Scan(&tbl, &dupNames, &cnt, &sizeMB); err != nil {
				continue
			}
			dupList = append(dupList, map[string]any{"table": tbl, "indexes": dupNames, "count": cnt, "size_mb": sizeMB})
		}
		dRows.Close()
		db, _ := json.Marshal(dupList)
		_ = p.store.PutIndexCache(ctx, p.target.ID, "duplicate", string(db))
	}

	return CollectorResult{RowsCollected: len(list) + len(dupList)}, nil
}

func (p *PostgresDriver) FetchSQLText(ctx context.Context, sqlHash string, redact bool) (string, string, error) {
	entry, err := p.store.GetSQLText(ctx, p.target.ID, sqlHash)
	if err != nil {
		return "", "", err
	}
	if redact {
		return security.RedactSQL(entry.SQLText), entry.DatabaseName, nil
	}
	return entry.SQLText, entry.DatabaseName, nil
}

func (p *PostgresDriver) FetchPlan(ctx context.Context, sqlHash string, actual, redact bool) (*storage.QueryPlan, error) {
	kind := "estimated"
	if actual {
		kind = "actual"
	}
	pl := storage.QueryPlan{
		TargetID:           p.target.ID,
		SQLHash:            sqlHash,
		PlanHash:           "pending",
		CapturedAtMs:       time.Now().UnixMilli(),
		PlanKind:           kind,
		PlanFormat:         "pg_json",
		CompiledParamsJSON: "[]",
		PlanPayload:        `[{"Plan":{"Node Type":"Result","Total Cost":0}}]`,
	}
	if redact {
		pl.PlanPayload = security.RedactPlanPayload(pl.PlanPayload)
		pl.CompiledParamsJSON = security.RedactParamsJSON(pl.CompiledParamsJSON)
	}
	id, err := p.store.InsertQueryPlan(ctx, pl)
	if err != nil {
		return nil, err
	}
	pl.ID = id
	return &pl, nil
}

func (p *PostgresDriver) FetchFragmentation(ctx context.Context) ([]FragmentationRow, error) {
	conn, err := p.connect(ctx, 10000)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close(ctx) }()
	rows, err := conn.Query(ctx, sqlPGFragmentation)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FragmentationRow
	for rows.Next() {
		var r FragmentationRow
		if err := rows.Scan(&r.DatabaseName, &r.TableName, &r.IndexName, &r.FragPct, &r.PageCount); err != nil {
			continue
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *PostgresDriver) collectTableGrowth(ctx context.Context, conn *pgx.Conn, now int64) (CollectorResult, error) {
	rows, err := conn.Query(ctx, sqlPGTableGrowth)
	if err != nil {
		return CollectorResult{}, err
	}
	defer rows.Close()
	var out []storage.TableGrowthRow
	for rows.Next() {
		var r storage.TableGrowthRow
		r.TsMs = now
		if err := rows.Scan(&r.DatabaseName, &r.SchemaName, &r.TableName, &r.RowCount, &r.ReservedMB, &r.DataMB, &r.IndexMB, &r.UnusedMB); err != nil {
			continue
		}
		key := "pg:tg:" + r.DatabaseName + "." + r.SchemaName + "." + r.TableName
		if d, _, ok := p.deltas.Delta(key+":rows", r.RowCount, now); ok {
			r.RowsDelta = d
		}
		resMilli := int64(r.ReservedMB * 1000)
		if d, _, ok := p.deltas.Delta(key+":res_mb", resMilli, now); ok {
			r.ReservedMBDelta = float64(d) / 1000.0
		}
		out = append(out, r)
	}
	if len(out) > 0 {
		if err := storage.AppendStream(p.store.Parquet, p.target.ID, "table_growth", out, func(r storage.TableGrowthRow) int64 { return r.TsMs }); err != nil {
			return CollectorResult{}, err
		}
	}
	return CollectorResult{RowsCollected: len(out)}, rows.Err()
}

func (p *PostgresDriver) collectSchemaObjects(ctx context.Context, conn *pgx.Conn) (CollectorResult, error) {
	rows, err := conn.Query(ctx, sqlPGSchemaObjects)
	if err != nil {
		return CollectorResult{}, err
	}
	defer rows.Close()
	seen := make(map[string]bool)
	var items []storage.ConfigSnapshot
	for rows.Next() {
		var dbName, schemaName, objType, objName, fp string
		if err := rows.Scan(&dbName, &schemaName, &objType, &objName, &fp); err != nil {
			continue
		}
		entity := dbName + "." + schemaName
		key := objType + ":" + objName
		seen[entity+"|"+key] = true
		items = append(items, storage.ConfigSnapshot{
			TargetID:    p.target.ID,
			Scope:       "schema_object",
			EntityName:  entity,
			ConfigKey:   key,
			ConfigValue: fp,
		})
	}
	if err := rows.Err(); err != nil {
		return CollectorResult{}, err
	}
	if prev, err := p.store.ListLatestConfigSnapshots(ctx, p.target.ID); err == nil {
		for _, prevItem := range prev {
			if prevItem.Scope != "schema_object" || prevItem.ConfigValue == "DROPPED" {
				continue
			}
			if !seen[prevItem.EntityName+"|"+prevItem.ConfigKey] {
				items = append(items, storage.ConfigSnapshot{
					TargetID:    p.target.ID,
					Scope:       "schema_object",
					EntityName:  prevItem.EntityName,
					ConfigKey:   prevItem.ConfigKey,
					ConfigValue: "DROPPED",
				})
			}
		}
	}
	if len(items) > 0 {
		if _, err := p.store.InsertConfigSnapshots(ctx, p.target.ID, "schema_object", items); err != nil {
			return CollectorResult{}, err
		}
	}
	return CollectorResult{RowsCollected: len(seen)}, nil
}

func (p *PostgresDriver) collectIndexUsageHistory(ctx context.Context, conn *pgx.Conn, now int64) (CollectorResult, error) {
	rows, err := conn.Query(ctx, sqlPGIndexUsageHistory)
	if err != nil {
		return CollectorResult{}, err
	}
	defer rows.Close()
	var out []storage.IndexUsageRow
	for rows.Next() {
		var r storage.IndexUsageRow
		var idxScan, tupRead, tupFetch int64
		r.TsMs = now
		if err := rows.Scan(&r.DatabaseName, &r.SchemaName, &r.TableName, &r.IndexName, &idxScan, &tupRead, &tupFetch, &r.SizeMB); err != nil {
			continue
		}
		r.TotalReads = idxScan
		key := "pg:iu:" + r.DatabaseName + "." + r.SchemaName + "." + r.TableName + "." + r.IndexName
		if d, _, ok := p.deltas.Delta(key+":scans", idxScan, now); ok {
			r.ScansDelta = d
			r.ReadsDelta = d
		}
		if d, _, ok := p.deltas.Delta(key+":fetch", tupFetch, now); ok {
			r.LookupsDelta = d
		}
		out = append(out, r)
	}
	if len(out) > 0 {
		if err := storage.AppendStream(p.store.Parquet, p.target.ID, "index_usage_history", out, func(r storage.IndexUsageRow) int64 { return r.TsMs }); err != nil {
			return CollectorResult{}, err
		}
	}
	return CollectorResult{RowsCollected: len(out)}, rows.Err()
}
