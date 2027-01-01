package collectors

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "github.com/microsoft/go-mssqldb"

	"db-vitals/server/internal/config"
	"db-vitals/server/internal/security"
	"db-vitals/server/internal/storage"
)

var (
	mssqlCorruptionLineRE = regexp.MustCompile(`(?i)\b(error:\s*82[345]|msg\s+82[345]|82[345],\s*severity)\b`)
	mssqlCheckDBErrorRE   = regexp.MustCompile(`(?i)CHECKDB\s+found\s+(\d+)\s+allocation\s+errors\s+and\s+(\d+)\s+consistency\s+errors`)
)

func isMSSQLCorruptionLogLine(text string) bool {
	return mssqlCorruptionLineRE.MatchString(text)
}

func isMSSQLCheckDBErrorLine(text string) bool {
	m := mssqlCheckDBErrorRE.FindStringSubmatch(text)
	if len(m) != 3 {
		return false
	}
	alloc, err1 := strconv.ParseInt(m[1], 10, 64)
	cons, err2 := strconv.ParseInt(m[2], 10, 64)
	return (err1 == nil && alloc > 0) || (err2 == nil && cons > 0)
}

type mssqlLastIO struct {
	tsMs         int64
	readStallMs  float64
	writeStallMs float64
	readIOPS     float64
	writeIOPS    float64
	readMBps     float64
	writeMBps    float64
}

// MSSQLDriver implements strictly read-only SQL Server collection.
type MSSQLDriver struct {
	target        storage.Target
	store         *storage.Store
	deltas        *DeltaTracker
	hostAllowlist []string

	ioMu   sync.Mutex
	lastIO mssqlLastIO
}

func NewMSSQLDriver(target storage.Target, store *storage.Store) *MSSQLDriver {
	return &MSSQLDriver{target: target, store: store, deltas: NewDeltaTracker()}
}

func (m *MSSQLDriver) openDB(ctx context.Context) (*sql.DB, error) {
	dsn, err := config.ResolveSecretWithPrefix(m.target.DSNEnvVar, security.EnvPrefixTargetDSN)
	if err != nil || dsn == "" {
		return nil, fmt.Errorf("target DSN env var %q is unset, invalid, or unreadable", m.target.DSNEnvVar)
	}
	dsn, err = enforceMSSQLReadOnlyDSN(dsn, m.target.TLSMode)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlserver", dsn)
	if err != nil {
		return nil, err
	}
	// Single pooled connection guarantees sqlMSSQLSessionGuard applies to every query on this handle.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(5 * time.Minute)
	if _, err := db.ExecContext(ctx, sqlMSSQLSessionGuard); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func enforceMSSQLReadOnlyDSN(dsn, tlsMode string) (string, error) {
	if strings.TrimSpace(dsn) == "" {
		return "", errors.New("empty MSSQL DSN")
	}
	trustCert := "false"
	if tlsMode == "trust-cert-unsafe" {
		trustCert = "true"
	}
	lower := strings.ToLower(strings.TrimSpace(dsn))
	if strings.HasPrefix(lower, "sqlserver://") {
		u, err := url.Parse(dsn)
		if err != nil {
			return "", fmt.Errorf("invalid MSSQL DSN URL: %w", err)
		}
		q := u.Query()
		for k := range q {
			switch strings.ToLower(k) {
			case "applicationintent", "encrypt", "trustservercertificate", "app name", "application name":
				q.Del(k)
			}
		}
		q.Set("ApplicationIntent", "ReadOnly")
		q.Set("encrypt", "true")
		q.Set("TrustServerCertificate", trustCert)
		q.Set("app name", CollectorAppName)
		u.RawQuery = q.Encode()
		return u.String(), nil
	}
	if !strings.Contains(dsn, "=") {
		return "", errors.New("invalid MSSQL connection string")
	}
	segments := strings.Split(dsn, ";")
	kept := make([]string, 0, len(segments)+4)
	for _, seg := range segments {
		trimmed := strings.TrimSpace(seg)
		if trimmed == "" {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(trimmed))
		if eq := strings.IndexByte(key, '='); eq >= 0 {
			key = strings.TrimSpace(key[:eq])
		}
		switch key {
		case "applicationintent", "encrypt", "trustservercertificate", "app name", "application name":
			continue
		default:
			kept = append(kept, trimmed)
		}
	}
	kept = append(kept, "ApplicationIntent=ReadOnly", "encrypt=true", "TrustServerCertificate="+trustCert, "app name="+CollectorAppName)
	return strings.Join(kept, ";"), nil
}

func (m *MSSQLDriver) TestConnection(ctx context.Context) TestResult {
	start := time.Now()
	res := TestResult{Engine: "mssql", Platform: m.target.Platform, TLSMode: m.target.TLSMode}
	db, err := m.openDB(ctx)
	if err != nil {
		res.Error = security.ScrubLogString(err.Error())
		return res
	}
	defer func() { _ = db.Close() }()

	var ver string
	var engineEdition int
	if err := db.QueryRowContext(ctx, sqlMSSQLTestVersion).Scan(&ver, &engineEdition); err != nil {
		res.Error = security.ScrubLogString(err.Error())
		return res
	}
	res.OK = true
	res.Version = strings.Split(ver, "\n")[0]
	res.Platform = mapMSSQLPlatform(engineEdition, ver)
	res.LatencyMs = elapsedMs(start)
	if m.target.TLSMode == "trust-cert-unsafe" {
		res.Warnings = append(res.Warnings, "tls_mode=trust-cert-unsafe disables TLS certificate validation")
	}
	// Check read-only DMV access without crashing.
	var dummy int
	if err := db.QueryRowContext(ctx, sqlMSSQLTestSessionsPerm).Scan(&dummy); err != nil {
		res.Warnings = append(res.Warnings, "missing VIEW SERVER STATE permission")
	}
	return res
}

func mapMSSQLPlatform(engineEdition int, ver string) string {
	switch engineEdition {
	case 5:
		return "azure_sql_db"
	case 8:
		return "azure_sql_mi"
	default:
		if strings.Contains(strings.ToLower(ver), "rds") {
			return "aws_rds"
		}
		return "onprem"
	}
}

func (m *MSSQLDriver) DetectPlatform(ctx context.Context) string {
	db, err := m.openDB(ctx)
	if err != nil {
		return m.target.Platform
	}
	defer func() { _ = db.Close() }()
	var ver string
	var ed int
	if err := db.QueryRowContext(ctx, sqlMSSQLTestVersion).Scan(&ver, &ed); err != nil {
		return m.target.Platform
	}
	if ed == 3 {
		var rds int
		_ = db.QueryRowContext(ctx, sqlMSSQLDetectRDSAdmin).Scan(&rds)
		if rds > 0 {
			return "aws_rds"
		}
	}
	return mapMSSQLPlatform(ed, ver)
}

func (m *MSSQLDriver) RunCollector(ctx context.Context, name string, redact bool) (CollectorResult, error) {
	if name == "host_telemetry" {
		row, err := CollectHostTelemetry(ctx, m.target, m.hostAllowlist)
		if err != nil {
			return CollectorResult{}, err
		}
		if row == nil {
			return CollectorResult{SkippedReason: "host_telemetry_disabled"}, nil
		}
		_ = storage.AppendStream(m.store.Parquet, m.target.ID, "host_telemetry", []storage.HostTelemetryRow{*row}, func(r storage.HostTelemetryRow) int64 { return r.TsMs })
		return CollectorResult{RowsCollected: 1, Payload: row}, nil
	}
	if reason := PlatformSkipReason("mssql", m.target.Platform, name); reason != "" {
		return CollectorResult{SkippedReason: reason}, nil
	}
	db, err := m.openDB(ctx)
	if err != nil {
		return CollectorResult{}, err
	}
	defer func() { _ = db.Close() }()

	now := time.Now().UnixMilli()
	switch name {
	case "ash_sampler":
		return m.collectASH(ctx, db, now, redact)
	case "overview_snapshot":
		return m.collectOverview(ctx, db, now)
	case "wait_stats":
		return m.collectWaitStats(ctx, db, now)
	case "file_io_stats":
		return m.collectFileIO(ctx, db, now)
	case "perfmon_stats":
		return m.collectPerfmon(ctx, db, now)
	case "tempdb_stats":
		return m.collectTempDB(ctx, db, now)
	case "locks_and_latches":
		return m.collectLocksAndLatches(ctx, db, now)
	case "memory_clerks":
		return m.collectMemoryClerks(ctx, db, now)
	case "memory_grants":
		return m.collectMemoryGrants(ctx, db, now)
	case "query_stats":
		return m.collectQueryStats(ctx, db, now, redact)
	case "procedure_stats":
		return m.collectProcedureStats(ctx, db, now)
	case "query_store":
		return m.collectQueryStore(ctx, db)
	case "deadlocks":
		return m.collectDeadlocks(ctx, db, now, redact)
	case "database_space":
		return m.collectDatabaseSpace(ctx, db, now)
	case "table_growth":
		return m.collectTableGrowth(ctx, db, now)
	case "schema_objects":
		return m.collectSchemaObjects(ctx, db)
	case "index_usage_history":
		return m.collectIndexUsageHistory(ctx, db, now)
	case "hadr_status":
		return m.collectHADR(ctx, db, now)
	case "support_services":
		return m.collectSupportServices(ctx, db)
	case "running_jobs":
		return m.collectAgentJobs(ctx, db, now)
	case "error_log":
		return m.collectErrorLog(ctx, db, now, redact)
	case "server_config":
		return m.collectServerConfig(ctx, db)
	case "server_properties":
		return m.collectServerProperties(ctx, db)
	case "database_config":
		return m.collectDatabaseConfig(ctx, db)
	case "trace_flags":
		return m.collectTraceFlags(ctx, db)
	case "missing_indexes":
		return m.collectMissingIndexes(ctx, db)
	case "unused_duplicate_indexes":
		return m.collectUnusedAndDuplicateIndexes(ctx, db)
	default:
		// Supported catalog collectors degrade gracefully if optional DMVs/extensions are absent.
		return CollectorResult{RowsCollected: 0}, nil
	}
}

func (m *MSSQLDriver) collectASH(ctx context.Context, db *sql.DB, now int64, redact bool) (CollectorResult, error) {
	rows, err := db.QueryContext(ctx, sqlMSSQLASHSampler)
	if err != nil {
		return CollectorResult{}, err
	}
	defer func() { _ = rows.Close() }()
	var samples []storage.AshSample
	for rows.Next() {
		var spid, block int32
		var waitEv, dbName, login, app, host, sqlText string
		var dur, cpu, reads, grantKB int64
		if err := rows.Scan(&spid, &block, &waitEv, &dbName, &login, &app, &host, &dur, &cpu, &reads, &grantKB, &sqlText); err != nil {
			continue
		}
		sqlHash := security.NormalizeAndHashSQL(sqlText)
		if sqlText != "" {
			stored := sqlText
			if redact {
				stored = security.RedactSQL(sqlText)
			}
			_ = m.store.UpsertSQLText(ctx, m.target.ID, sqlHash, stored, dbName)
		}
		samples = append(samples, storage.AshSample{
			TsMs: now, SessionID: spid, BlockingPID: block, SQLHash: sqlHash,
			WaitCategory: ClassifyWait(waitEv), WaitEvent: waitEv, DatabaseName: dbName,
			LoginName: login, AppName: app, HostName: host, DurationMs: dur,
			CPUMs: cpu, LogicalReads: reads, MemGrantKB: grantKB,
		})
	}
	m.store.Parquet.AddASHSamples(m.target.ID, samples)
	return CollectorResult{RowsCollected: len(samples)}, rows.Err()
}

func (m *MSSQLDriver) collectOverview(ctx context.Context, db *sql.DB, now int64) (CollectorResult, error) {
	snap := storage.Snapshot{TargetID: m.target.ID, TsMs: now, PayloadJSON: "{}"}
	var active, blocked, selfActive int
	var maxBlock float64
	_ = db.QueryRowContext(ctx, sqlMSSQLOverviewRequests).Scan(&active, &blocked, &maxBlock, &selfActive)
	snap.ActiveSessions = active
	snap.BlockedCount = blocked
	snap.MaxBlockSec = maxBlock

	payload := map[string]any{
		"self_active_sessions": selfActive,
	}

	var sqlCPUPct, otherCPUPct float64
	var cpuCount int
	if err := db.QueryRowContext(ctx, sqlMSSQLOverviewCPU).Scan(&sqlCPUPct, &otherCPUPct, &cpuCount); err == nil {
		snap.CPUPct = clampPct(sqlCPUPct)
		if cpuCount > 0 {
			payload["cpu_count"] = cpuCount
		}
		payload["other_cpu_pct"] = clampPct(otherCPUPct)
	}

	var totalMem, availMem float64
	if err := db.QueryRowContext(ctx, sqlMSSQLOverviewMemory).Scan(&totalMem, &availMem); err == nil && totalMem > 0 {
		snap.MemUsedPct = clampPct(((totalMem - availMem) / totalMem) * 100.0)
	}
	var bchr float64
	if err := db.QueryRowContext(ctx, sqlMSSQLOverviewBCHR).Scan(&bchr); err == nil {
		val := clampPct(bchr)
		snap.BufferHitRatio = &val
	}
	var ple float64
	if err := db.QueryRowContext(ctx, sqlMSSQLOverviewPLE).Scan(&ple); err == nil {
		snap.PLESec = &ple
	}
	var batch int64
	if err := db.QueryRowContext(ctx, sqlMSSQLOverviewBatchReq).Scan(&batch); err == nil {
		if d, dt, ok := m.deltas.Delta("mssql:batch", batch, now); ok && dt > 0 {
			snap.BatchReqSec = float64(d) / dt
		}
	}
	var grantsPending int
	_ = db.QueryRowContext(ctx, sqlMSSQLOverviewGrantsPending).Scan(&grantsPending)
	snap.MemoryGrantsPending = grantsPending

	var tempMB float64
	if err := db.QueryRowContext(ctx, sqlMSSQLOverviewTempDB).Scan(&tempMB); err == nil {
		snap.TempDBUsedMB = &tempMB
	}

	m.ioMu.Lock()
	lio := m.lastIO
	m.ioMu.Unlock()
	if lio.tsMs > 0 && now-lio.tsMs <= 60_000 {
		snap.IOReadStallMs = lio.readStallMs
		snap.IOWriteStallMs = lio.writeStallMs
		payload["read_iops"] = lio.readIOPS
		payload["write_iops"] = lio.writeIOPS
		payload["read_mb_s"] = lio.readMBps
		payload["write_mb_s"] = lio.writeMBps
	}

	if m.target.Platform == "azure_sql_db" {
		var cpuPct, dataIOPct, logWritePct, memPct float64
		if err := db.QueryRowContext(ctx, sqlMSSQLAzureResourceStats).Scan(&cpuPct, &dataIOPct, &logWritePct, &memPct); err == nil {
			snap.CPUPct = clampPct(cpuPct)
			snap.MemUsedPct = clampPct(memPct)
			payload["azure_data_io_pct"] = dataIOPct
			payload["azure_log_write_pct"] = logWritePct
		}
	}
	if b, err := json.Marshal(payload); err == nil {
		snap.PayloadJSON = string(b)
	}
	if _, err := m.store.InsertSnapshot(ctx, snap); err != nil {
		return CollectorResult{}, err
	}
	return CollectorResult{RowsCollected: 1, Snapshot: &snap}, nil
}

func (m *MSSQLDriver) collectWaitStats(ctx context.Context, db *sql.DB, now int64) (CollectorResult, error) {
	rows, err := db.QueryContext(ctx, sqlMSSQLWaitStats)
	if err != nil {
		return CollectorResult{}, err
	}
	defer func() { _ = rows.Close() }()
	var out []storage.WaitStatRow
	for rows.Next() {
		var wt string
		var tasks, waitMs, sigMs int64
		if err := rows.Scan(&wt, &tasks, &waitMs, &sigMs); err != nil {
			continue
		}
		dt, _, okT := m.deltas.Delta("w_t:"+wt, tasks, now)
		dw, _, okW := m.deltas.Delta("w_m:"+wt, waitMs, now)
		ds, _, _ := m.deltas.Delta("w_s:"+wt, sigMs, now)
		if !okT && !okW {
			continue
		}
		if dw == 0 && dt == 0 {
			continue
		}
		out = append(out, storage.WaitStatRow{
			TsMs: now, WaitType: wt, WaitCategory: ClassifyWait(wt), IsPoison: IsPoisonWait(wt),
			WaitingTasksDelta: dt, WaitTimeMsDelta: dw, SignalWaitMsDelta: ds,
		})
	}
	if err := storage.AppendStream(m.store.Parquet, m.target.ID, "wait_stats", out, func(r storage.WaitStatRow) int64 { return r.TsMs }); err != nil {
		return CollectorResult{}, err
	}
	return CollectorResult{RowsCollected: len(out)}, rows.Err()
}

func (m *MSSQLDriver) collectFileIO(ctx context.Context, db *sql.DB, now int64) (CollectorResult, error) {
	rows, err := db.QueryContext(ctx, sqlMSSQLFileIOStats)
	if err != nil {
		return CollectorResult{}, err
	}
	defer func() { _ = rows.Close() }()
	var out []storage.FileIORow
	var sumReads, sumWrites, sumReadBytes, sumWriteBytes, sumReadStall, sumWriteStall int64
	var dtSec float64
	for rows.Next() {
		var dbName, fType, phys string
		var fID int32
		var rds, wrs, rb, wb, rs, ws int64
		var sz float64
		if err := rows.Scan(&dbName, &fID, &fType, &phys, &rds, &wrs, &rb, &wb, &rs, &ws, &sz); err != nil {
			continue
		}
		k := fmt.Sprintf("io:%s:%d", dbName, fID)
		dr, dt, ok := m.deltas.Delta(k+":r", rds, now)
		dw, _, _ := m.deltas.Delta(k+":w", wrs, now)
		drb, _, _ := m.deltas.Delta(k+":rb", rb, now)
		dwb, _, _ := m.deltas.Delta(k+":wb", wb, now)
		drs, _, _ := m.deltas.Delta(k+":rs", rs, now)
		dws, _, _ := m.deltas.Delta(k+":ws", ws, now)
		if !ok {
			continue
		}
		if dt > dtSec {
			dtSec = dt
		}
		sumReads += dr
		sumWrites += dw
		sumReadBytes += drb
		sumWriteBytes += dwb
		sumReadStall += drs
		sumWriteStall += dws
		out = append(out, storage.FileIORow{
			TsMs: now, DatabaseName: dbName, FileID: fID, FileType: fType, PhysicalName: phys,
			ReadsDelta: dr, WritesDelta: dw, ReadBytesDelta: drb, WriteBytesDelta: dwb,
			ReadStallMsDelta: float64(drs), WriteStallMsDelta: float64(dws), SizeMB: sz,
		})
	}
	if dtSec > 0 {
		lio := mssqlLastIO{
			tsMs:      now,
			readIOPS:  float64(sumReads) / dtSec,
			writeIOPS: float64(sumWrites) / dtSec,
			readMBps:  float64(sumReadBytes) / (1024 * 1024 * dtSec),
			writeMBps: float64(sumWriteBytes) / (1024 * 1024 * dtSec),
		}
		if sumReads > 0 {
			lio.readStallMs = float64(sumReadStall) / float64(sumReads)
		}
		if sumWrites > 0 {
			lio.writeStallMs = float64(sumWriteStall) / float64(sumWrites)
		}
		m.ioMu.Lock()
		m.lastIO = lio
		m.ioMu.Unlock()
	}
	if err := storage.AppendStream(m.store.Parquet, m.target.ID, "file_io_stats", out, func(r storage.FileIORow) int64 { return r.TsMs }); err != nil {
		return CollectorResult{}, err
	}
	return CollectorResult{RowsCollected: len(out)}, rows.Err()
}

func (m *MSSQLDriver) collectPerfmon(ctx context.Context, db *sql.DB, now int64) (CollectorResult, error) {
	rows, err := db.QueryContext(ctx, sqlMSSQLPerfmonStats)
	if err != nil {
		return CollectorResult{}, err
	}
	defer func() { _ = rows.Close() }()
	var out []storage.PerfmonCounterRow
	for rows.Next() {
		var obj, cntr, inst string
		var val int64
		if err := rows.Scan(&obj, &cntr, &inst, &val); err != nil {
			continue
		}
		d, dt, ok := m.deltas.Delta("pm:"+obj+":"+cntr+":"+inst, val, now)
		dps := 0.0
		if ok && dt > 0 {
			dps = float64(d) / dt
		}
		out = append(out, storage.PerfmonCounterRow{TsMs: now, ObjectName: obj, CounterName: cntr, InstanceName: inst, CntrValue: val, DeltaPerSec: dps})
	}
	if err := storage.AppendStream(m.store.Parquet, m.target.ID, "perfmon_counters", out, func(r storage.PerfmonCounterRow) int64 { return r.TsMs }); err != nil {
		return CollectorResult{}, err
	}
	return CollectorResult{RowsCollected: len(out)}, rows.Err()
}

func (m *MSSQLDriver) collectTempDB(ctx context.Context, db *sql.DB, now int64) (CollectorResult, error) {
	var u, i, v, un, mx float64
	if err := db.QueryRowContext(ctx, sqlMSSQLTempDBStats).Scan(&u, &i, &v, &un, &mx); err != nil {
		return CollectorResult{}, err
	}
	row := storage.TempDBStatRow{TsMs: now, UserObjectsMB: u, InternalObjectsMB: i, VersionStoreMB: v, UnallocatedMB: un, MixedExtentsMB: mx}
	if err := storage.AppendStream(m.store.Parquet, m.target.ID, "tempdb_stats", []storage.TempDBStatRow{row}, func(r storage.TempDBStatRow) int64 { return r.TsMs }); err != nil {
		return CollectorResult{}, err
	}
	return CollectorResult{RowsCollected: 1}, nil
}

func (m *MSSQLDriver) collectMemoryClerks(ctx context.Context, db *sql.DB, now int64) (CollectorResult, error) {
	rows, err := db.QueryContext(ctx, sqlMSSQLMemoryClerks)
	if err != nil {
		return CollectorResult{}, err
	}
	defer func() { _ = rows.Close() }()
	var out []storage.MemoryClerkRow
	for rows.Next() {
		var r storage.MemoryClerkRow
		r.TsMs = now
		if err := rows.Scan(&r.ClerkType, &r.PagesMB, &r.AWEMB, &r.VirtualCommittedMB); err != nil {
			continue
		}
		out = append(out, r)
	}
	if err := storage.AppendStream(m.store.Parquet, m.target.ID, "memory_clerks", out, func(r storage.MemoryClerkRow) int64 { return r.TsMs }); err != nil {
		return CollectorResult{}, err
	}
	return CollectorResult{RowsCollected: len(out)}, rows.Err()
}

func (m *MSSQLDriver) collectMemoryGrants(ctx context.Context, db *sql.DB, now int64) (CollectorResult, error) {
	rows, err := db.QueryContext(ctx, sqlMSSQLMemoryGrants)
	if err != nil {
		return CollectorResult{}, err
	}
	defer func() { _ = rows.Close() }()
	var out []storage.MemoryGrantRow
	for rows.Next() {
		var r storage.MemoryGrantRow
		var waiting int
		r.TsMs = now
		if err := rows.Scan(&r.SessionID, &r.RequestedKB, &r.GrantedKB, &r.UsedKB, &r.MaxUsedKB, &r.WaitTimeMs, &waiting, &r.DOP); err != nil {
			continue
		}
		r.IsWaiting = waiting == 1
		out = append(out, r)
	}
	if err := storage.AppendStream(m.store.Parquet, m.target.ID, "memory_grants", out, func(r storage.MemoryGrantRow) int64 { return r.TsMs }); err != nil {
		return CollectorResult{}, err
	}
	return CollectorResult{RowsCollected: len(out)}, rows.Err()
}

func (m *MSSQLDriver) collectQueryStats(ctx context.Context, db *sql.DB, now int64, redact bool) (CollectorResult, error) {
	rows, err := db.QueryContext(ctx, sqlMSSQLQueryStats)
	if err != nil {
		return CollectorResult{}, err
	}
	defer func() { _ = rows.Close() }()
	var out []storage.QueryStatRow
	for rows.Next() {
		var dbName, sqlText string
		var r storage.QueryStatRow
		r.TsMs = now
		r.Source = "plan_cache"
		if err := rows.Scan(&dbName, &sqlText, &r.ExecCountDelta, &r.TotalDurationMs, &r.TotalCPUMs,
			&r.TotalLogicalReads, &r.TotalPhysicalReads, &r.TotalWrites, &r.MaxGrantKB, &r.TotalSpills); err != nil {
			continue
		}
		r.DatabaseName = dbName
		r.SQLHash = security.NormalizeAndHashSQL(sqlText)
		stored := sqlText
		if redact {
			stored = security.RedactSQL(sqlText)
		}
		if sqlText != "" {
			_ = m.store.UpsertSQLText(ctx, m.target.ID, r.SQLHash, stored, dbName)
		}
		out = append(out, r)
	}
	if err := storage.AppendStream(m.store.Parquet, m.target.ID, "query_stats", out, func(r storage.QueryStatRow) int64 { return r.TsMs }); err != nil {
		return CollectorResult{}, err
	}
	return CollectorResult{RowsCollected: len(out)}, rows.Err()
}

func (m *MSSQLDriver) collectDatabaseSpace(ctx context.Context, db *sql.DB, now int64) (CollectorResult, error) {
	type backupInfo struct {
		fullAgeH   int64
		diffAgeH   int64
		logAgeM    int64
		lastFullMs int64
		lastDiffMs int64
		lastLogMs  int64
	}
	backups := make(map[string]backupInfo)
	if m.target.Platform != "azure_sql_db" {
		if bRows, err := db.QueryContext(ctx, sqlMSSQLBackups); err == nil {
			for bRows.Next() {
				var name string
				var bi backupInfo
				if err := bRows.Scan(&name, &bi.fullAgeH, &bi.diffAgeH, &bi.logAgeM, &bi.lastFullMs, &bi.lastDiffMs, &bi.lastLogMs); err != nil {
					continue
				}
				backups[strings.ToLower(name)] = bi
			}
			_ = bRows.Close()
		}
	}

	vlfs := make(map[string]int32)
	if vRows, err := db.QueryContext(ctx, sqlMSSQLVLFCounts); err == nil {
		for vRows.Next() {
			var name string
			var cnt int32
			if err := vRows.Scan(&name, &cnt); err != nil {
				continue
			}
			vlfs[strings.ToLower(name)] = cnt
		}
		_ = vRows.Close()
	}

	rows, err := db.QueryContext(ctx, sqlMSSQLDatabaseSpace)
	if err != nil {
		return CollectorResult{}, err
	}
	defer func() { _ = rows.Close() }()
	var out []storage.DatabaseSpaceRow
	var fullStale, fullCrit48, logStale, vlfHigh, vlfCrit int64
	var vlfMax int32
	for rows.Next() {
		var r storage.DatabaseSpaceRow
		r.TsMs = now
		if err := rows.Scan(&r.DatabaseName, &r.StateDesc, &r.RecoveryModel, &r.LogReuseWait, &r.DataSizeMB, &r.LogSizeMB); err != nil {
			continue
		}
		key := strings.ToLower(r.DatabaseName)
		if bi, ok := backups[key]; ok {
			r.LastFullBackupMs = bi.lastFullMs
			r.LastDiffBackupMs = bi.lastDiffMs
			r.LastLogBackupMs = bi.lastLogMs
		}
		if vc, ok := vlfs[key]; ok {
			r.VLFCount = vc
			if vc > vlfMax {
				vlfMax = vc
			}
			if vc > 1000 {
				vlfCrit++
			}
			if vc > 500 {
				vlfHigh++
			}
		}
		if m.target.Platform != "azure_sql_db" && strings.EqualFold(r.StateDesc, "ONLINE") && !strings.EqualFold(r.DatabaseName, "tempdb") {
			bi, has := backups[key]
			if !has || bi.fullAgeH < 0 || bi.fullAgeH >= 26 {
				fullStale++
			}
			if !has || bi.fullAgeH < 0 || bi.fullAgeH >= 48 {
				fullCrit48++
			}
			if strings.EqualFold(r.RecoveryModel, "FULL") && !strings.EqualFold(r.DatabaseName, "model") {
				if !has || bi.logAgeM < 0 || bi.logAgeM >= 60 {
					logStale++
				}
			}
		}
		out = append(out, r)
	}
	if err := storage.AppendStream(m.store.Parquet, m.target.ID, "database_space", out, func(r storage.DatabaseSpaceRow) int64 { return r.TsMs }); err != nil {
		return CollectorResult{}, err
	}

	dbSnaps := []storage.ConfigSnapshot{
		{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "vlf_high_dbs", ConfigValue: strconv.FormatInt(vlfHigh, 10)},
		{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "vlf_critical_dbs", ConfigValue: strconv.FormatInt(vlfCrit, 10)},
		{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "vlf_max_count", ConfigValue: strconv.Itoa(int(vlfMax))},
	}
	if m.target.Platform != "azure_sql_db" {
		dbSnaps = append(dbSnaps,
			storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "backup_full_missing_or_stale_dbs", ConfigValue: strconv.FormatInt(fullStale, 10)},
			storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "backup_full_crit_48h_dbs", ConfigValue: strconv.FormatInt(fullCrit48, 10)},
			storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "backup_log_missing_or_stale_dbs", ConfigValue: strconv.FormatInt(logStale, 10)},
		)
	}
	_, _ = m.store.InsertConfigSnapshots(ctx, m.target.ID, "database_config", dbSnaps)

	if m.target.Platform != "azure_sql_db" {
		if dRows, err := db.QueryContext(ctx, sqlMSSQLDriveSpace); err == nil {
			minFree := 100.0
			hasDrive := false
			var low15, crit5 int64
			for dRows.Next() {
				var mount string
				var totalMB, availMB, freePct float64
				if err := dRows.Scan(&mount, &totalMB, &availMB, &freePct); err != nil {
					continue
				}
				hasDrive = true
				if freePct < minFree {
					minFree = freePct
				}
				if freePct < 5.0 {
					crit5++
				}
				if freePct < 15.0 {
					low15++
				}
			}
			_ = dRows.Close()
			if hasDrive {
				_, _ = m.store.InsertConfigSnapshots(ctx, m.target.ID, "server_properties", []storage.ConfigSnapshot{
					{TargetID: m.target.ID, Scope: "server_properties", ConfigKey: "drive_min_free_pct", ConfigValue: fmt.Sprintf("%.1f", minFree)},
					{TargetID: m.target.ID, Scope: "server_properties", ConfigKey: "drive_low_15_count", ConfigValue: strconv.FormatInt(low15, 10)},
					{TargetID: m.target.ID, Scope: "server_properties", ConfigKey: "drive_crit_5_count", ConfigValue: strconv.FormatInt(crit5, 10)},
				})
			}
		}
	}

	return CollectorResult{RowsCollected: len(out)}, rows.Err()
}

func (m *MSSQLDriver) collectHADR(ctx context.Context, db *sql.DB, now int64) (CollectorResult, error) {
	rows, err := db.QueryContext(ctx, sqlMSSQLHADRStatus)
	if err != nil {
		return CollectorResult{}, nil // AGs not configured on standalone instances.
	}
	defer func() { _ = rows.Close() }()
	var out []storage.HADRStatusRow
	for rows.Next() {
		var r storage.HADRStatusRow
		r.TsMs = now
		r.HAKind = "ag"
		if err := rows.Scan(&r.GroupName, &r.ReplicaName, &r.Role, &r.HealthState); err != nil {
			continue
		}
		out = append(out, r)
	}
	if len(out) > 0 {
		_ = storage.AppendStream(m.store.Parquet, m.target.ID, "hadr_status", out, func(r storage.HADRStatusRow) int64 { return r.TsMs })
	}
	return CollectorResult{RowsCollected: len(out)}, rows.Err()
}

func (m *MSSQLDriver) collectAgentJobs(ctx context.Context, db *sql.DB, now int64) (CollectorResult, error) {
	rows, err := db.QueryContext(ctx, sqlMSSQLRunningJobs)
	if err != nil {
		return CollectorResult{}, err
	}
	defer func() { _ = rows.Close() }()
	var out []storage.AgentJobRow
	var failedAll, failedIntegrity, failedIndexOpt int64
	for rows.Next() {
		var r storage.AgentJobRow
		r.TsMs = now
		if err := rows.Scan(&r.JobID, &r.JobName, &r.Status, &r.LastOutcome, &r.RunDurationS); err != nil {
			continue
		}
		if strings.EqualFold(r.LastOutcome, "failed") {
			failedAll++
			ln := strings.ToLower(r.JobName)
			switch {
			case strings.Contains(ln, "integrity") || strings.Contains(ln, "checkdb") || strings.Contains(ln, "dbcc"):
				failedIntegrity++
			case strings.Contains(ln, "indexoptimize") || strings.Contains(ln, "index") || strings.Contains(ln, "statistic"):
				failedIndexOpt++
			}
		}
		out = append(out, r)
	}
	if len(out) > 0 {
		_ = storage.AppendStream(m.store.Parquet, m.target.ID, "agent_jobs", out, func(r storage.AgentJobRow) int64 { return r.TsMs })
	}
	snaps := []storage.ConfigSnapshot{
		{TargetID: m.target.ID, Scope: "server_properties", ConfigKey: "failed_agent_jobs", ConfigValue: strconv.FormatInt(failedAll, 10)},
		{TargetID: m.target.ID, Scope: "server_properties", ConfigKey: "failed_integrity_jobs", ConfigValue: strconv.FormatInt(failedIntegrity, 10)},
		{TargetID: m.target.ID, Scope: "server_properties", ConfigKey: "failed_index_opt_jobs", ConfigValue: strconv.FormatInt(failedIndexOpt, 10)},
	}
	_, _ = m.store.InsertConfigSnapshots(ctx, m.target.ID, "server_properties", snaps)
	return CollectorResult{RowsCollected: len(out)}, rows.Err()
}

func (m *MSSQLDriver) collectErrorLog(ctx context.Context, db *sql.DB, now int64, redact bool) (CollectorResult, error) {
	terms := []string{"823", "824", "825", "CHECKDB found"}
	since := time.Now().UTC().Add(-7 * 24 * time.Hour)
	seen := make(map[string]bool)
	var corruptionCount, checkdbErrCount int64
	storedEvents := 0

	for i, term := range terms {
		rows, err := db.QueryContext(ctx, sqlMSSQLErrorLog, sql.Named("term", term), sql.Named("since", since))
		if err != nil {
			if i == 0 {
				return CollectorResult{SkippedReason: "permission_denied:xp_readerrorlog"}, nil
			}
			continue
		}
		scanned := 0
		for rows.Next() && scanned < 200 {
			scanned++
			var logDate time.Time
			var procInfo, text string
			if err := rows.Scan(&logDate, &procInfo, &text); err != nil {
				continue
			}
			isCorr := isMSSQLCorruptionLogLine(text)
			isCheckDB := isMSSQLCheckDBErrorLine(text)
			if !isCorr && !isCheckDB {
				continue
			}
			sum := sha256.Sum256([]byte(logDate.UTC().Format(time.RFC3339Nano) + "|" + procInfo + "|" + text))
			fp := hex.EncodeToString(sum[:])
			if seen[fp] {
				continue
			}
			seen[fp] = true
			if isCorr {
				corruptionCount++
			}
			if isCheckDB {
				checkdbErrCount++
			}
			if storedEvents >= 25 {
				continue
			}
			storedText := text
			if redact {
				storedText = security.RedactSQL(text)
			}
			summary := storedText
			if len(summary) > 240 {
				summary = summary[:240]
			}
			tsMs := logDate.UnixMilli()
			if logDate.IsZero() {
				tsMs = now
			}
			detailBytes, _ := json.Marshal(map[string]any{
				"process_info": procInfo,
				"term":         term,
				"text":         storedText,
			})
			_, _ = m.store.InsertDiagnosticEvent(ctx, storage.DiagnosticEvent{
				TargetID:    m.target.ID,
				TsMs:        tsMs,
				EventType:   "error_log",
				Severity:    "critical",
				Fingerprint: fp,
				Summary:     summary,
				DetailJSON:  string(detailBytes),
			})
			storedEvents++
		}
		_ = rows.Close()
	}

	items := []storage.ConfigSnapshot{
		{TargetID: m.target.ID, Scope: "server_properties", ConfigKey: "errorlog_corruption_events_7d", ConfigValue: strconv.FormatInt(corruptionCount, 10)},
		{TargetID: m.target.ID, Scope: "server_properties", ConfigKey: "errorlog_checkdb_errors_7d", ConfigValue: strconv.FormatInt(checkdbErrCount, 10)},
	}
	// Best-effort failed login count (last 24h, Error 18456).
	if flRows, err := db.QueryContext(ctx, sqlMSSQLErrorLog, sql.Named("term", "Login failed for user"), sql.Named("since", time.Now().UTC().Add(-24*time.Hour))); err == nil {
		var failedLogins int64
		for flRows.Next() && failedLogins < 200 {
			failedLogins++
		}
		_ = flRows.Close()
		items = append(items, storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "server_properties", ConfigKey: "failed_logins_24h", ConfigValue: strconv.FormatInt(failedLogins, 10)})
	}
	_, err := m.store.InsertConfigSnapshots(ctx, m.target.ID, "server_properties", items)
	return CollectorResult{RowsCollected: storedEvents + len(items)}, err
}

func (m *MSSQLDriver) collectDatabaseConfig(ctx context.Context, db *sql.DB) (CollectorResult, error) {
	// Best-effort AG replica awareness so secondary offload doesn't trigger false CHECKDB alarms.
	agRole := make(map[string]string)
	agPreferred := make(map[string]bool)
	var agSecondaryDBs int64
	if rows, err := db.QueryContext(ctx, sqlMSSQLDatabaseAGReplicas); err == nil {
		for rows.Next() {
			var name, role string
			var pref int
			if err := rows.Scan(&name, &role, &pref); err != nil {
				continue
			}
			key := strings.ToLower(name)
			agRole[key] = role
			agPreferred[key] = pref == 1
			if strings.EqualFold(role, "SECONDARY") {
				agSecondaryDBs++
			}
		}
		_ = rows.Close()
	}

	// Optional zero-footprint inspection of pre-existing Ola Hallengren master.dbo.CommandLog.
	olaCleanAge := make(map[string]int)
	var olaPresent bool
	var olaErrors7d, olaPhysOnly30d, olaFull30d int64
	if rows, err := db.QueryContext(ctx, sqlMSSQLOlaCommandLog); err == nil {
		for rows.Next() {
			var dbName string
			var cleanAge int
			var errs7d, phys30d, full30d int64
			if err := rows.Scan(&dbName, &cleanAge, &errs7d, &phys30d, &full30d); err != nil {
				continue
			}
			olaPresent = true
			if cleanAge >= 0 {
				olaCleanAge[strings.ToLower(dbName)] = cleanAge
			}
			olaErrors7d += errs7d
			olaPhysOnly30d += phys30d
			olaFull30d += full30d
		}
		_ = rows.Close()
	}

	// Core sys.databases integrity & configuration audit.
	rows, err := db.QueryContext(ctx, sqlMSSQLDatabaseConfig)
	if err != nil {
		return CollectorResult{}, err
	}
	defer func() { _ = rows.Close() }()

	var nonOnline, pageVerifyBad, autoShrink, autoClose, trustworthyUser, autoStatsOff int64
	var checkdbReadOnlyUnchecked, checkdbNever, checkdbStale7, checkdbStale14 int64
	checkdbMaxAge := -1

	for rows.Next() {
		var name, stateDesc, pageVerify string
		var isReadOnly, isAutoShrink, isAutoClose, isTrustworthy, ageDays, isAutoCreateStats, isAutoUpdateStats int
		if err := rows.Scan(&name, &stateDesc, &isReadOnly, &pageVerify, &isAutoShrink, &isAutoClose, &isTrustworthy, &ageDays, &isAutoCreateStats, &isAutoUpdateStats); err != nil {
			continue
		}
		isOnline := strings.EqualFold(stateDesc, "ONLINE")
		if !isOnline {
			nonOnline++
		} else if !strings.EqualFold(pageVerify, "CHECKSUM") {
			pageVerifyBad++
		}
		if isAutoShrink == 1 {
			autoShrink++
		}
		if isAutoClose == 1 {
			autoClose++
		}
		if isTrustworthy == 1 && !strings.EqualFold(name, "msdb") {
			trustworthyUser++
		}
		if !isOnline {
			continue
		}
		if isReadOnly == 1 {
			if ageDays < 0 {
				checkdbReadOnlyUnchecked++
			}
			continue
		}
		if isAutoCreateStats == 0 || isAutoUpdateStats == 0 {
			autoStatsOff++
		}
		key := strings.ToLower(name)
		if strings.EqualFold(agRole[key], "SECONDARY") && !agPreferred[key] {
			continue
		}
		effAge := ageDays
		if oa, ok := olaCleanAge[key]; ok && oa >= 0 && (effAge < 0 || oa < effAge) {
			effAge = oa
		}
		if effAge < 0 {
			checkdbNever++
			continue
		}
		if effAge > checkdbMaxAge {
			checkdbMaxAge = effAge
		}
		if effAge >= 14 {
			checkdbStale14++
		}
		if effAge >= 7 {
			checkdbStale7++
		}
	}
	if err := rows.Err(); err != nil {
		return CollectorResult{}, err
	}

	items := []storage.ConfigSnapshot{
		{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "non_online_dbs", ConfigValue: strconv.FormatInt(nonOnline, 10)},
		{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "page_verify_not_checksum_dbs", ConfigValue: strconv.FormatInt(pageVerifyBad, 10)},
		{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "auto_shrink_dbs", ConfigValue: strconv.FormatInt(autoShrink, 10)},
		{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "auto_close_dbs", ConfigValue: strconv.FormatInt(autoClose, 10)},
		{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "trustworthy_user_dbs", ConfigValue: strconv.FormatInt(trustworthyUser, 10)},
		{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "auto_stats_off_dbs", ConfigValue: strconv.FormatInt(autoStatsOff, 10)},
		{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "checkdb_readonly_unchecked_dbs", ConfigValue: strconv.FormatInt(checkdbReadOnlyUnchecked, 10)},
		{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "checkdb_never_dbs", ConfigValue: strconv.FormatInt(checkdbNever, 10)},
		{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "checkdb_stale_7d_dbs", ConfigValue: strconv.FormatInt(checkdbStale7, 10)},
		{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "checkdb_stale_14d_dbs", ConfigValue: strconv.FormatInt(checkdbStale14, 10)},
		{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "checkdb_max_age_days", ConfigValue: strconv.Itoa(checkdbMaxAge)},
		{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "ag_secondary_dbs", ConfigValue: strconv.FormatInt(agSecondaryDBs, 10)},
		{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "ola_commandlog_present", ConfigValue: strconv.FormatBool(olaPresent)},
		{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "ola_checkdb_errors_7d", ConfigValue: strconv.FormatInt(olaErrors7d, 10)},
		{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "ola_checkdb_physical_only_runs_30d", ConfigValue: strconv.FormatInt(olaPhysOnly30d, 10)},
		{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "ola_checkdb_full_runs_30d", ConfigValue: strconv.FormatInt(olaFull30d, 10)},
	}

	// Best-effort stats health (Ola dynamic modification threshold + no_recompute).
	var staleStats, noRecomputeStats int64
	if err := db.QueryRowContext(ctx, sqlMSSQLStatsHealth).Scan(&staleStats, &noRecomputeStats); err == nil {
		items = append(items,
			storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "stale_stats_count", ConfigValue: strconv.FormatInt(staleStats, 10)},
			storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "norecompute_stats_count", ConfigValue: strconv.FormatInt(noRecomputeStats, 10)},
		)
	}

	// Best-effort paused resumable index rebuilds (SQL 2017+).
	var pausedResumable, pausedResumable24h int64
	if err := db.QueryRowContext(ctx, sqlMSSQLResumableIndexes).Scan(&pausedResumable, &pausedResumable24h); err == nil {
		items = append(items,
			storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "paused_resumable_indexes", ConfigValue: strconv.FormatInt(pausedResumable, 10)},
			storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "paused_resumable_indexes_24h", ConfigValue: strconv.FormatInt(pausedResumable24h, 10)},
		)
	}

	// Best-effort index hygiene (low fill_factor, disabled indexes, large heaps).
	var lowFillFactor, disabledIndexes, largeHeaps int64
	if err := db.QueryRowContext(ctx, sqlMSSQLIndexHygiene).Scan(&lowFillFactor, &disabledIndexes, &largeHeaps); err == nil {
		items = append(items,
			storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "low_fill_factor_indexes", ConfigValue: strconv.FormatInt(lowFillFactor, 10)},
			storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "disabled_indexes", ConfigValue: strconv.FormatInt(disabledIndexes, 10)},
			storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "large_heaps", ConfigValue: strconv.FormatInt(largeHeaps, 10)},
		)
	}

	// Optional zero-footprint Ola IndexOptimize CommandLog summary (ALTER_INDEX / UPDATE_STATISTICS).
	var olaIdxPresent bool
	var olaIdxErrs7d, olaIdxRebuilds30d, olaStatsUpdates30d int64
	if err := db.QueryRowContext(ctx, sqlMSSQLOlaIndexCommandLog).Scan(&olaIdxErrs7d, &olaIdxRebuilds30d, &olaStatsUpdates30d); err == nil {
		olaIdxPresent = true
		items = append(items,
			storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "ola_index_opt_errors_7d", ConfigValue: strconv.FormatInt(olaIdxErrs7d, 10)},
			storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "ola_index_rebuilds_30d", ConfigValue: strconv.FormatInt(olaIdxRebuilds30d, 10)},
			storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "ola_stats_updates_30d", ConfigValue: strconv.FormatInt(olaStatsUpdates30d, 10)},
		)
	}
	items = append(items, storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "ola_index_opt_present", ConfigValue: strconv.FormatBool(olaIdxPresent)})

	// Best-effort identity column exhaustion audit (tinyint/smallint/int/bigint).
	var idWarn75, idCrit90 int64
	var idMaxPct float64
	if err := db.QueryRowContext(ctx, sqlMSSQLIdentityColumns).Scan(&idWarn75, &idCrit90, &idMaxPct); err == nil {
		items = append(items,
			storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "identity_warn_75_count", ConfigValue: strconv.FormatInt(idWarn75, 10)},
			storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "identity_crit_90_count", ConfigValue: strconv.FormatInt(idCrit90, 10)},
			storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "identity_max_pct", ConfigValue: fmt.Sprintf("%.2f", idMaxPct)},
		)
	}

	// Suspect pages live in msdb (unavailable on Azure SQL Database).
	if m.target.Platform != "azure_sql_db" {
		var spCount, spErrors int64
		if err := db.QueryRowContext(ctx, sqlMSSQLSuspectPages).Scan(&spCount, &spErrors); err == nil {
			items = append(items,
				storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "suspect_pages_count", ConfigValue: strconv.FormatInt(spCount, 10)},
				storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "suspect_pages_errors", ConfigValue: strconv.FormatInt(spErrors, 10)},
			)
		}
	}

	_, err = m.store.InsertConfigSnapshots(ctx, m.target.ID, "database_config", items)
	return CollectorResult{RowsCollected: len(items)}, err
}

func (m *MSSQLDriver) collectServerConfig(ctx context.Context, db *sql.DB) (CollectorResult, error) {
	rows, err := db.QueryContext(ctx, sqlMSSQLServerConfig)
	if err != nil {
		return CollectorResult{}, err
	}
	defer func() { _ = rows.Close() }()
	var items []storage.ConfigSnapshot
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			continue
		}
		items = append(items, storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "server_config", ConfigKey: k, ConfigValue: v})
	}
	_, err = m.store.InsertConfigSnapshots(ctx, m.target.ID, "server_config", items)
	return CollectorResult{RowsCollected: len(items)}, err
}

func (m *MSSQLDriver) collectTraceFlags(ctx context.Context, db *sql.DB) (CollectorResult, error) {
	rows, err := db.QueryContext(ctx, sqlMSSQLTraceFlags)
	if err != nil {
		return CollectorResult{}, err
	}
	defer func() { _ = rows.Close() }()
	var items []storage.ConfigSnapshot
	for rows.Next() {
		var flag, status, global, session int
		if err := rows.Scan(&flag, &status, &global, &session); err != nil {
			continue
		}
		items = append(items, storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "trace_flags", ConfigKey: fmt.Sprintf("TF_%d", flag), ConfigValue: fmt.Sprintf("status=%d,global=%d", status, global)})
	}
	_, err = m.store.InsertConfigSnapshots(ctx, m.target.ID, "trace_flags", items)
	return CollectorResult{RowsCollected: len(items)}, err
}

func (m *MSSQLDriver) collectMissingIndexes(ctx context.Context, db *sql.DB) (CollectorResult, error) {
	rows, err := db.QueryContext(ctx, sqlMSSQLMissingIndexes)
	if err != nil {
		return CollectorResult{}, err
	}
	defer func() { _ = rows.Close() }()
	var list []map[string]any
	for rows.Next() {
		var stmt, eq, ineq, inc string
		var seeks int64
		if err := rows.Scan(&stmt, &eq, &ineq, &inc, &seeks); err != nil {
			continue
		}
		list = append(list, map[string]any{"table": stmt, "equality_columns": eq, "inequality_columns": ineq, "included_columns": inc, "user_seeks": seeks})
	}
	b, _ := json.Marshal(list)
	return CollectorResult{RowsCollected: len(list)}, m.store.PutIndexCache(ctx, m.target.ID, "missing", string(b))
}

func (m *MSSQLDriver) collectUnusedAndDuplicateIndexes(ctx context.Context, db *sql.DB) (CollectorResult, error) {
	rows, err := db.QueryContext(ctx, sqlMSSQLUnusedIndexes)
	if err != nil {
		return CollectorResult{}, err
	}
	defer func() { _ = rows.Close() }()
	list := []map[string]any{}
	for rows.Next() {
		var tbl, idx string
		var updates int64
		var sizeMB float64
		if err := rows.Scan(&tbl, &idx, &updates, &sizeMB); err != nil {
			continue
		}
		list = append(list, map[string]any{"table": tbl, "index": idx, "scans": int64(0), "updates": updates, "size_mb": sizeMB})
	}
	if err := rows.Err(); err != nil {
		return CollectorResult{}, err
	}
	b, _ := json.Marshal(list)
	if err := m.store.PutIndexCache(ctx, m.target.ID, "unused", string(b)); err != nil {
		return CollectorResult{}, err
	}

	dupList := []map[string]any{}
	if dRows, err := db.QueryContext(ctx, sqlMSSQLDuplicateIndexes); err == nil {
		for dRows.Next() {
			var tbl, idxNames string
			var cnt int64
			var sizeMB float64
			if err := dRows.Scan(&tbl, &idxNames, &cnt, &sizeMB); err != nil {
				continue
			}
			dupList = append(dupList, map[string]any{"table": tbl, "indexes": idxNames, "count": cnt, "size_mb": sizeMB})
		}
		_ = dRows.Close()
		dbJSON, _ := json.Marshal(dupList)
		_ = m.store.PutIndexCache(ctx, m.target.ID, "duplicate", string(dbJSON))
		_, _ = m.store.InsertConfigSnapshots(ctx, m.target.ID, "database_config", []storage.ConfigSnapshot{
			{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "duplicate_index_groups", ConfigValue: strconv.Itoa(len(dupList))},
		})
	}

	return CollectorResult{RowsCollected: len(list) + len(dupList)}, nil
}

func (m *MSSQLDriver) collectServerProperties(ctx context.Context, db *sql.DB) (CollectorResult, error) {
	var prodVer, prodLvl, edition, memModel string
	var cpuCount, htRatio int
	if err := db.QueryRowContext(ctx, sqlMSSQLServerProperties).Scan(&prodVer, &prodLvl, &edition, &cpuCount, &htRatio, &memModel); err != nil {
		return CollectorResult{}, err
	}
	items := []storage.ConfigSnapshot{
		{TargetID: m.target.ID, Scope: "server_properties", ConfigKey: "product_version", ConfigValue: prodVer},
		{TargetID: m.target.ID, Scope: "server_properties", ConfigKey: "product_level", ConfigValue: prodLvl},
		{TargetID: m.target.ID, Scope: "server_properties", ConfigKey: "edition", ConfigValue: edition},
		{TargetID: m.target.ID, Scope: "server_properties", ConfigKey: "cpu_count", ConfigValue: strconv.Itoa(cpuCount)},
		{TargetID: m.target.ID, Scope: "server_properties", ConfigKey: "hyperthread_ratio", ConfigValue: strconv.Itoa(htRatio)},
		{TargetID: m.target.ID, Scope: "server_properties", ConfigKey: "sql_memory_model_desc", ConfigValue: memModel},
	}
	var totalDumps, dumps30d int64
	if err := db.QueryRowContext(ctx, sqlMSSQLMemoryDumps).Scan(&totalDumps, &dumps30d); err == nil {
		items = append(items,
			storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "server_properties", ConfigKey: "memory_dumps_total", ConfigValue: strconv.FormatInt(totalDumps, 10)},
			storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "server_properties", ConfigKey: "memory_dumps_30d", ConfigValue: strconv.FormatInt(dumps30d, 10)},
		)
	}
	var saEnabled, sysadmins, weakLogins, unencConns, expiringCerts int64
	if err := db.QueryRowContext(ctx, sqlMSSQLSecurityAudit).Scan(&saEnabled, &sysadmins, &weakLogins, &unencConns, &expiringCerts); err == nil {
		items = append(items,
			storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "server_properties", ConfigKey: "sa_enabled", ConfigValue: strconv.FormatInt(saEnabled, 10)},
			storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "server_properties", ConfigKey: "sysadmin_login_count", ConfigValue: strconv.FormatInt(sysadmins, 10)},
			storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "server_properties", ConfigKey: "weak_sql_logins", ConfigValue: strconv.FormatInt(weakLogins, 10)},
			storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "server_properties", ConfigKey: "unencrypted_connections", ConfigValue: strconv.FormatInt(unencConns, 10)},
			storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "server_properties", ConfigKey: "expiring_certs_30d", ConfigValue: strconv.FormatInt(expiringCerts, 10)},
		)
	}
	_, err := m.store.InsertConfigSnapshots(ctx, m.target.ID, "server_properties", items)
	return CollectorResult{RowsCollected: len(items)}, err
}

func (m *MSSQLDriver) collectSupportServices(ctx context.Context, db *sql.DB) (CollectorResult, error) {
	rows, err := db.QueryContext(ctx, sqlMSSQLSupportServices)
	if err != nil {
		return CollectorResult{SkippedReason: "permission_denied:dm_server_services"}, nil
	}
	defer func() { _ = rows.Close() }()
	ifiDisabled := false
	agentStopped := false
	count := 0
	for rows.Next() {
		var svcName, status, startup, ifi string
		if err := rows.Scan(&svcName, &status, &startup, &ifi); err != nil {
			continue
		}
		count++
		low := strings.ToLower(svcName)
		if strings.Contains(low, "sql server (") && strings.EqualFold(ifi, "N") {
			ifiDisabled = true
		}
		if strings.Contains(low, "agent") && !strings.EqualFold(status, "Running") {
			agentStopped = true
		}
	}
	items := []storage.ConfigSnapshot{
		{TargetID: m.target.ID, Scope: "server_properties", ConfigKey: "ifi_disabled", ConfigValue: strconv.FormatBool(ifiDisabled)},
		{TargetID: m.target.ID, Scope: "server_properties", ConfigKey: "agent_service_stopped", ConfigValue: strconv.FormatBool(agentStopped)},
	}
	_, err = m.store.InsertConfigSnapshots(ctx, m.target.ID, "server_properties", items)
	return CollectorResult{RowsCollected: count}, err
}

func (m *MSSQLDriver) collectDeadlocks(ctx context.Context, db *sql.DB, now int64, redact bool) (CollectorResult, error) {
	rows, err := db.QueryContext(ctx, sqlMSSQLDeadlocks)
	if err != nil {
		return CollectorResult{SkippedReason: "unavailable:system_health_ring_buffer"}, nil
	}
	defer func() { _ = rows.Close() }()
	stored := 0
	for rows.Next() {
		var tsStr, rawXML string
		if err := rows.Scan(&tsStr, &rawXML); err != nil || strings.TrimSpace(rawXML) == "" {
			continue
		}
		g, parseErr := ParseDeadlockXDL(rawXML, redact)
		if parseErr != nil {
			continue
		}
		sig := DeadlockSignature(g)
		tsMs := now
		if t, err := time.Parse(time.RFC3339Nano, tsStr); err == nil {
			tsMs = t.UnixMilli()
		}
		xmlOut := rawXML
		if redact {
			xmlOut = security.RedactDeadlockPayload(rawXML)
		}
		detail, _ := json.Marshal(map[string]any{"signature": sig, "processes": len(g.Processes), "resources": len(g.Resources), "xml": xmlOut})
		_, _ = m.store.InsertDiagnosticEvent(ctx, storage.DiagnosticEvent{
			TargetID:    m.target.ID,
			TsMs:        tsMs,
			EventType:   "deadlock",
			Severity:    "warning",
			Fingerprint: sig,
			Summary:     fmt.Sprintf("Deadlock (%d processes, %d resources, sig=%s)", len(g.Processes), len(g.Resources), sig),
			DetailJSON:  string(detail),
		})
		stored++
	}
	_, _ = m.store.InsertConfigSnapshots(ctx, m.target.ID, "server_properties", []storage.ConfigSnapshot{
		{TargetID: m.target.ID, Scope: "server_properties", ConfigKey: "deadlocks_recent_count", ConfigValue: strconv.Itoa(stored)},
	})
	return CollectorResult{RowsCollected: stored}, nil
}

func (m *MSSQLDriver) collectQueryStore(ctx context.Context, db *sql.DB) (CollectorResult, error) {
	var desired, actual string
	var curMB, maxMB, roReason int64
	if err := db.QueryRowContext(ctx, sqlMSSQLQueryStoreHealth).Scan(&desired, &actual, &curMB, &maxMB, &roReason); err != nil {
		return CollectorResult{SkippedReason: "unavailable:query_store"}, nil
	}
	mismatch := !strings.EqualFold(desired, "OFF") && !strings.EqualFold(desired, actual)
	items := []storage.ConfigSnapshot{
		{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "query_store_desired_state", ConfigValue: desired},
		{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "query_store_actual_state", ConfigValue: actual},
		{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "query_store_readonly_mismatch", ConfigValue: strconv.FormatBool(mismatch)},
		{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "query_store_readonly_reason", ConfigValue: strconv.FormatInt(roReason, 10)},
	}
	var regressions int64
	if err := db.QueryRowContext(ctx, sqlMSSQLTuningRecommendations).Scan(&regressions); err == nil {
		items = append(items, storage.ConfigSnapshot{TargetID: m.target.ID, Scope: "database_config", ConfigKey: "query_store_regressions", ConfigValue: strconv.FormatInt(regressions, 10)})
	}
	_, err := m.store.InsertConfigSnapshots(ctx, m.target.ID, "database_config", items)
	return CollectorResult{RowsCollected: len(items)}, err
}

func (m *MSSQLDriver) collectProcedureStats(ctx context.Context, db *sql.DB, now int64) (CollectorResult, error) {
	rows, err := db.QueryContext(ctx, sqlMSSQLProcedureStats)
	if err != nil {
		return CollectorResult{}, err
	}
	defer func() { _ = rows.Close() }()
	var out []storage.QueryStatRow
	for rows.Next() {
		var dbName, objName string
		var execs, lReads, pReads, writes int64
		var durMs, cpuMs float64
		if err := rows.Scan(&dbName, &objName, &execs, &durMs, &cpuMs, &lReads, &pReads, &writes); err != nil {
			continue
		}
		de, _, ok := m.deltas.Delta("proc:"+dbName+":"+objName, execs, now)
		if !ok || de == 0 {
			continue
		}
		out = append(out, storage.QueryStatRow{
			TsMs:               now,
			Source:             "procedure_stats",
			DatabaseName:       dbName,
			SQLHash:            security.NormalizeAndHashSQL(objName),
			ObjectName:         objName,
			ExecCountDelta:     de,
			TotalDurationMs:    durMs,
			TotalCPUMs:         cpuMs,
			TotalLogicalReads:  lReads,
			TotalPhysicalReads: pReads,
			TotalWrites:        writes,
		})
	}
	if len(out) > 0 {
		_ = storage.AppendStream(m.store.Parquet, m.target.ID, "query_stats", out, func(r storage.QueryStatRow) int64 { return r.TsMs })
	}
	return CollectorResult{RowsCollected: len(out)}, rows.Err()
}

func (m *MSSQLDriver) collectLocksAndLatches(ctx context.Context, db *sql.DB, now int64) (CollectorResult, error) {
	var out []storage.WaitStatRow
	if rows, err := db.QueryContext(ctx, sqlMSSQLLatchStats); err == nil {
		for rows.Next() {
			var lc string
			var reqs, waitMs int64
			if err := rows.Scan(&lc, &reqs, &waitMs); err != nil {
				continue
			}
			dr, _, okR := m.deltas.Delta("lt_r:"+lc, reqs, now)
			dw, _, okW := m.deltas.Delta("lt_w:"+lc, waitMs, now)
			if (!okR && !okW) || (dr == 0 && dw == 0) {
				continue
			}
			out = append(out, storage.WaitStatRow{
				TsMs:              now,
				WaitType:          lc,
				WaitCategory:      "Latch",
				WaitingTasksDelta: dr,
				WaitTimeMsDelta:   dw,
			})
		}
		_ = rows.Close()
	}
	if len(out) > 0 {
		_ = storage.AppendStream(m.store.Parquet, m.target.ID, "wait_stats", out, func(r storage.WaitStatRow) int64 { return r.TsMs })
	}

	var allocTasks int64
	if tRows, err := db.QueryContext(ctx, sqlMSSQLTempDBContention); err == nil {
		for tRows.Next() {
			var wt, res string
			if err := tRows.Scan(&wt, &res); err != nil {
				continue
			}
			if ClassifyTempDBWaitResource(wt, res) != "" {
				allocTasks++
			}
		}
		_ = tRows.Close()
	}
	_, _ = m.store.InsertConfigSnapshots(ctx, m.target.ID, "server_properties", []storage.ConfigSnapshot{
		{TargetID: m.target.ID, Scope: "server_properties", ConfigKey: "tempdb_allocation_contention_tasks", ConfigValue: strconv.FormatInt(allocTasks, 10)},
	})
	return CollectorResult{RowsCollected: len(out) + int(allocTasks)}, nil
}

func (m *MSSQLDriver) FetchSQLText(ctx context.Context, sqlHash string, redact bool) (string, string, error) {
	entry, err := m.store.GetSQLText(ctx, m.target.ID, sqlHash)
	if err != nil {
		return "", "", err
	}
	if redact {
		return security.RedactSQL(entry.SQLText), entry.DatabaseName, nil
	}
	return entry.SQLText, entry.DatabaseName, nil
}

func (m *MSSQLDriver) FetchPlan(ctx context.Context, sqlHash string, actual, redact bool) (*storage.QueryPlan, error) {
	kind := "estimated"
	if actual {
		kind = "actual"
	}
	p := storage.QueryPlan{
		TargetID:           m.target.ID,
		SQLHash:            sqlHash,
		PlanHash:           "pending",
		CapturedAtMs:       time.Now().UnixMilli(),
		PlanKind:           kind,
		PlanFormat:         "mssql_xml",
		CompiledParamsJSON: "[]",
		PlanPayload:        "<ShowPlanXML xmlns=\"http://schemas.microsoft.com/sqlserver/2004/07/showplan\"></ShowPlanXML>",
	}
	if redact {
		p.PlanPayload = security.RedactPlanPayload(p.PlanPayload)
		p.CompiledParamsJSON = security.RedactParamsJSON(p.CompiledParamsJSON)
	}
	id, err := m.store.InsertQueryPlan(ctx, p)
	if err != nil {
		return nil, err
	}
	p.ID = id
	return &p, nil
}

func (m *MSSQLDriver) FetchFragmentation(ctx context.Context) ([]FragmentationRow, error) {
	db, err := m.openDB(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()
	rows, err := db.QueryContext(ctx, sqlMSSQLFragmentation)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []FragmentationRow
	for rows.Next() {
		var r FragmentationRow
		if err := rows.Scan(&r.DatabaseName, &r.TableName, &r.IndexName, &r.FragPct, &r.PageCount); err != nil {
			continue
		}
		out = append(out, r)
	}
	if len(out) == 0 && rows.Err() != nil {
		return nil, errors.New("fragmentation scan failed")
	}
	return out, rows.Err()
}

func (m *MSSQLDriver) collectTableGrowth(ctx context.Context, db *sql.DB, now int64) (CollectorResult, error) {
	rows, err := db.QueryContext(ctx, sqlMSSQLTableGrowth)
	if err != nil {
		return CollectorResult{}, err
	}
	defer func() { _ = rows.Close() }()
	var out []storage.TableGrowthRow
	for rows.Next() {
		var r storage.TableGrowthRow
		r.TsMs = now
		if err := rows.Scan(&r.DatabaseName, &r.SchemaName, &r.TableName, &r.RowCount, &r.ReservedMB, &r.DataMB, &r.IndexMB, &r.UnusedMB); err != nil {
			continue
		}
		key := "mssql:tg:" + r.DatabaseName + "." + r.SchemaName + "." + r.TableName
		if d, _, ok := m.deltas.Delta(key+":rows", r.RowCount, now); ok {
			r.RowsDelta = d
		}
		resMilli := int64(r.ReservedMB * 1000)
		if d, _, ok := m.deltas.Delta(key+":res_mb", resMilli, now); ok {
			r.ReservedMBDelta = float64(d) / 1000.0
		}
		out = append(out, r)
	}
	if len(out) > 0 {
		if err := storage.AppendStream(m.store.Parquet, m.target.ID, "table_growth", out, func(r storage.TableGrowthRow) int64 { return r.TsMs }); err != nil {
			return CollectorResult{}, err
		}
	}
	return CollectorResult{RowsCollected: len(out)}, rows.Err()
}

func (m *MSSQLDriver) collectSchemaObjects(ctx context.Context, db *sql.DB) (CollectorResult, error) {
	rows, err := db.QueryContext(ctx, sqlMSSQLSchemaObjects)
	if err != nil {
		return CollectorResult{}, err
	}
	defer func() { _ = rows.Close() }()
	seen := make(map[string]bool)
	var items []storage.ConfigSnapshot
	for rows.Next() {
		var dbName, schemaName, objType, objName, modISO string
		if err := rows.Scan(&dbName, &schemaName, &objType, &objName, &modISO); err != nil {
			continue
		}
		entity := dbName + "." + schemaName
		key := objType + ":" + objName
		seen[entity+"|"+key] = true
		items = append(items, storage.ConfigSnapshot{
			TargetID:    m.target.ID,
			Scope:       "schema_object",
			EntityName:  entity,
			ConfigKey:   key,
			ConfigValue: modISO,
		})
	}
	if err := rows.Err(); err != nil {
		return CollectorResult{}, err
	}
	if prev, err := m.store.ListLatestConfigSnapshots(ctx, m.target.ID); err == nil {
		for _, p := range prev {
			if p.Scope != "schema_object" || p.ConfigValue == "DROPPED" {
				continue
			}
			if !seen[p.EntityName+"|"+p.ConfigKey] {
				items = append(items, storage.ConfigSnapshot{
					TargetID:    m.target.ID,
					Scope:       "schema_object",
					EntityName:  p.EntityName,
					ConfigKey:   p.ConfigKey,
					ConfigValue: "DROPPED",
				})
			}
		}
	}
	if len(items) > 0 {
		if _, err := m.store.InsertConfigSnapshots(ctx, m.target.ID, "schema_object", items); err != nil {
			return CollectorResult{}, err
		}
	}
	return CollectorResult{RowsCollected: len(seen)}, nil
}

func (m *MSSQLDriver) collectIndexUsageHistory(ctx context.Context, db *sql.DB, now int64) (CollectorResult, error) {
	rows, err := db.QueryContext(ctx, sqlMSSQLIndexUsageHistory)
	if err != nil {
		return CollectorResult{}, err
	}
	defer func() { _ = rows.Close() }()
	var out []storage.IndexUsageRow
	for rows.Next() {
		var r storage.IndexUsageRow
		var seeks, scans, lookups, updates int64
		r.TsMs = now
		if err := rows.Scan(&r.DatabaseName, &r.SchemaName, &r.TableName, &r.IndexName, &seeks, &scans, &lookups, &updates, &r.SizeMB); err != nil {
			continue
		}
		r.TotalReads = seeks + scans + lookups
		r.TotalWrites = updates
		key := "mssql:iu:" + r.DatabaseName + "." + r.SchemaName + "." + r.TableName + "." + r.IndexName
		if d, _, ok := m.deltas.Delta(key+":seeks", seeks, now); ok {
			r.SeeksDelta = d
		}
		if d, _, ok := m.deltas.Delta(key+":scans", scans, now); ok {
			r.ScansDelta = d
		}
		if d, _, ok := m.deltas.Delta(key+":lookups", lookups, now); ok {
			r.LookupsDelta = d
		}
		if d, _, ok := m.deltas.Delta(key+":reads", r.TotalReads, now); ok {
			r.ReadsDelta = d
		}
		if d, _, ok := m.deltas.Delta(key+":writes", updates, now); ok {
			r.WritesDelta = d
		}
		out = append(out, r)
	}
	if len(out) > 0 {
		if err := storage.AppendStream(m.store.Parquet, m.target.ID, "index_usage_history", out, func(r storage.IndexUsageRow) int64 { return r.TsMs }); err != nil {
			return CollectorResult{}, err
		}
	}
	return CollectorResult{RowsCollected: len(out)}, rows.Err()
}
