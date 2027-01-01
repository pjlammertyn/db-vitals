package collectors

import (
	"context"
	"strings"
	"sync"
	"time"

	"db-vitals/server/internal/storage"
)

// CollectorAppName identifies every read-only collector connection to target databases.
const CollectorAppName = "db-vitals"

func clampPct(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

// CollectorSpec defines tier metadata and default schedule for each read-only collector.
type CollectorSpec struct {
	Name      string
	Tier      int
	IntervalS int
	TimeoutMs int
	RunAtHHMM string
	SpreadM   int
}

// AllCollectorSpecs matches docs/collectors.md §2.
var AllCollectorSpecs = []CollectorSpec{
	// Tier 1: ASH Sampler (1s, 500ms timeout)
	{Name: "ash_sampler", Tier: 1, IntervalS: 1, TimeoutMs: 500},
	// Tier 2: Live Overview Snapshot (5s, 3s timeout)
	{Name: "overview_snapshot", Tier: 2, IntervalS: 5, TimeoutMs: 3000},
	// Tier 3: High-Res Performance (1m, 5s timeout)
	{Name: "wait_stats", Tier: 3, IntervalS: 60, TimeoutMs: 5000},
	{Name: "perfmon_stats", Tier: 3, IntervalS: 60, TimeoutMs: 5000},
	{Name: "file_io_stats", Tier: 3, IntervalS: 60, TimeoutMs: 5000},
	{Name: "tempdb_stats", Tier: 3, IntervalS: 60, TimeoutMs: 5000},
	{Name: "memory_grants", Tier: 3, IntervalS: 60, TimeoutMs: 5000},
	{Name: "locks_and_latches", Tier: 3, IntervalS: 60, TimeoutMs: 5000},
	{Name: "session_stats", Tier: 3, IntervalS: 60, TimeoutMs: 5000},
	{Name: "host_telemetry", Tier: 3, IntervalS: 60, TimeoutMs: 5000},
	// Tier 4: Deep Telemetry (5m, 10s timeout)
	{Name: "query_stats", Tier: 4, IntervalS: 300, TimeoutMs: 10000},
	{Name: "procedure_stats", Tier: 4, IntervalS: 300, TimeoutMs: 10000},
	{Name: "query_store", Tier: 4, IntervalS: 300, TimeoutMs: 10000},
	{Name: "memory_clerks", Tier: 4, IntervalS: 300, TimeoutMs: 10000},
	{Name: "deadlocks", Tier: 4, IntervalS: 300, TimeoutMs: 10000},
	{Name: "blocked_process_report", Tier: 4, IntervalS: 300, TimeoutMs: 10000},
	{Name: "running_jobs", Tier: 4, IntervalS: 300, TimeoutMs: 10000},
	{Name: "hadr_status", Tier: 4, IntervalS: 300, TimeoutMs: 10000},
	{Name: "support_services", Tier: 4, IntervalS: 300, TimeoutMs: 10000},
	{Name: "error_log", Tier: 4, IntervalS: 300, TimeoutMs: 10000},
	{Name: "database_space", Tier: 4, IntervalS: 300, TimeoutMs: 10000},
	{Name: "table_growth", Tier: 4, IntervalS: 300, TimeoutMs: 10000},
	{Name: "schema_objects", Tier: 4, IntervalS: 300, TimeoutMs: 10000},
	{Name: "index_usage_history", Tier: 4, IntervalS: 300, TimeoutMs: 10000},
	// Tier 5: Audit & Capacity (daily, run_at + spread < 60m, 30s timeout)
	{Name: "server_config", Tier: 5, IntervalS: 86400, TimeoutMs: 30000, RunAtHHMM: "01:00", SpreadM: 60},
	{Name: "database_config", Tier: 5, IntervalS: 86400, TimeoutMs: 30000, RunAtHHMM: "01:00", SpreadM: 60},
	{Name: "trace_flags", Tier: 5, IntervalS: 86400, TimeoutMs: 30000, RunAtHHMM: "01:00", SpreadM: 60},
	{Name: "server_properties", Tier: 5, IntervalS: 86400, TimeoutMs: 30000, RunAtHHMM: "01:00", SpreadM: 60},
	{Name: "default_trace", Tier: 5, IntervalS: 86400, TimeoutMs: 30000, RunAtHHMM: "01:00", SpreadM: 60},
	{Name: "missing_indexes", Tier: 5, IntervalS: 86400, TimeoutMs: 30000, RunAtHHMM: "01:00", SpreadM: 60},
	{Name: "unused_duplicate_indexes", Tier: 5, IntervalS: 86400, TimeoutMs: 30000, RunAtHHMM: "01:00", SpreadM: 60},
	{Name: "health_check_rules", Tier: 5, IntervalS: 86400, TimeoutMs: 30000, RunAtHHMM: "02:00", SpreadM: 60},
}

func SpecByName(name string) (CollectorSpec, bool) {
	for _, s := range AllCollectorSpecs {
		if s.Name == name {
			return s, true
		}
	}
	return CollectorSpec{}, false
}

// PoisonWaits are critical waits that trigger immediate alerting per docs/alerting-and-mcp.md.
var PoisonWaits = map[string]bool{
	"THREADPOOL":                       true,
	"RESOURCE_SEMAPHORE":               true,
	"RESOURCE_SEMAPHORE_QUERY_COMPILE": true,
	"CMEMTHREAD":                       false,
	"IO_COMPLETION_POISON":             false,
}

// BenignWaits are background idle waits excluded by default from wait stats views.
var BenignWaits = map[string]bool{
	"BROKER_EVENTHANDLER":                true,
	"BROKER_RECEIVE_WAITFOR":             true,
	"BROKER_TASK_STOP":                   true,
	"BROKER_TO_FLUSH":                    true,
	"BROKER_TRANSMITTER":                 true,
	"CHECKPOINT_QUEUE":                   true,
	"CLR_AUTO_EVENT":                     true,
	"CLR_MANUAL_EVENT":                   true,
	"DBMIRROR_EVENTS_QUEUE":              true,
	"DIRTY_PAGE_POLL":                    true,
	"DISPATCHER_QUEUE_SEMAPHORE":         true,
	"FT_IFTS_SCHEDULER_IDLE_WAIT":        true,
	"HADR_FILESTREAM_IOMGR_IOCOMPLETION": true,
	"HADR_WORK_QUEUE":                    true,
	"LAZYWRITER_SLEEP":                   true,
	"LOGMGR_QUEUE":                       true,
	"ONDEMAND_TASK_QUEUE":                true,
	"PARALLEL_REDO_DRAIN_WORKER":         true,
	"PARALLEL_REDO_WORKER_WAIT_WORK":     true,
	"REQUEST_FOR_DEADLOCK_SEARCH":        true,
	"RESOURCE_QUEUE":                     true,
	"SERVER_IDLE_CHECK":                  true,
	"SLEEP_TASK":                         true,
	"SQLTRACE_BUFFER_FLUSH":              true,
	"SQLTRACE_INCREMENTAL_FLUSH_SLEEP":   true,
	"WAITFOR":                            true,
	"XE_DISPATCHER_WAIT":                 true,
	"XE_TIMER_EVENT":                     true,
}

func IsPoisonWait(waitType string) bool {
	return PoisonWaits[strings.ToUpper(strings.TrimSpace(waitType))]
}

func IsBenignWait(waitType string) bool {
	return BenignWaits[strings.ToUpper(strings.TrimSpace(waitType))]
}

// ClassifyWait maps MSSQL wait_type or PostgreSQL wait_event_type to the 7 ASH categories.
func ClassifyWait(waitType string) string {
	u := strings.ToUpper(strings.TrimSpace(waitType))
	switch {
	case u == "" || u == "CPU" || u == "SOS_SCHEDULER_YIELD" || u == "CXPACKET" || u == "CXCONSUMER":
		return "CPU"
	case strings.HasPrefix(u, "LCK_") || u == "LOCK":
		return "Lock"
	case strings.HasPrefix(u, "PAGEIOLATCH") || strings.HasPrefix(u, "WRITELOG") || strings.HasPrefix(u, "IO_") || u == "IO" || strings.HasPrefix(u, "ASYNC_IO"):
		return "IO"
	case strings.HasPrefix(u, "ASYNC_NETWORK") || u == "CLIENT" || u == "NETWORK":
		return "Network"
	case strings.HasPrefix(u, "RESOURCE_SEMAPHORE") || strings.HasPrefix(u, "MEMORY") || u == "CMEMTHREAD":
		return "Memory"
	case strings.HasPrefix(u, "LATCH_") || strings.HasPrefix(u, "PAGELATCH") || u == "LWLOCK":
		return "Latch"
	default:
		return "Other"
	}
}

// PlatformSkipReason implements the Cloud Platform Auto-Detection Matrix (docs/collectors.md §3).
func PlatformSkipReason(engine, platform, collector string) string {
	if engine == "postgres" {
		switch collector {
		case "procedure_stats", "query_store", "blocked_process_report",
			"running_jobs", "support_services", "trace_flags", "default_trace":
			return "engine_unsupported:postgres"
		}
		return ""
	}
	switch platform {
	case "azure_sql_db":
		switch collector {
		case "running_jobs", "trace_flags", "default_trace", "support_services", "error_log":
			return "platform_unsupported:azure_sql_db"
		}
	case "azure_sql_mi":
		switch collector {
		case "default_trace", "support_services":
			return "platform_unsupported:azure_sql_mi"
		}
	case "aws_rds":
		switch collector {
		case "trace_flags", "default_trace", "support_services":
			return "platform_unsupported:aws_rds"
		}
	}
	return ""
}

// TestResult describes read-only connectivity & permission check results.
type TestResult struct {
	OK        bool     `json:"ok"`
	Engine    string   `json:"engine"`
	Platform  string   `json:"platform"`
	Version   string   `json:"version"`
	TLSMode   string   `json:"tls_mode"`
	LatencyMs int64    `json:"latency_ms"`
	Warnings  []string `json:"warnings,omitempty"`
	Error     string   `json:"error,omitempty"`
}

// CollectorResult summarizes a single collector execution.
type CollectorResult struct {
	RowsCollected int
	SkippedReason string
	Snapshot      *storage.Snapshot
	Payload       any
}

// FragmentationRow holds bounded on-demand index fragmentation info.
type FragmentationRow struct {
	DatabaseName string  `json:"database_name"`
	TableName    string  `json:"table_name"`
	IndexName    string  `json:"index_name"`
	FragPct      float64 `json:"frag_pct"`
	PageCount    int64   `json:"page_count"`
}

// DBDriver abstracts strictly read-only SQL Server & PostgreSQL collection.
type DBDriver interface {
	TestConnection(ctx context.Context) TestResult
	DetectPlatform(ctx context.Context) string
	RunCollector(ctx context.Context, name string, redact bool) (CollectorResult, error)
	FetchSQLText(ctx context.Context, sqlHash string, redact bool) (string, string, error)
	FetchPlan(ctx context.Context, sqlHash string, actual, redact bool) (*storage.QueryPlan, error)
	FetchFragmentation(ctx context.Context) ([]FragmentationRow, error)
}

// DeltaTracker stores previous cumulative counters to compute per-interval deltas safely in memory.
type DeltaTracker struct {
	mu      sync.Mutex
	values  map[string]int64
	timesMs map[string]int64
}

func NewDeltaTracker() *DeltaTracker {
	return &DeltaTracker{
		values:  make(map[string]int64),
		timesMs: make(map[string]int64),
	}
}

func (d *DeltaTracker) Delta(key string, cur int64, nowMs int64) (delta int64, dtSec float64, hasPrev bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	prev, ok := d.values[key]
	prevTs := d.timesMs[key]
	d.values[key] = cur
	d.timesMs[key] = nowMs
	if !ok || cur < prev || nowMs <= prevTs {
		return 0, 0, false
	}
	return cur - prev, float64(nowMs-prevTs) / 1000.0, true
}

func elapsedMs(start time.Time) int64 {
	return time.Since(start).Milliseconds()
}
