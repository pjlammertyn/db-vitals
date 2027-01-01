package storage

// Payload size bounds per docs/api-and-security.md §2.
const (
	MaxSnapshotPayloadBytes = 128 * 1024
	MaxEventDetailBytes     = 256 * 1024
	MaxSQLTextBytes         = 32 * 1024
	MaxPlanPayloadBytes     = 2 * 1024 * 1024
	MaxASHRingPerTarget     = 10000
	HotSnapshotWindowMs     = 3600 * 1000
	MaxRawHistoryWindowMs   = 6 * 3600 * 1000
)

// SQLite operational models.

type TargetGroup struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	CreatedAt   int64  `json:"created_at"`
}

type Target struct {
	ID                 string `json:"id"`
	GroupID            string `json:"group_id,omitempty"`
	Name               string `json:"name"`
	Engine             string `json:"engine"`
	Platform           string `json:"platform"`
	DSNEnvVar          string `json:"dsn_env_var"`
	TLSMode            string `json:"tls_mode"`
	HostTelemetryKind  string `json:"host_telemetry_kind"`
	HostEndpoint       string `json:"host_endpoint"`
	HostCredEnvVar     string `json:"host_cred_env_var"`
	HostKeyFingerprint string `json:"host_key_fingerprint"`
	PollIntervalS      int    `json:"poll_interval_s"`
	Enabled            bool   `json:"enabled"`
	CreatedAt          int64  `json:"created_at"`
}

type CollectorSchedule struct {
	TargetID      string  `json:"target_id"`
	CollectorName string  `json:"collector_name"`
	Enabled       bool    `json:"enabled"`
	IntervalS     int     `json:"interval_s"`
	RunAtHHMM     *string `json:"run_at_hhmm,omitempty"`
	SpreadMaxM    int     `json:"spread_max_m"`
	TimeoutMs     int     `json:"timeout_ms"`
}

type CollectorRun struct {
	ID            int64  `json:"id"`
	TargetID      string `json:"target_id"`
	CollectorName string `json:"collector_name"`
	StartedAtMs   int64  `json:"started_at_ms"`
	DurationMs    int64  `json:"duration_ms"`
	Status        string `json:"status"`
	RowsCollected int    `json:"rows_collected"`
	ErrorCode     string `json:"error_code"`
	ErrorMessage  string `json:"error_message"`
}

type AlarmTemplate struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Engine    string `json:"engine"`
	RulesJSON string `json:"rules_json"`
	IsDefault bool   `json:"is_default"`
	CreatedAt int64  `json:"created_at"`
}

type Threshold struct {
	TargetID   string  `json:"target_id"`
	Metric     string  `json:"metric"`
	Comparator string  `json:"comparator"`
	WarnValue  float64 `json:"warn_value"`
	CritValue  float64 `json:"crit_value"`
	DurationS  int     `json:"duration_s"`
	Enabled    bool    `json:"enabled"`
}

type BlackoutWindow struct {
	ID        string `json:"id"`
	TargetID  string `json:"target_id,omitempty"`
	Name      string `json:"name"`
	DayOfWeek *int   `json:"day_of_week,omitempty"`
	CronExpr  string `json:"cron_expr"`
	StartHHMM string `json:"start_hhmm"`
	DurationM int    `json:"duration_m"`
	Timezone  string `json:"timezone"`
	Enabled   bool   `json:"enabled"`
}

type Alarm struct {
	ID             int64    `json:"id"`
	TargetID       string   `json:"target_id"`
	AlarmKey       string   `json:"alarm_key"`
	Category       string   `json:"category"`
	Severity       string   `json:"severity"`
	State          string   `json:"state"`
	FirstSeenMs    int64    `json:"first_seen_ms"`
	LastSeenMs     int64    `json:"last_seen_ms"`
	ResolvedAtMs   *int64   `json:"resolved_at_ms,omitempty"`
	SnoozedUntilMs *int64   `json:"snoozed_until_ms,omitempty"`
	AckNote        string   `json:"ack_note"`
	MetricValue    *float64 `json:"metric_value,omitempty"`
	ThresholdValue *float64 `json:"threshold_value,omitempty"`
	BaselineValue  *float64 `json:"baseline_value,omitempty"`
	Summary        string   `json:"summary"`
	DetailJSON     string   `json:"detail_json"`
}

type NotificationChannel struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Kind         string `json:"kind"`
	Endpoint     string `json:"endpoint"`
	SecretEnvVar string `json:"secret_env_var"`
	MinSeverity  string `json:"min_severity"`
	Enabled      bool   `json:"enabled"`
	ConfigJSON   string `json:"config_json"`
}

type Baseline struct {
	TargetID    string  `json:"target_id"`
	Metric      string  `json:"metric"`
	DayOfWeek   int     `json:"day_of_week"`
	HourOfDay   int     `json:"hour_of_day"`
	SampleCount int     `json:"sample_count"`
	MeanVal     float64 `json:"mean_val"`
	StddevVal   float64 `json:"stddev_val"`
	P50Val      float64 `json:"p50_val"`
	P95Val      float64 `json:"p95_val"`
	P99Val      float64 `json:"p99_val"`
	UpdatedAtMs int64   `json:"updated_at_ms"`
}

type Snapshot struct {
	ID                  int64    `json:"id"`
	TargetID            string   `json:"target_id"`
	TsMs                int64    `json:"ts_ms"`
	CPUPct              float64  `json:"cpu_pct"`
	HostCPUPct          *float64 `json:"host_cpu_pct,omitempty"`
	MemUsedPct          float64  `json:"mem_used_pct"`
	PLESec              *float64 `json:"ple_sec,omitempty"`
	BufferHitRatio      *float64 `json:"buffer_hit_ratio,omitempty"`
	ActiveSessions      int      `json:"active_sessions"`
	BlockedCount        int      `json:"blocked_count"`
	MaxBlockSec         float64  `json:"max_block_sec"`
	IOReadStallMs       float64  `json:"io_read_stall_ms"`
	IOWriteStallMs      float64  `json:"io_write_stall_ms"`
	BatchReqSec         float64  `json:"batch_req_sec"`
	TempDBUsedMB        *float64 `json:"tempdb_used_mb,omitempty"`
	MemoryGrantsPending int      `json:"memory_grants_pending"`
	PayloadJSON         string   `json:"payload_json"`
}

type SQLEntry struct {
	TargetID     string `json:"target_id"`
	SQLHash      string `json:"sql_hash"`
	SQLText      string `json:"sql_text"`
	DatabaseName string `json:"database_name"`
	FirstSeenMs  int64  `json:"first_seen_ms"`
	LastSeenMs   int64  `json:"last_seen_ms"`
}

type QueryPlan struct {
	ID                 int64  `json:"id"`
	TargetID           string `json:"target_id"`
	SQLHash            string `json:"sql_hash"`
	PlanHash           string `json:"plan_hash"`
	CapturedAtMs       int64  `json:"captured_at_ms"`
	PlanKind           string `json:"plan_kind"`
	PlanFormat         string `json:"plan_format"`
	CompiledParamsJSON string `json:"compiled_params_json"`
	PlanPayload        string `json:"plan_payload,omitempty"`
}

type DiagnosticEvent struct {
	ID          int64  `json:"id"`
	TargetID    string `json:"target_id"`
	TsMs        int64  `json:"ts_ms"`
	EventType   string `json:"event_type"`
	Severity    string `json:"severity"`
	Fingerprint string `json:"fingerprint"`
	Summary     string `json:"summary"`
	DetailJSON  string `json:"detail_json"`
}

type ConfigSnapshot struct {
	ID          int64   `json:"id"`
	TargetID    string  `json:"target_id"`
	TsMs        int64   `json:"ts_ms"`
	Scope       string  `json:"scope"`
	EntityName  string  `json:"entity_name"`
	ConfigKey   string  `json:"config_key"`
	ConfigValue string  `json:"config_value"`
	PrevValue   *string `json:"prev_value,omitempty"`
}

type HealthCheck struct {
	ID             int64   `json:"id"`
	TargetID       string  `json:"target_id"`
	TsMs           int64   `json:"ts_ms"`
	Category       string  `json:"category"`
	RuleID         string  `json:"rule_id"`
	Severity       string  `json:"severity"`
	ScoreImpact    float64 `json:"score_impact"`
	Title          string  `json:"title"`
	Finding        string  `json:"finding"`
	Recommendation string  `json:"recommendation"`
}

type FinOpsProfile struct {
	TargetID          string  `json:"target_id"`
	Provider          string  `json:"provider"`
	TierSKU           string  `json:"tier_sku"`
	VCores            float64 `json:"vcores"`
	StorageGB         float64 `json:"storage_gb"`
	MonthlyComputeUSD float64 `json:"monthly_compute_usd"`
	MonthlyStorageUSD float64 `json:"monthly_storage_usd"`
	Currency          string  `json:"currency"`
	UpdatedAtMs       int64   `json:"updated_at_ms"`
}

type AuditLogEntry struct {
	ID           int64  `json:"id"`
	TsMs         int64  `json:"ts_ms"`
	Actor        string `json:"actor"`
	SourceIP     string `json:"source_ip"`
	Action       string `json:"action"`
	ResourceType string `json:"resource_type"`
	ResourceID   string `json:"resource_id"`
	Outcome      string `json:"outcome"`
	DetailJSON   string `json:"detail_json"`
}

// 13 cold Zstd Parquet streams matching docs/storage.md §2.

type ParquetSnapshot struct {
	TargetID            string  `parquet:"target_id,dict" json:"target_id"`
	TsMs                int64   `parquet:"ts_ms,delta" json:"ts_ms"`
	CPUPct              float64 `parquet:"cpu_pct" json:"cpu_pct"`
	HostCPUPct          float64 `parquet:"host_cpu_pct,optional" json:"host_cpu_pct,omitempty"`
	MemUsedPct          float64 `parquet:"mem_used_pct" json:"mem_used_pct"`
	PLESec              float64 `parquet:"ple_sec,optional" json:"ple_sec,omitempty"`
	BufferHitRatio      float64 `parquet:"buffer_hit_ratio,optional" json:"buffer_hit_ratio,omitempty"`
	ActiveSessions      int32   `parquet:"active_sessions" json:"active_sessions"`
	BlockedCount        int32   `parquet:"blocked_count" json:"blocked_count"`
	MaxBlockSec         float64 `parquet:"max_block_sec" json:"max_block_sec"`
	IOReadStallMs       float64 `parquet:"io_read_stall_ms" json:"io_read_stall_ms"`
	IOWriteStallMs      float64 `parquet:"io_write_stall_ms" json:"io_write_stall_ms"`
	BatchReqSec         float64 `parquet:"batch_req_sec" json:"batch_req_sec"`
	TempDBUsedMB        float64 `parquet:"tempdb_used_mb,optional" json:"tempdb_used_mb,omitempty"`
	MemoryGrantsPending int32   `parquet:"memory_grants_pending" json:"memory_grants_pending"`
	PayloadJSON         string  `parquet:"payload_json,zstd" json:"payload_json"`
}

type AshSample struct {
	TsMs         int64   `parquet:"ts_ms,delta" json:"ts_ms"`
	SessionID    int32   `parquet:"session_id" json:"session_id"`
	BlockingPID  int32   `parquet:"blocking_pid" json:"blocking_pid"`
	SQLHash      string  `parquet:"sql_hash,dict" json:"sql_hash"`
	WaitCategory string  `parquet:"wait_category,dict" json:"wait_category"`
	WaitEvent    string  `parquet:"wait_event,dict" json:"wait_event"`
	DatabaseName string  `parquet:"database_name,dict" json:"database_name"`
	LoginName    string  `parquet:"login_name,dict" json:"login_name"`
	AppName      string  `parquet:"app_name,dict" json:"app_name"`
	HostName     string  `parquet:"host_name,dict" json:"host_name"`
	DurationMs   int64   `parquet:"duration_ms" json:"duration_ms"`
	CPUMs        int64   `parquet:"cpu_ms" json:"cpu_ms"`
	LogicalReads int64   `parquet:"logical_reads" json:"logical_reads"`
	TempDBMB     float64 `parquet:"tempdb_mb" json:"tempdb_mb"`
	MemGrantKB   int64   `parquet:"mem_grant_kb" json:"mem_grant_kb"`
}

type WaitStatRow struct {
	TsMs              int64  `parquet:"ts_ms,delta" json:"ts_ms"`
	WaitType          string `parquet:"wait_type,dict" json:"wait_type"`
	WaitCategory      string `parquet:"wait_category,dict" json:"wait_category"`
	IsPoison          bool   `parquet:"is_poison" json:"is_poison"`
	WaitingTasksDelta int64  `parquet:"waiting_tasks_delta" json:"waiting_tasks_delta"`
	WaitTimeMsDelta   int64  `parquet:"wait_time_ms_delta" json:"wait_time_ms_delta"`
	SignalWaitMsDelta int64  `parquet:"signal_wait_ms_delta" json:"signal_wait_ms_delta"`
}

type PerfmonCounterRow struct {
	TsMs         int64   `parquet:"ts_ms,delta" json:"ts_ms"`
	ObjectName   string  `parquet:"object_name,dict" json:"object_name"`
	CounterName  string  `parquet:"counter_name,dict" json:"counter_name"`
	InstanceName string  `parquet:"instance_name,dict" json:"instance_name"`
	CntrValue    int64   `parquet:"cntr_value" json:"cntr_value"`
	DeltaPerSec  float64 `parquet:"delta_per_sec" json:"delta_per_sec"`
}

type FileIORow struct {
	TsMs              int64   `parquet:"ts_ms,delta" json:"ts_ms"`
	DatabaseName      string  `parquet:"database_name,dict" json:"database_name"`
	FileID            int32   `parquet:"file_id" json:"file_id"`
	FileType          string  `parquet:"file_type,dict" json:"file_type"`
	PhysicalName      string  `parquet:"physical_name,dict" json:"physical_name"`
	ReadsDelta        int64   `parquet:"reads_delta" json:"reads_delta"`
	WritesDelta       int64   `parquet:"writes_delta" json:"writes_delta"`
	ReadBytesDelta    int64   `parquet:"read_bytes_delta" json:"read_bytes_delta"`
	WriteBytesDelta   int64   `parquet:"write_bytes_delta" json:"write_bytes_delta"`
	ReadStallMsDelta  float64 `parquet:"read_stall_ms_delta" json:"read_stall_ms_delta"`
	WriteStallMsDelta float64 `parquet:"write_stall_ms_delta" json:"write_stall_ms_delta"`
	SizeMB            float64 `parquet:"size_mb" json:"size_mb"`
}

type TempDBStatRow struct {
	TsMs              int64   `parquet:"ts_ms,delta" json:"ts_ms"`
	UserObjectsMB     float64 `parquet:"user_objects_mb" json:"user_objects_mb"`
	InternalObjectsMB float64 `parquet:"internal_objects_mb" json:"internal_objects_mb"`
	VersionStoreMB    float64 `parquet:"version_store_mb" json:"version_store_mb"`
	UnallocatedMB     float64 `parquet:"unallocated_mb" json:"unallocated_mb"`
	MixedExtentsMB    float64 `parquet:"mixed_extents_mb" json:"mixed_extents_mb"`
	TopSessionID      int32   `parquet:"top_session_id" json:"top_session_id"`
	TopSessionMB      float64 `parquet:"top_session_mb" json:"top_session_mb"`
}

type MemoryClerkRow struct {
	TsMs               int64   `parquet:"ts_ms,delta" json:"ts_ms"`
	ClerkType          string  `parquet:"clerk_type,dict" json:"clerk_type"`
	PagesMB            float64 `parquet:"pages_mb" json:"pages_mb"`
	AWEMB              float64 `parquet:"awe_mb" json:"awe_mb"`
	VirtualCommittedMB float64 `parquet:"virtual_committed_mb" json:"virtual_committed_mb"`
}

type MemoryGrantRow struct {
	TsMs        int64   `parquet:"ts_ms,delta" json:"ts_ms"`
	SessionID   int32   `parquet:"session_id" json:"session_id"`
	SQLHash     string  `parquet:"sql_hash,dict" json:"sql_hash"`
	RequestedKB int64   `parquet:"requested_kb" json:"requested_kb"`
	GrantedKB   int64   `parquet:"granted_kb" json:"granted_kb"`
	UsedKB      int64   `parquet:"used_kb" json:"used_kb"`
	MaxUsedKB   int64   `parquet:"max_used_kb" json:"max_used_kb"`
	WaitTimeMs  int64   `parquet:"wait_time_ms" json:"wait_time_ms"`
	IsWaiting   bool    `parquet:"is_waiting" json:"is_waiting"`
	DOP         int32   `parquet:"dop" json:"dop"`
	SpilledMB   float64 `parquet:"spilled_mb" json:"spilled_mb"`
}

type QueryStatRow struct {
	TsMs               int64   `parquet:"ts_ms,delta" json:"ts_ms"`
	Source             string  `parquet:"source,dict" json:"source"`
	DatabaseName       string  `parquet:"database_name,dict" json:"database_name"`
	SQLHash            string  `parquet:"sql_hash,dict" json:"sql_hash"`
	PlanHash           string  `parquet:"plan_hash,dict" json:"plan_hash"`
	ObjectName         string  `parquet:"object_name,dict" json:"object_name"`
	ExecCountDelta     int64   `parquet:"exec_count_delta" json:"exec_count_delta"`
	TotalDurationMs    float64 `parquet:"total_duration_ms" json:"total_duration_ms"`
	TotalCPUMs         float64 `parquet:"total_cpu_ms" json:"total_cpu_ms"`
	TotalLogicalReads  int64   `parquet:"total_logical_reads" json:"total_logical_reads"`
	TotalPhysicalReads int64   `parquet:"total_physical_reads" json:"total_physical_reads"`
	TotalWrites        int64   `parquet:"total_writes" json:"total_writes"`
	MaxGrantKB         int64   `parquet:"max_grant_kb" json:"max_grant_kb"`
	TotalSpills        int64   `parquet:"total_spills" json:"total_spills"`
	IsRegression       bool    `parquet:"is_regression" json:"is_regression"`
}

type AgentJobRow struct {
	TsMs         int64   `parquet:"ts_ms,delta" json:"ts_ms"`
	JobID        string  `parquet:"job_id,dict" json:"job_id"`
	JobName      string  `parquet:"job_name,dict" json:"job_name"`
	Status       string  `parquet:"status,dict" json:"status"`
	RunDurationS int64   `parquet:"run_duration_s" json:"run_duration_s"`
	AvgDurationS float64 `parquet:"avg_duration_s" json:"avg_duration_s"`
	P95DurationS float64 `parquet:"p95_duration_s" json:"p95_duration_s"`
	IsAnomaly    bool    `parquet:"is_anomaly" json:"is_anomaly"`
	LastOutcome  string  `parquet:"last_outcome,dict" json:"last_outcome"`
	StepName     string  `parquet:"step_name,dict" json:"step_name"`
}

type HADRStatusRow struct {
	TsMs           int64   `parquet:"ts_ms,delta" json:"ts_ms"`
	HAKind         string  `parquet:"ha_kind,dict" json:"ha_kind"`
	GroupName      string  `parquet:"group_name,dict" json:"group_name"`
	ReplicaName    string  `parquet:"replica_name,dict" json:"replica_name"`
	Role           string  `parquet:"role,dict" json:"role"`
	SyncState      string  `parquet:"sync_state,dict" json:"sync_state"`
	LogSendQueueKB int64   `parquet:"log_send_queue_kb" json:"log_send_queue_kb"`
	RedoQueueKB    int64   `parquet:"redo_queue_kb" json:"redo_queue_kb"`
	RPOSec         float64 `parquet:"rpo_sec" json:"rpo_sec"`
	RTOSec         float64 `parquet:"rto_sec" json:"rto_sec"`
	LagMs          int64   `parquet:"lag_ms" json:"lag_ms"`
	HealthState    string  `parquet:"health_state,dict" json:"health_state"`
}

type DatabaseSpaceRow struct {
	TsMs             int64   `parquet:"ts_ms,delta" json:"ts_ms"`
	DatabaseName     string  `parquet:"database_name,dict" json:"database_name"`
	StateDesc        string  `parquet:"state_desc,dict" json:"state_desc"`
	RecoveryModel    string  `parquet:"recovery_model,dict" json:"recovery_model"`
	DataSizeMB       float64 `parquet:"data_size_mb" json:"data_size_mb"`
	DataUsedMB       float64 `parquet:"data_used_mb" json:"data_used_mb"`
	LogSizeMB        float64 `parquet:"log_size_mb" json:"log_size_mb"`
	LogUsedMB        float64 `parquet:"log_used_mb" json:"log_used_mb"`
	VLFCount         int32   `parquet:"vlf_count" json:"vlf_count"`
	LogReuseWait     string  `parquet:"log_reuse_wait,dict" json:"log_reuse_wait"`
	LastFullBackupMs int64   `parquet:"last_full_backup_ms" json:"last_full_backup_ms"`
	LastDiffBackupMs int64   `parquet:"last_diff_backup_ms" json:"last_diff_backup_ms"`
	LastLogBackupMs  int64   `parquet:"last_log_backup_ms" json:"last_log_backup_ms"`
	DeadTuples       int64   `parquet:"dead_tuples" json:"dead_tuples"`
	AutovacuumAge    int64   `parquet:"autovacuum_age" json:"autovacuum_age"`
}

type TableGrowthRow struct {
	TsMs            int64   `parquet:"ts_ms,delta" json:"ts_ms"`
	DatabaseName    string  `parquet:"database_name,dict" json:"database_name"`
	SchemaName      string  `parquet:"schema_name,dict" json:"schema_name"`
	TableName       string  `parquet:"table_name,dict" json:"table_name"`
	RowCount        int64   `parquet:"row_count" json:"row_count"`
	ReservedMB      float64 `parquet:"reserved_mb" json:"reserved_mb"`
	DataMB          float64 `parquet:"data_mb" json:"data_mb"`
	IndexMB         float64 `parquet:"index_mb" json:"index_mb"`
	UnusedMB        float64 `parquet:"unused_mb" json:"unused_mb"`
	RowsDelta       int64   `parquet:"rows_delta" json:"rows_delta"`
	ReservedMBDelta float64 `parquet:"reserved_mb_delta" json:"reserved_mb_delta"`
}

type IndexUsageRow struct {
	TsMs         int64   `parquet:"ts_ms,delta" json:"ts_ms"`
	DatabaseName string  `parquet:"database_name,dict" json:"database_name"`
	SchemaName   string  `parquet:"schema_name,dict" json:"schema_name"`
	TableName    string  `parquet:"table_name,dict" json:"table_name"`
	IndexName    string  `parquet:"index_name,dict" json:"index_name"`
	ReadsDelta   int64   `parquet:"reads_delta" json:"reads_delta"`
	WritesDelta  int64   `parquet:"writes_delta" json:"writes_delta"`
	SeeksDelta   int64   `parquet:"seeks_delta" json:"seeks_delta"`
	ScansDelta   int64   `parquet:"scans_delta" json:"scans_delta"`
	LookupsDelta int64   `parquet:"lookups_delta" json:"lookups_delta"`
	TotalReads   int64   `parquet:"total_reads" json:"total_reads"`
	TotalWrites  int64   `parquet:"total_writes" json:"total_writes"`
	SizeMB       float64 `parquet:"size_mb" json:"size_mb"`
}

type HostTelemetryRow struct {
	TsMs           int64   `parquet:"ts_ms,delta" json:"ts_ms"`
	HostCPUPct     float64 `parquet:"host_cpu_pct" json:"host_cpu_pct"`
	StolenCPUPct   float64 `parquet:"stolen_cpu_pct" json:"stolen_cpu_pct"`
	CPUReadyMs     float64 `parquet:"cpu_ready_ms" json:"cpu_ready_ms"`
	HostMemTotalMB float64 `parquet:"host_mem_total_mb" json:"host_mem_total_mb"`
	HostMemAvailMB float64 `parquet:"host_mem_avail_mb" json:"host_mem_avail_mb"`
	BalloonMB      float64 `parquet:"balloon_mb" json:"balloon_mb"`
	SwapUsedMB     float64 `parquet:"swap_used_mb" json:"swap_used_mb"`
	DiskMount      string  `parquet:"disk_mount,dict" json:"disk_mount"`
	DiskFreePct    float64 `parquet:"disk_free_pct" json:"disk_free_pct"`
	DiskQueueLen   float64 `parquet:"disk_queue_len" json:"disk_queue_len"`
	NetRxKBps      float64 `parquet:"net_rx_kbps" json:"net_rx_kbps"`
	NetTxKBps      float64 `parquet:"net_tx_kbps" json:"net_tx_kbps"`
}

// DefaultThresholdRule defines a rule inside alarm_templates.rules_json.
type DefaultThresholdRule struct {
	Metric     string  `json:"metric"`
	Category   string  `json:"category"`
	Comparator string  `json:"comparator"`
	WarnValue  float64 `json:"warn_value"`
	CritValue  float64 `json:"crit_value"`
	DurationS  int     `json:"duration_s"`
	Enabled    bool    `json:"enabled"`
}

func truncateString(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	return s[:maxBytes]
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
