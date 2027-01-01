package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"math/big"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"db-vitals/server/internal/security"
)

const (
	pagilaBaselineMaxRentalID = 16000
	northwindBaselineMaxOrder = 25247
	latencyRingSize           = 512
	historyPointsMax          = 60
	maxEventLogEntries        = 30
)

var northwindCustomerIDs = []string{
	"ALFKI", "ANATR", "ANTON", "AROUT", "BERGS", "BLAUS", "BLONP", "BOLID", "BONAP", "BOTTM",
	"BSBEV", "CACTU", "CENTC", "CHOPS", "COMMI", "CONSH", "DRACD", "DUMON", "EASTC", "ERNSH",
	"FAMIA", "FISSA", "FOLIG", "FOLKO", "FRANK", "FRANR", "FRANS", "FURIB", "GALED", "GODOS",
	"GOURL", "GREAL", "GROSR", "HANAR", "HILAA", "HUNGC", "HUNGO", "ISLAT", "KOENE", "LACOR",
	"LAMAI", "LAUGB", "LAZYK", "LEHMS", "LETSS", "LILAS", "LINOD", "LONEP", "MAGAA", "MAISD",
	"MEREP", "MORGK", "NORTS", "OCEAN", "OLDWO", "OTTIK", "PARIS", "PERIC", "PICCO", "PRINI",
	"QUEDE", "QUEEN", "QUICK", "RANCH", "RATTC", "REGGC", "RICAR", "RICSU", "ROMEY", "SANTG",
	"SAVEA", "SEVES", "SIMOB", "SPECD", "SPLIR", "SUPRD", "THEBI", "THECR", "TOMSP", "TORTU",
	"TRADH", "TRAIH", "VAFFE", "VICTE", "VINET", "WANDK", "WARTH", "WELLI", "WHITC", "WILMK",
	"WOLZA",
}

var northwindCountries = []string{
	"USA", "Germany", "France", "Brazil", "UK", "Venezuela", "Austria", "Sweden", "Canada", "Mexico",
}

// TargetConfig holds live-tweakable workload parameters modeled on pgbench, HammerDB, sysbench, and SQLQueryStress.
type TargetConfig struct {
	Running           bool   `json:"running"`
	Preset            string `json:"preset"`
	Connections       int    `json:"connections"`
	ThinkTimeMs       int    `json:"thinkTimeMs"`
	TargetQPS         int    `json:"targetQps"`
	SelectPct         int    `json:"selectPct"`
	InsertPct         int    `json:"insertPct"`
	UpdatePct         int    `json:"updatePct"`
	DeletePct         int    `json:"deletePct"`
	ReportingPct      int    `json:"reportingPct"`
	TempDBPct         int    `json:"tempdbPct"`
	BlockingEnabled   bool   `json:"blockingEnabled"`
	BlockingEverySec  int    `json:"blockingEverySec"`
	BlockingHoldSec   int    `json:"blockingHoldSec"`
	BlockingVictims   int    `json:"blockingVictims"`
	DeadlocksEnabled  bool   `json:"deadlocksEnabled"`
	DeadlocksEverySec int    `json:"deadlocksEverySec"`
	SlowQueryEnabled  bool   `json:"slowQueryEnabled"`
	SlowQueryMs       int    `json:"slowQueryMs"`
}

// PresetInfo describes a built-in workload preset exposed to the Web GUI.
type PresetInfo struct {
	ID          string       `json:"id"`
	Label       string       `json:"label"`
	Description string       `json:"description"`
	InspiredBy  string       `json:"inspiredBy"`
	Config      TargetConfig `json:"config"`
}

// OpCounts tracks per-operation cumulative executions.
type OpCounts struct {
	Select    int64 `json:"select"`
	Insert    int64 `json:"insert"`
	Update    int64 `json:"update"`
	Delete    int64 `json:"delete"`
	Reporting int64 `json:"reporting"`
	TempDB    int64 `json:"tempdb"`
	Slow      int64 `json:"slow"`
}

// HistoryPoint powers the 60-second sparklines in the Web GUI.
type HistoryPoint struct {
	TsMs     int64   `json:"tsMs"`
	QPS      float64 `json:"qps"`
	P95Ms    float64 `json:"p95Ms"`
	Errors   int64   `json:"errors"`
	ActiveWk int     `json:"activeWorkers"`
}

// EventEntry is a scrubbed status or fault-injection log line.
type EventEntry struct {
	TsMs    int64  `json:"tsMs"`
	Level   string `json:"level"` // info, warn, error
	Message string `json:"message"`
}

// TargetSnapshot is the live state broadcast over REST and SSE.
type TargetSnapshot struct {
	ID            string         `json:"id"`
	Label         string         `json:"label"`
	Engine        string         `json:"engine"`
	SchemaName    string         `json:"schemaName"`
	Configured    bool           `json:"configured"`
	Connected     bool           `json:"connected"`
	Status        string         `json:"status"` // unconfigured, connecting, ready, running, error
	LastError     string         `json:"lastError"`
	ActiveWorkers int            `json:"activeWorkers"`
	QPS           float64        `json:"qps"`
	ErrorsPerSec  float64        `json:"errorsPerSec"`
	AvgLatencyMs  float64        `json:"avgLatencyMs"`
	P95LatencyMs  float64        `json:"p95LatencyMs"`
	TotalOps      int64          `json:"totalOps"`
	TotalErrors   int64          `json:"totalErrors"`
	BlocksRun     int64          `json:"blocksRun"`
	DeadlocksHit  int64          `json:"deadlocksHit"`
	Ops           OpCounts       `json:"ops"`
	Config        TargetConfig   `json:"config"`
	History       []HistoryPoint `json:"history"`
	RecentEvents  []EventEntry   `json:"recentEvents"`
}

// Presets returns the ordered catalog of built-in workload presets.
func Presets() []PresetInfo {
	return []PresetInfo{
		{
			ID:          "idle",
			Label:       "Idle",
			Description: "All worker goroutines and fault injectors paused.",
			InspiredBy:  "Baseline",
			Config: TargetConfig{
				Running: false, Preset: "idle", Connections: 2, ThinkTimeMs: 100, TargetQPS: 0,
				SelectPct: 60, InsertPct: 15, UpdatePct: 15, DeletePct: 5, ReportingPct: 5, TempDBPct: 0,
				BlockingEverySec: 30, BlockingHoldSec: 5, BlockingVictims: 2,
				DeadlocksEverySec: 45, SlowQueryMs: 1000,
			},
		},
		{
			ID:          "oltp_balanced",
			Label:       "OLTP Balanced",
			Description: "Mixed read/write retail workload with light reporting and periodic contention.",
			InspiredBy:  "HammerDB / TPC-C",
			Config: TargetConfig{
				Running: true, Preset: "oltp_balanced", Connections: 8, ThinkTimeMs: 40, TargetQPS: 0,
				SelectPct: 45, InsertPct: 20, UpdatePct: 18, DeletePct: 7, ReportingPct: 7, TempDBPct: 3,
				BlockingEnabled: false, BlockingEverySec: 30, BlockingHoldSec: 5, BlockingVictims: 2,
				DeadlocksEnabled: false, DeadlocksEverySec: 45, SlowQueryEnabled: false, SlowQueryMs: 800,
			},
		},
		{
			ID:          "read_heavy",
			Label:       "Read-Heavy",
			Description: "High-concurrency point lookups and catalog joins simulating peak traffic.",
			InspiredBy:  "sysbench oltp_read_only",
			Config: TargetConfig{
				Running: true, Preset: "read_heavy", Connections: 16, ThinkTimeMs: 15, TargetQPS: 0,
				SelectPct: 82, InsertPct: 3, UpdatePct: 3, DeletePct: 0, ReportingPct: 12, TempDBPct: 0,
				BlockingEverySec: 30, BlockingHoldSec: 4, BlockingVictims: 2,
				DeadlocksEverySec: 45, SlowQueryMs: 600,
			},
		},
		{
			ID:          "write_storm",
			Label:       "Write Storm",
			Description: "Aggressive INSERT/UPDATE/DELETE churn driving WAL/log writes and autovacuum.",
			InspiredBy:  "pgbench tpcb-like",
			Config: TargetConfig{
				Running: true, Preset: "write_storm", Connections: 12, ThinkTimeMs: 10, TargetQPS: 0,
				SelectPct: 10, InsertPct: 40, UpdatePct: 35, DeletePct: 15, ReportingPct: 0, TempDBPct: 0,
				BlockingEverySec: 25, BlockingHoldSec: 4, BlockingVictims: 2,
				DeadlocksEverySec: 40, SlowQueryMs: 800,
			},
		},
		{
			ID:          "reporting_spills",
			Label:       "Reporting & Spills",
			Description: "Heavy multi-table aggregations, TempDB/work_mem spills, and slow queries.",
			InspiredBy:  "HammerDB / TPROC-H",
			Config: TargetConfig{
				Running: true, Preset: "reporting_spills", Connections: 6, ThinkTimeMs: 60, TargetQPS: 0,
				SelectPct: 10, InsertPct: 5, UpdatePct: 0, DeletePct: 0, ReportingPct: 50, TempDBPct: 35,
				BlockingEverySec: 45, BlockingHoldSec: 5, BlockingVictims: 2,
				DeadlocksEverySec: 60, SlowQueryEnabled: true, SlowQueryMs: 1200,
			},
		},
		{
			ID:          "contention_deadlocks",
			Label:       "Contention & Deadlocks",
			Description: "Sustained blocking chains, cross-order deadlocks, and slow queries for alarm demos.",
			InspiredBy:  "SQLQueryStress",
			Config: TargetConfig{
				Running: true, Preset: "contention_deadlocks", Connections: 10, ThinkTimeMs: 30, TargetQPS: 0,
				SelectPct: 30, InsertPct: 20, UpdatePct: 35, DeletePct: 5, ReportingPct: 5, TempDBPct: 5,
				BlockingEnabled: true, BlockingEverySec: 15, BlockingHoldSec: 6, BlockingVictims: 3,
				DeadlocksEnabled: true, DeadlocksEverySec: 20, SlowQueryEnabled: true, SlowQueryMs: 1000,
			},
		},
	}
}

func presetByID(id string) (PresetInfo, bool) {
	for _, p := range Presets() {
		if p.ID == id {
			return p, true
		}
	}
	return PresetInfo{}, false
}

func defaultTargetConfig() TargetConfig {
	p, _ := presetByID("idle")
	return p.Config
}

func clampInt(v, minV, maxV int) int {
	if v < minV {
		return minV
	}
	if v > maxV {
		return maxV
	}
	return v
}

// normalizeAndValidateConfig clamps bounds and ensures operation mix percentages sum to 100.
func normalizeAndValidateConfig(cfg TargetConfig) (TargetConfig, error) {
	cfg.Connections = clampInt(cfg.Connections, 1, 64)
	cfg.ThinkTimeMs = clampInt(cfg.ThinkTimeMs, 0, 2000)
	cfg.TargetQPS = clampInt(cfg.TargetQPS, 0, 5000)
	cfg.SelectPct = clampInt(cfg.SelectPct, 0, 100)
	cfg.InsertPct = clampInt(cfg.InsertPct, 0, 100)
	cfg.UpdatePct = clampInt(cfg.UpdatePct, 0, 100)
	cfg.DeletePct = clampInt(cfg.DeletePct, 0, 100)
	cfg.ReportingPct = clampInt(cfg.ReportingPct, 0, 100)
	cfg.TempDBPct = clampInt(cfg.TempDBPct, 0, 100)
	cfg.BlockingEverySec = clampInt(cfg.BlockingEverySec, 5, 120)
	cfg.BlockingHoldSec = clampInt(cfg.BlockingHoldSec, 1, 30)
	cfg.BlockingVictims = clampInt(cfg.BlockingVictims, 1, 8)
	cfg.DeadlocksEverySec = clampInt(cfg.DeadlocksEverySec, 10, 120)
	cfg.SlowQueryMs = clampInt(cfg.SlowQueryMs, 200, 5000)

	total := cfg.SelectPct + cfg.InsertPct + cfg.UpdatePct + cfg.DeletePct + cfg.ReportingPct + cfg.TempDBPct
	if total <= 0 {
		return cfg, errors.New("operation mix must sum to greater than 0%")
	}
	if total != 100 {
		return cfg, fmt.Errorf("operation mix must sum to 100%% (currently %d%%)", total)
	}
	if strings.TrimSpace(cfg.Preset) == "" {
		cfg.Preset = "custom"
	}
	return cfg, nil
}

type latencyRing struct {
	mu    sync.Mutex
	vals  [latencyRingSize]float64
	idx   int
	count int
}

func (r *latencyRing) add(ms float64) {
	r.mu.Lock()
	r.vals[r.idx] = ms
	r.idx = (r.idx + 1) % latencyRingSize
	if r.count < latencyRingSize {
		r.count++
	}
	r.mu.Unlock()
}

func (r *latencyRing) stats() (avg, p95 float64) {
	r.mu.Lock()
	n := r.count
	if n == 0 {
		r.mu.Unlock()
		return 0, 0
	}
	buf := make([]float64, n)
	copy(buf, r.vals[:n])
	r.mu.Unlock()

	var sum float64
	for _, v := range buf {
		sum += v
	}
	sort.Float64s(buf)
	p95Idx := int(math.Ceil(0.95*float64(n))) - 1
	if p95Idx < 0 {
		p95Idx = 0
	}
	if p95Idx >= n {
		p95Idx = n - 1
	}
	return round2(sum / float64(n)), round2(buf[p95Idx])
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

type opCounters struct {
	selectOps    atomic.Int64
	insertOps    atomic.Int64
	updateOps    atomic.Int64
	deleteOps    atomic.Int64
	reportingOps atomic.Int64
	tempdbOps    atomic.Int64
	slowOps      atomic.Int64
	totalOps     atomic.Int64
	totalErrors  atomic.Int64
	blocksRun    atomic.Int64
	deadlocksHit atomic.Int64
}

type qpsLimiter struct {
	mu       sync.Mutex
	rate     int
	tokens   float64
	lastTime time.Time
}

func (l *qpsLimiter) setRate(qps int) {
	l.mu.Lock()
	l.rate = qps
	l.tokens = float64(max(qps, 1))
	l.lastTime = time.Now()
	l.mu.Unlock()
}

func (l *qpsLimiter) wait(ctx context.Context) error {
	for {
		l.mu.Lock()
		rate := l.rate
		if rate <= 0 {
			l.mu.Unlock()
			return nil
		}
		now := time.Now()
		elapsed := now.Sub(l.lastTime).Seconds()
		l.lastTime = now
		maxBurst := float64(max(rate/2, 2))
		l.tokens += elapsed * float64(rate)
		if l.tokens > maxBurst {
			l.tokens = maxBurst
		}
		if l.tokens >= 1.0 {
			l.tokens -= 1.0
			l.mu.Unlock()
			return nil
		}
		sleepDur := time.Duration(((1.0 - l.tokens) / float64(rate)) * float64(time.Second))
		l.mu.Unlock()
		if sleepDur < time.Millisecond {
			sleepDur = time.Millisecond
		}
		timer := time.NewTimer(sleepDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// TargetRunner manages one simulated database target (PostgreSQL Pagila or SQL Server Northwind).
type TargetRunner struct {
	id         string
	label      string
	engine     string
	schemaName string
	dsn        string
	configured bool

	rootCtx context.Context
	mu      sync.Mutex
	db      *sql.DB
	connOK  bool
	lastErr string
	cfg     TargetConfig

	workers      []context.CancelFunc
	faultCancel  context.CancelFunc
	history      []HistoryPoint
	events       []EventEntry
	lastSampleAt time.Time
	lastOpsCount int64
	lastErrCount int64
	curQPS       float64
	curErrRate   float64

	counters opCounters
	lat      latencyRing
	limiter  qpsLimiter
	wg       sync.WaitGroup
}

func newTargetRunner(rootCtx context.Context, id, label, engine, schemaName, dsn string, initial TargetConfig) *TargetRunner {
	t := &TargetRunner{
		id:           id,
		label:        label,
		engine:       engine,
		schemaName:   schemaName,
		dsn:          dsn,
		configured:   strings.TrimSpace(dsn) != "",
		rootCtx:      rootCtx,
		cfg:          initial,
		lastSampleAt: time.Now(),
	}
	t.limiter.setRate(initial.TargetQPS)
	if !t.configured {
		t.recordEvent("warn", "DSN env var not set; target disabled")
		return t
	}
	t.wg.Add(1)
	go t.connectLoop()
	t.wg.Add(1)
	go t.metricsLoop()
	return t
}

func (t *TargetRunner) close() {
	t.mu.Lock()
	t.cfg.Running = false
	t.stopWorkersLocked()
	t.stopFaultLoopsLocked()
	db := t.db
	t.db = nil
	t.mu.Unlock()
	if db != nil {
		_ = db.Close()
	}
	t.wg.Wait()
}

func (t *TargetRunner) recordEvent(level, msg string) {
	clean := security.ScrubLogString(msg)
	if len(clean) > 220 {
		clean = clean[:220]
	}
	t.mu.Lock()
	t.events = append([]EventEntry{{TsMs: time.Now().UnixMilli(), Level: level, Message: clean}}, t.events...)
	if len(t.events) > maxEventLogEntries {
		t.events = t.events[:maxEventLogEntries]
	}
	t.mu.Unlock()
}

func (t *TargetRunner) connectLoop() {
	defer t.wg.Done()
	driver := "pgx"
	if t.engine == "mssql" {
		driver = "sqlserver"
	}
	for t.rootCtx.Err() == nil {
		t.mu.Lock()
		alreadyOK := t.connOK && t.db != nil
		curDB := t.db
		conns := t.cfg.Connections
		t.mu.Unlock()

		if alreadyOK && curDB != nil {
			pCtx, cancel := context.WithTimeout(t.rootCtx, 3*time.Second)
			err := curDB.PingContext(pCtx)
			cancel()
			if err != nil {
				msg := security.ScrubLogString(err.Error())
				t.mu.Lock()
				t.connOK = false
				t.lastErr = msg
				t.mu.Unlock()
				t.recordEvent("error", "Connection lost: "+msg)
			} else {
				select {
				case <-t.rootCtx.Done():
					return
				case <-time.After(5 * time.Second):
				}
				continue
			}
		}

		db, err := sql.Open(driver, t.dsn)
		if err != nil {
			msg := security.ScrubLogString(err.Error())
			t.mu.Lock()
			t.connOK = false
			t.lastErr = msg
			t.mu.Unlock()
			t.recordEvent("error", "Open failed: "+msg)
			select {
			case <-t.rootCtx.Done():
				return
			case <-time.After(3 * time.Second):
			}
			continue
		}
		db.SetMaxOpenConns(conns + 12)
		db.SetMaxIdleConns(min(conns+4, 32))
		db.SetConnMaxLifetime(10 * time.Minute)

		pCtx, cancel := context.WithTimeout(t.rootCtx, 5*time.Second)
		err = db.PingContext(pCtx)
		cancel()
		if err != nil {
			_ = db.Close()
			msg := security.ScrubLogString(err.Error())
			t.mu.Lock()
			t.connOK = false
			t.lastErr = msg
			t.mu.Unlock()
			select {
			case <-t.rootCtx.Done():
				return
			case <-time.After(3 * time.Second):
			}
			continue
		}

		t.mu.Lock()
		oldDB := t.db
		t.db = db
		t.connOK = true
		t.lastErr = ""
		shouldRun := t.cfg.Running
		t.mu.Unlock()
		if oldDB != nil {
			_ = oldDB.Close()
		}
		t.recordEvent("info", fmt.Sprintf("Connected to %s (%s)", t.label, t.schemaName))
		if shouldRun {
			t.mu.Lock()
			t.reconcileWorkersLocked()
			t.restartFaultLoopsLocked()
			t.mu.Unlock()
		}
		select {
		case <-t.rootCtx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

func (t *TargetRunner) metricsLoop() {
	defer t.wg.Done()
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-t.rootCtx.Done():
			return
		case now := <-ticker.C:
			ops := t.counters.totalOps.Load()
			errs := t.counters.totalErrors.Load()
			_, p95 := t.lat.stats()
			t.mu.Lock()
			dt := now.Sub(t.lastSampleAt).Seconds()
			if dt <= 0 {
				dt = 1
			}
			qps := round2(float64(ops-t.lastOpsCount) / dt)
			errRate := round2(float64(errs-t.lastErrCount) / dt)
			t.lastSampleAt = now
			t.lastOpsCount = ops
			t.lastErrCount = errs
			t.curQPS = qps
			t.curErrRate = errRate
			pt := HistoryPoint{
				TsMs:     now.UnixMilli(),
				QPS:      qps,
				P95Ms:    p95,
				Errors:   errs,
				ActiveWk: len(t.workers),
			}
			t.history = append(t.history, pt)
			if len(t.history) > historyPointsMax {
				t.history = t.history[len(t.history)-historyPointsMax:]
			}
			t.mu.Unlock()
		}
	}
}

func (t *TargetRunner) applyConfig(next TargetConfig) error {
	if !t.configured {
		return errors.New("target DSN is not configured")
	}
	norm, err := normalizeAndValidateConfig(next)
	if err != nil {
		return err
	}
	t.mu.Lock()
	prevRunning := t.cfg.Running
	prevFaultKey := fmt.Sprintf("%t:%d:%d:%d:%t:%d",
		t.cfg.BlockingEnabled, t.cfg.BlockingEverySec, t.cfg.BlockingHoldSec, t.cfg.BlockingVictims,
		t.cfg.DeadlocksEnabled, t.cfg.DeadlocksEverySec)
	t.cfg = norm
	t.limiter.setRate(norm.TargetQPS)
	if t.db != nil {
		t.db.SetMaxOpenConns(norm.Connections + 12)
		t.db.SetMaxIdleConns(min(norm.Connections+4, 32))
	}
	nextFaultKey := fmt.Sprintf("%t:%d:%d:%d:%t:%d",
		norm.BlockingEnabled, norm.BlockingEverySec, norm.BlockingHoldSec, norm.BlockingVictims,
		norm.DeadlocksEnabled, norm.DeadlocksEverySec)
	if t.connOK {
		t.reconcileWorkersLocked()
		if !norm.Running {
			t.stopFaultLoopsLocked()
		} else if !prevRunning || prevFaultKey != nextFaultKey {
			t.restartFaultLoopsLocked()
		}
	} else if !norm.Running {
		t.stopWorkersLocked()
		t.stopFaultLoopsLocked()
	}
	t.mu.Unlock()
	t.recordEvent("info", fmt.Sprintf("Applied config (preset=%s, running=%t, conns=%d, qps=%d)", norm.Preset, norm.Running, norm.Connections, norm.TargetQPS))
	return nil
}

func (t *TargetRunner) setRunning(run bool) error {
	t.mu.Lock()
	cfg := t.cfg
	t.mu.Unlock()
	cfg.Running = run
	return t.applyConfig(cfg)
}

func (t *TargetRunner) applyPreset(presetID string) error {
	p, ok := presetByID(presetID)
	if !ok {
		return fmt.Errorf("unknown preset %q", presetID)
	}
	return t.applyConfig(p.Config)
}

func (t *TargetRunner) reconcileWorkersLocked() {
	want := 0
	if t.cfg.Running && t.connOK && t.db != nil {
		want = t.cfg.Connections
	}
	for len(t.workers) > want {
		last := len(t.workers) - 1
		t.workers[last]()
		t.workers = t.workers[:last]
	}
	for len(t.workers) < want {
		wCtx, cancel := context.WithCancel(t.rootCtx)
		t.workers = append(t.workers, cancel)
		t.wg.Add(1)
		go t.workerLoop(wCtx)
	}
}

func (t *TargetRunner) stopWorkersLocked() {
	for _, cancel := range t.workers {
		cancel()
	}
	t.workers = nil
}

func (t *TargetRunner) stopFaultLoopsLocked() {
	if t.faultCancel != nil {
		t.faultCancel()
		t.faultCancel = nil
	}
}

func (t *TargetRunner) restartFaultLoopsLocked() {
	t.stopFaultLoopsLocked()
	if !t.cfg.Running || !t.connOK || t.db == nil {
		return
	}
	if !t.cfg.BlockingEnabled && !t.cfg.DeadlocksEnabled {
		return
	}
	fCtx, cancel := context.WithCancel(t.rootCtx)
	t.faultCancel = cancel
	if t.cfg.BlockingEnabled {
		every := time.Duration(t.cfg.BlockingEverySec) * time.Second
		hold := time.Duration(t.cfg.BlockingHoldSec) * time.Second
		victims := t.cfg.BlockingVictims
		t.wg.Add(1)
		go t.blockingScheduler(fCtx, every, hold, victims)
	}
	if t.cfg.DeadlocksEnabled {
		every := time.Duration(t.cfg.DeadlocksEverySec) * time.Second
		t.wg.Add(1)
		go t.deadlockScheduler(fCtx, every)
	}
}

func (t *TargetRunner) currentDB() *sql.DB {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.connOK {
		return nil
	}
	return t.db
}

func (t *TargetRunner) workerLoop(ctx context.Context) {
	defer t.wg.Done()
	for ctx.Err() == nil {
		if err := t.limiter.wait(ctx); err != nil {
			return
		}
		db := t.currentDB()
		if db == nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(250 * time.Millisecond):
			}
			continue
		}
		t.mu.Lock()
		cfg := t.cfg
		t.mu.Unlock()

		op := pickOperation(cfg)
		start := time.Now()
		opCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		err := t.executeOp(opCtx, db, op, cfg.SlowQueryMs)
		cancel()
		elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0

		if err != nil {
			if ctx.Err() != nil {
				return
			}
			t.counters.totalErrors.Add(1)
			t.mu.Lock()
			t.lastErr = security.ScrubLogString(err.Error())
			t.mu.Unlock()
			select {
			case <-ctx.Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
			continue
		}

		t.lat.add(elapsedMs)
		t.counters.totalOps.Add(1)
		switch op {
		case "select":
			t.counters.selectOps.Add(1)
		case "insert":
			t.counters.insertOps.Add(1)
		case "update":
			t.counters.updateOps.Add(1)
		case "delete":
			t.counters.deleteOps.Add(1)
		case "reporting":
			t.counters.reportingOps.Add(1)
		case "tempdb":
			t.counters.tempdbOps.Add(1)
		case "slow":
			t.counters.slowOps.Add(1)
		}

		if cfg.ThinkTimeMs > 0 {
			jitter := randInt(max(cfg.ThinkTimeMs/2, 1))
			wait := time.Duration(cfg.ThinkTimeMs/2+jitter) * time.Millisecond
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}
}

func pickOperation(cfg TargetConfig) string {
	// Occasionally inject a slow query (~4% chance) when enabled.
	if cfg.SlowQueryEnabled && randInt(25) == 0 {
		return "slow"
	}
	total := cfg.SelectPct + cfg.InsertPct + cfg.UpdatePct + cfg.DeletePct + cfg.ReportingPct + cfg.TempDBPct
	if total <= 0 {
		return "select"
	}
	roll := randInt(total)
	acc := cfg.SelectPct
	if roll < acc {
		return "select"
	}
	acc += cfg.InsertPct
	if roll < acc {
		return "insert"
	}
	acc += cfg.UpdatePct
	if roll < acc {
		return "update"
	}
	acc += cfg.DeletePct
	if roll < acc {
		return "delete"
	}
	acc += cfg.ReportingPct
	if roll < acc {
		return "reporting"
	}
	return "tempdb"
}

func (t *TargetRunner) executeOp(ctx context.Context, db *sql.DB, op string, slowMs int) error {
	if t.engine == "postgres" {
		return execPagilaOp(ctx, db, op, slowMs)
	}
	return execNorthwindOp(ctx, db, op, slowMs)
}

func execPagilaOp(ctx context.Context, db *sql.DB, op string, slowMs int) error {
	custID := 4 + randInt(597) // Keep customer_id 1..3 reserved for blocking/deadlock demos.
	invID := 1 + randInt(4500)
	staffID := 1 + randInt(2)

	switch op {
	case "select":
		var name string
		var cnt int64
		return db.QueryRowContext(ctx, `
			SELECT c.first_name || ' ' || c.last_name, COUNT(r.rental_id)
			FROM customer c
			LEFT JOIN rental r ON r.customer_id = c.customer_id
			WHERE c.customer_id = $1
			GROUP BY c.customer_id, c.first_name, c.last_name
		`, custID).Scan(&name, &cnt)
	case "insert":
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		var rentalID int64
		if err := tx.QueryRowContext(ctx, `
			INSERT INTO rental (rental_date, inventory_id, customer_id, staff_id)
			VALUES (now(), $1, $2, $3)
			RETURNING rental_id
		`, invID, custID, staffID).Scan(&rentalID); err != nil {
			return err
		}
		amount := float64(99+randInt(800)) / 100.0
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO payment (customer_id, staff_id, rental_id, amount, payment_date)
			VALUES ($1, $2, $3, $4, now())
		`, custID, staffID, rentalID, amount); err != nil {
			return err
		}
		return tx.Commit()
	case "update":
		_, err := db.ExecContext(ctx, `
			UPDATE customer SET last_update = now() WHERE customer_id = $1
		`, custID)
		return err
	case "delete":
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		var rentalID int64
		err = tx.QueryRowContext(ctx, `
			SELECT rental_id FROM rental WHERE rental_id > $1 ORDER BY rental_id ASC LIMIT 1
		`, pagilaBaselineMaxRentalID).Scan(&rentalID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM payment WHERE rental_id = $1`, rentalID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM rental WHERE rental_id = $1`, rentalID); err != nil {
			return err
		}
		return tx.Commit()
	case "reporting":
		rows, err := db.QueryContext(ctx, `
			SELECT cat.name, f.rating, COUNT(r.rental_id), COALESCE(SUM(p.amount), 0)
			FROM category cat
			JOIN film_category fc ON fc.category_id = cat.category_id
			JOIN film f ON f.film_id = fc.film_id
			JOIN inventory i ON i.film_id = f.film_id
			JOIN rental r ON r.inventory_id = i.inventory_id
			LEFT JOIN payment p ON p.rental_id = r.rental_id
			WHERE f.release_year >= $1
			GROUP BY cat.name, f.rating
			ORDER BY SUM(p.amount) DESC NULLS LAST
			LIMIT 20
		`, 2000+randInt(15))
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var cname, rating string
			var cnt int64
			var amt float64
			if err := rows.Scan(&cname, &rating, &cnt, &amt); err != nil {
				return err
			}
		}
		return rows.Err()
	case "tempdb":
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := tx.ExecContext(ctx, `SET LOCAL work_mem = '64kB'`); err != nil {
			return err
		}
		var n int64
		if err := tx.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM (
				SELECT r.rental_id, md5(f.title || r.rental_date::text) AS sort_key
				FROM rental r
				JOIN inventory i ON i.inventory_id = r.inventory_id
				JOIN film f ON f.film_id = i.film_id
				ORDER BY sort_key DESC
				LIMIT 4000
			) s
		`).Scan(&n); err != nil {
			return err
		}
		return tx.Commit()
	case "slow":
		sec := float64(clampInt(slowMs, 200, 5000)) / 1000.0
		var cnt int64
		return db.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM customer WHERE customer_id = $1 AND pg_sleep($2) IS NOT NULL
		`, custID, sec).Scan(&cnt)
	default:
		return nil
	}
}

func execNorthwindOp(ctx context.Context, db *sql.DB, op string, slowMs int) error {
	custID := northwindCustomerIDs[randInt(len(northwindCustomerIDs))]
	prodID := 4 + randInt(74) // Keep ProductID 1..3 reserved for blocking/deadlock demos.
	empID := 1 + randInt(9)
	shipVia := 1 + randInt(3)
	country := northwindCountries[randInt(len(northwindCountries))]

	switch op {
	case "select":
		var company string
		var cnt int64
		return db.QueryRowContext(ctx, `
			SELECT c.CompanyName, COUNT(o.OrderID)
			FROM dbo.Customers c
			LEFT JOIN dbo.Orders o ON o.CustomerID = c.CustomerID
			WHERE c.CustomerID = @p1
			GROUP BY c.CompanyName
		`, custID).Scan(&company, &cnt)
	case "insert":
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		var orderID int64
		freight := float64(250+randInt(15000)) / 100.0
		if err := tx.QueryRowContext(ctx, `
			INSERT INTO dbo.Orders (CustomerID, EmployeeID, OrderDate, ShipVia, Freight, ShipName, ShipCountry)
			OUTPUT INSERTED.OrderID
			VALUES (@p1, @p2, SYSUTCDATETIME(), @p3, @p4, @p5, @p6)
		`, custID, empID, shipVia, freight, "LoadSim-"+custID, country).Scan(&orderID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO dbo.[Order Details] (OrderID, ProductID, UnitPrice, Quantity, Discount)
			SELECT @p1, p.ProductID, p.UnitPrice, @p2, 0
			FROM dbo.Products p WHERE p.ProductID = @p3
		`, orderID, 1+randInt(15), prodID); err != nil {
			return err
		}
		return tx.Commit()
	case "update":
		delta := randInt(7) - 3
		_, err := db.ExecContext(ctx, `
			UPDATE dbo.Products
			SET UnitsInStock = CASE WHEN UnitsInStock + @p1 < 5 THEN 50 ELSE UnitsInStock + @p1 END
			WHERE ProductID = @p2
		`, delta, prodID)
		return err
	case "delete":
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		var orderID int64
		err = tx.QueryRowContext(ctx, `
			SELECT TOP (1) OrderID FROM dbo.Orders WHERE OrderID > @p1 ORDER BY OrderID ASC
		`, northwindBaselineMaxOrder).Scan(&orderID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM dbo.[Order Details] WHERE OrderID = @p1`, orderID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM dbo.Orders WHERE OrderID = @p1`, orderID); err != nil {
			return err
		}
		return tx.Commit()
	case "reporting":
		rows, err := db.QueryContext(ctx, `
			SELECT TOP (20) cat.CategoryName, o.ShipCountry, COUNT(DISTINCT o.OrderID) AS Orders,
			       ISNULL(SUM(od.UnitPrice * od.Quantity), 0) AS Revenue
			FROM dbo.Categories cat
			JOIN dbo.Products p ON p.CategoryID = cat.CategoryID
			JOIN dbo.[Order Details] od ON od.ProductID = p.ProductID
			JOIN dbo.Orders o ON o.OrderID = od.OrderID
			WHERE o.ShipCountry = @p1
			GROUP BY cat.CategoryName, o.ShipCountry
			ORDER BY Revenue DESC
		`, country)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var cname, sc string
			var cnt int64
			var rev float64
			if err := rows.Scan(&cname, &sc, &cnt, &rev); err != nil {
				return err
			}
		}
		return rows.Err()
	case "tempdb":
		var cnt int64
		return db.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM (
				SELECT TOP (4000) o.OrderID, o.ShipName, od.UnitPrice * od.Quantity AS LineTotal
				FROM dbo.Orders o
				JOIN dbo.[Order Details] od ON od.OrderID = o.OrderID
				ORDER BY o.ShipName DESC, LineTotal DESC
			) x
		`).Scan(&cnt)
	case "slow":
		d := time.Duration(clampInt(slowMs, 200, 5000)) * time.Millisecond
		delay := fmt.Sprintf("00:00:%02d.%03d", int(d/time.Second), int((d%time.Second)/time.Millisecond))
		var cnt int64
		return db.QueryRowContext(ctx, `
			WAITFOR DELAY @p1;
			SELECT COUNT(*) FROM dbo.Orders WHERE CustomerID = @p2;
		`, delay, custID).Scan(&cnt)
	default:
		return nil
	}
}

func (t *TargetRunner) blockingScheduler(ctx context.Context, every, hold time.Duration, victims int) {
	defer t.wg.Done()
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			t.triggerBlocking(hold, victims)
		}
	}
}

func (t *TargetRunner) triggerBlocking(hold time.Duration, victims int) {
	db := t.currentDB()
	if db == nil {
		return
	}
	hold = max(time.Second, min(hold, 30*time.Second))
	victims = clampInt(victims, 1, 8)
	t.counters.blocksRun.Add(1)
	t.recordEvent("warn", fmt.Sprintf("Blocking chain triggered (%v hold, %d victims)", hold, victims))

	go func() {
		bCtx, cancel := context.WithTimeout(t.rootCtx, hold+10*time.Second)
		defer cancel()
		tx, err := db.BeginTx(bCtx, nil)
		if err != nil {
			t.recordEvent("error", "Blocking tx failed: "+err.Error())
			return
		}
		stmt := `UPDATE customer SET last_update = now() WHERE customer_id = 1`
		if t.engine == "mssql" {
			stmt = `UPDATE dbo.Products SET UnitsInStock = UnitsInStock WHERE ProductID = 1`
		}
		if _, err := tx.ExecContext(bCtx, stmt); err != nil {
			_ = tx.Rollback()
			t.recordEvent("error", "Blocking lock acquire failed: "+err.Error())
			return
		}
		var wg sync.WaitGroup
		for i := 0; i < victims; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				vCtx, vCancel := context.WithTimeout(bCtx, hold+5*time.Second)
				defer vCancel()
				_, _ = db.ExecContext(vCtx, stmt)
			}()
		}
		timer := time.NewTimer(hold)
		select {
		case <-t.rootCtx.Done():
			timer.Stop()
		case <-timer.C:
		}
		_ = tx.Commit()
		wg.Wait()
	}()
}

func (t *TargetRunner) deadlockScheduler(ctx context.Context, every time.Duration) {
	defer t.wg.Done()
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			t.triggerDeadlock()
		}
	}
}

func (t *TargetRunner) triggerDeadlock() {
	db := t.currentDB()
	if db == nil {
		return
	}
	t.recordEvent("warn", "Deadlock pair triggered")
	go func() {
		var wg sync.WaitGroup
		wg.Add(2)
		hit := atomic.Bool{}
		go func() {
			defer wg.Done()
			if execDeadlockLeg(t.rootCtx, db, t.engine, 2, 3) {
				hit.Store(true)
			}
		}()
		go func() {
			defer wg.Done()
			if execDeadlockLeg(t.rootCtx, db, t.engine, 3, 2) {
				hit.Store(true)
			}
		}()
		wg.Wait()
		if hit.Load() {
			t.counters.deadlocksHit.Add(1)
			t.recordEvent("warn", "Deadlock detected by database engine")
		}
	}()
}

func execDeadlockLeg(rootCtx context.Context, db *sql.DB, engine string, firstID, secondID int) bool {
	dCtx, cancel := context.WithTimeout(rootCtx, 10*time.Second)
	defer cancel()
	tx, err := db.BeginTx(dCtx, nil)
	if err != nil {
		return false
	}
	defer func() { _ = tx.Rollback() }()
	stmt := `UPDATE customer SET last_update = now() WHERE customer_id = $1`
	if engine == "mssql" {
		stmt = `UPDATE dbo.Products SET UnitsInStock = UnitsInStock WHERE ProductID = @p1`
	}
	if _, err := tx.ExecContext(dCtx, stmt, firstID); err != nil {
		return isDeadlockErr(err)
	}
	time.Sleep(150 * time.Millisecond)
	if _, err := tx.ExecContext(dCtx, stmt, secondID); err != nil {
		return isDeadlockErr(err)
	}
	if err := tx.Commit(); err != nil {
		return isDeadlockErr(err)
	}
	return false
}

func (t *TargetRunner) resetSampleData(ctx context.Context) error {
	db := t.currentDB()
	if db == nil {
		return errors.New("target database is not connected")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if t.engine == "postgres" {
		if _, err := tx.ExecContext(ctx, `DELETE FROM payment WHERE rental_id > $1`, pagilaBaselineMaxRentalID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM rental WHERE rental_id > $1`, pagilaBaselineMaxRentalID); err != nil {
			return err
		}
	} else {
		if _, err := tx.ExecContext(ctx, `DELETE FROM dbo.[Order Details] WHERE OrderID > @p1`, northwindBaselineMaxOrder); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM dbo.Orders WHERE OrderID > @p1`, northwindBaselineMaxOrder); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	t.counters.selectOps.Store(0)
	t.counters.insertOps.Store(0)
	t.counters.updateOps.Store(0)
	t.counters.deleteOps.Store(0)
	t.counters.reportingOps.Store(0)
	t.counters.tempdbOps.Store(0)
	t.counters.slowOps.Store(0)
	t.counters.totalOps.Store(0)
	t.counters.totalErrors.Store(0)
	t.counters.blocksRun.Store(0)
	t.counters.deadlocksHit.Store(0)
	t.mu.Lock()
	t.lastOpsCount = 0
	t.lastErrCount = 0
	t.history = nil
	t.mu.Unlock()
	t.recordEvent("info", fmt.Sprintf("Reset %s synthetic rows back to preloaded baseline", t.schemaName))
	return nil
}

func (t *TargetRunner) snapshot() TargetSnapshot {
	avg, p95 := t.lat.stats()
	t.mu.Lock()
	defer t.mu.Unlock()
	status := "unconfigured"
	if t.configured {
		switch {
		case !t.connOK && t.lastErr != "":
			status = "error"
		case !t.connOK:
			status = "connecting"
		case t.cfg.Running:
			status = "running"
		default:
			status = "ready"
		}
	}
	hist := make([]HistoryPoint, len(t.history))
	copy(hist, t.history)
	evts := make([]EventEntry, len(t.events))
	copy(evts, t.events)
	return TargetSnapshot{
		ID:            t.id,
		Label:         t.label,
		Engine:        t.engine,
		SchemaName:    t.schemaName,
		Configured:    t.configured,
		Connected:     t.connOK,
		Status:        status,
		LastError:     t.lastErr,
		ActiveWorkers: len(t.workers),
		QPS:           t.curQPS,
		ErrorsPerSec:  t.curErrRate,
		AvgLatencyMs:  avg,
		P95LatencyMs:  p95,
		TotalOps:      t.counters.totalOps.Load(),
		TotalErrors:   t.counters.totalErrors.Load(),
		BlocksRun:     t.counters.blocksRun.Load(),
		DeadlocksHit:  t.counters.deadlocksHit.Load(),
		Ops: OpCounts{
			Select:    t.counters.selectOps.Load(),
			Insert:    t.counters.insertOps.Load(),
			Update:    t.counters.updateOps.Load(),
			Delete:    t.counters.deleteOps.Load(),
			Reporting: t.counters.reportingOps.Load(),
			TempDB:    t.counters.tempdbOps.Load(),
			Slow:      t.counters.slowOps.Load(),
		},
		Config:       t.cfg,
		History:      hist,
		RecentEvents: evts,
	}
}

// Controller manages multiple simulated database targets for the Web GUI.
type Controller struct {
	targets []*TargetRunner
	byID    map[string]*TargetRunner
}

func newController(rootCtx context.Context, pgDSN, mssqlDSN string, autostart bool) *Controller {
	pgDSN = strings.TrimSpace(pgDSN)
	mssqlDSN = strings.TrimSpace(mssqlDSN)
	initCfg := defaultTargetConfig()
	if autostart {
		p, _ := presetByID("oltp_balanced")
		initCfg = p.Config
	}
	c := &Controller{byID: make(map[string]*TargetRunner, 2)}
	// When only one DSN is provided, expose only that engine tab; when neither is set,
	// keep both visible as unconfigured so the UI explains setup status clearly.
	includeAll := pgDSN == "" && mssqlDSN == ""
	if includeAll || pgDSN != "" {
		pg := newTargetRunner(rootCtx, "postgres", "PostgreSQL", "postgres", "pagila", pgDSN, initCfg)
		c.targets = append(c.targets, pg)
		c.byID[pg.id] = pg
	}
	if includeAll || mssqlDSN != "" {
		ms := newTargetRunner(rootCtx, "mssql", "SQL Server", "mssql", "Northwind", mssqlDSN, initCfg)
		c.targets = append(c.targets, ms)
		c.byID[ms.id] = ms
	}
	return c
}

func (c *Controller) close() {
	for _, t := range c.targets {
		t.close()
	}
}

func (c *Controller) state() StatePayload {
	snaps := make([]TargetSnapshot, 0, len(c.targets))
	for _, t := range c.targets {
		snaps = append(snaps, t.snapshot())
	}
	return StatePayload{
		TsMs:    time.Now().UnixMilli(),
		Targets: snaps,
		Presets: Presets(),
	}
}

// StatePayload is the JSON payload returned by GET /api/state and SSE event: state.
type StatePayload struct {
	TsMs    int64            `json:"tsMs"`
	Targets []TargetSnapshot `json:"targets"`
	Presets []PresetInfo     `json:"presets"`
}

func randInt(maxVal int) int {
	if maxVal <= 1 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maxVal)))
	if err != nil {
		return 0
	}
	return int(n.Int64())
}
