package collectors

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"sync"
	"time"

	"db-vitals/server/internal/security"
	"db-vitals/server/internal/storage"
)

// EventSink receives real-time events from the 5-tier scheduler (wired to SSE + AlertEngine).
type EventSink interface {
	OnSnapshot(snap storage.Snapshot)
	OnCollectorStatus(targetID, collector, status, reason string)
}

// Engine manages per-target 5-tier read-only polling loops with quiet-hours spread and backoff.
type Engine struct {
	store          *storage.Store
	sink           EventSink
	redactLiterals bool
	hostAllowlist  []string
	logger         *slog.Logger

	mu      sync.Mutex
	cancels map[string]context.CancelFunc
	drivers map[string]DBDriver
	wg      sync.WaitGroup
}

// SetHostAllowlist configures RFC1918/CGNAT CIDRs or hosts allowed for opt-in host telemetry.
func (e *Engine) SetHostAllowlist(items []string) {
	e.mu.Lock()
	e.hostAllowlist = append([]string(nil), items...)
	e.mu.Unlock()
}

func NewEngine(store *storage.Store, sink EventSink, redactLiterals bool, logger *slog.Logger) *Engine {
	if logger == nil {
		logger = slog.Default()
	}
	return &Engine{
		store:          store,
		sink:           sink,
		redactLiterals: redactLiterals,
		logger:         logger,
		cancels:        make(map[string]context.CancelFunc),
		drivers:        make(map[string]DBDriver),
	}
}

func (e *Engine) Start(ctx context.Context) error {
	targets, err := e.store.ListTargets(ctx, "")
	if err != nil {
		return err
	}
	for _, t := range targets {
		if t.Enabled {
			e.StartTarget(ctx, t)
		}
	}
	return nil
}

func (e *Engine) Stop() {
	e.mu.Lock()
	for id, cancel := range e.cancels {
		cancel()
		delete(e.cancels, id)
	}
	e.mu.Unlock()
	e.wg.Wait()
}

func (e *Engine) ReloadTarget(ctx context.Context, targetID string) {
	e.StopTarget(targetID)
	t, err := e.store.GetTarget(ctx, targetID)
	if err != nil || !t.Enabled {
		return
	}
	e.StartTarget(ctx, t)
}

func (e *Engine) StopTarget(targetID string) {
	e.mu.Lock()
	if cancel, ok := e.cancels[targetID]; ok {
		cancel()
		delete(e.cancels, targetID)
	}
	delete(e.drivers, targetID)
	e.mu.Unlock()
}

func (e *Engine) driverFor(t storage.Target) DBDriver {
	e.mu.Lock()
	defer e.mu.Unlock()
	if d, ok := e.drivers[t.ID]; ok {
		return d
	}
	var d DBDriver
	if t.Engine == "mssql" {
		md := NewMSSQLDriver(t, e.store)
		md.hostAllowlist = e.hostAllowlist
		d = md
	} else {
		pd := NewPostgresDriver(t, e.store)
		pd.hostAllowlist = e.hostAllowlist
		d = pd
	}
	e.drivers[t.ID] = d
	return d
}

func (e *Engine) StartTarget(parentCtx context.Context, t storage.Target) {
	e.StopTarget(t.ID)
	ctx, cancel := context.WithCancel(parentCtx)
	drv := e.driverFor(t)

	e.mu.Lock()
	e.cancels[t.ID] = cancel
	e.mu.Unlock()

	overrides, _ := e.store.ListSchedules(ctx, t.ID)
	ovMap := make(map[string]storage.CollectorSchedule, len(overrides))
	for _, ov := range overrides {
		ovMap[ov.CollectorName] = ov
	}

	for _, spec := range AllCollectorSpecs {
		sc := spec
		if ov, ok := ovMap[spec.Name]; ok {
			if !ov.Enabled {
				continue
			}
			sc.IntervalS = ov.IntervalS
			sc.TimeoutMs = ov.TimeoutMs
			if ov.RunAtHHMM != nil {
				sc.RunAtHHMM = *ov.RunAtHHMM
			}
			sc.SpreadM = ov.SpreadMaxM
		} else if sc.Name == "overview_snapshot" && t.PollIntervalS > 0 {
			sc.IntervalS = t.PollIntervalS
		}
		e.wg.Add(1)
		go e.runLoop(ctx, t, drv, sc)
	}
}

func (e *Engine) runLoop(ctx context.Context, t storage.Target, drv DBDriver, spec CollectorSpec) {
	defer e.wg.Done()
	// Quiet-hours initial jitter spread for Tier 5 daily collectors.
	if spec.SpreadM > 0 {
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(spec.SpreadM*60+1)))
		if d := time.Duration(n.Int64()) * time.Second; d > 0 {
			timer := time.NewTimer(d)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}

	backoff := []time.Duration{5 * time.Second, 10 * time.Second, 30 * time.Second, 60 * time.Second}
	failCount := 0
	for {
		_, err := e.executeOnce(ctx, t, drv, spec)
		if err != nil {
			failCount++
			idx := failCount - 1
			if idx >= len(backoff) {
				idx = len(backoff) - 1
			}
			if e.sink != nil {
				e.sink.OnCollectorStatus(t.ID, spec.Name, "degraded", security.ScrubLogString(err.Error()))
			}
			timer := time.NewTimer(backoff[idx])
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		failCount = 0
		wait := time.Duration(spec.IntervalS) * time.Second
		if wait < time.Second {
			wait = time.Second
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (e *Engine) executeOnce(parentCtx context.Context, t storage.Target, drv DBDriver, spec CollectorSpec) (CollectorResult, error) {
	start := time.Now()
	timeout := time.Duration(spec.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	res, err := drv.RunCollector(ctx, spec.Name, e.redactLiterals)
	run := storage.CollectorRun{
		TargetID:      t.ID,
		CollectorName: spec.Name,
		StartedAtMs:   start.UnixMilli(),
		DurationMs:    elapsedMs(start),
		RowsCollected: res.RowsCollected,
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		run.Status = "timeout"
		run.ErrorCode = "TIMEOUT"
		run.ErrorMessage = "collector timed out"
	case err != nil:
		run.Status = "error"
		run.ErrorCode = "ERROR"
		run.ErrorMessage = security.ScrubLogString(err.Error())
	case res.SkippedReason != "":
		run.Status = "skipped"
		run.ErrorCode = res.SkippedReason
	default:
		run.Status = "ok"
	}
	_ = e.store.RecordCollectorRun(parentCtx, run)

	if err == nil && res.SkippedReason != "" && e.sink != nil {
		e.sink.OnCollectorStatus(t.ID, spec.Name, "skipped", res.SkippedReason)
	}
	if err == nil && res.Snapshot != nil && e.sink != nil {
		e.sink.OnSnapshot(*res.Snapshot)
	}
	return res, err
}

// RunCollectorNow executes one read-only collector on demand.
func (e *Engine) RunCollectorNow(ctx context.Context, targetID, collectorName string) (CollectorResult, error) {
	t, err := e.store.GetTarget(ctx, targetID)
	if err != nil {
		return CollectorResult{}, err
	}
	spec, ok := SpecByName(collectorName)
	if !ok {
		return CollectorResult{}, fmt.Errorf("unknown collector %q", collectorName)
	}
	drv := e.driverFor(t)
	return e.executeOnce(ctx, t, drv, spec)
}

func (e *Engine) TestTarget(ctx context.Context, targetID string) (TestResult, error) {
	t, err := e.store.GetTarget(ctx, targetID)
	if err != nil {
		return TestResult{}, err
	}
	drv := e.driverFor(t)
	res := drv.TestConnection(ctx)
	if res.OK && res.Platform != "" && res.Platform != t.Platform {
		_ = e.store.UpdateTargetPlatform(ctx, t.ID, res.Platform)
	}
	return res, nil
}

func (e *Engine) FetchPlan(ctx context.Context, targetID, sqlHash string, actual bool) (*storage.QueryPlan, error) {
	t, err := e.store.GetTarget(ctx, targetID)
	if err != nil {
		return nil, err
	}
	return e.driverFor(t).FetchPlan(ctx, sqlHash, actual, e.redactLiterals)
}

func (e *Engine) FetchFragmentation(ctx context.Context, targetID string) ([]FragmentationRow, error) {
	t, err := e.store.GetTarget(ctx, targetID)
	if err != nil {
		return nil, err
	}
	return e.driverFor(t).FetchFragmentation(ctx)
}
