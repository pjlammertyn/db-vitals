package alerting

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"db-vitals/server/internal/storage"
)

// AlarmEmitter broadcasts alarm state transitions (wired to SSE hub).
type AlarmEmitter func(alarm storage.Alarm)

// Engine evaluates snapshots against thresholds & 14-day baselines with hysteresis and blackout awareness.
type Engine struct {
	store    *storage.Store
	notifier *Notifier
	emit     AlarmEmitter

	mu           sync.Mutex
	breachStarts map[string]int64 // key: targetID|metric -> first breach epoch ms
}

func NewEngine(store *storage.Store, notifier *Notifier, emit AlarmEmitter) *Engine {
	return &Engine{
		store:        store,
		notifier:     notifier,
		emit:         emit,
		breachStarts: make(map[string]int64),
	}
}

func (e *Engine) EvaluateSnapshot(ctx context.Context, snap storage.Snapshot) {
	thresholds, err := e.store.ListThresholds(ctx, snap.TargetID)
	if err != nil || len(thresholds) == 0 {
		return
	}
	metrics := map[string]float64{
		"cpu_pct":               snap.CPUPct,
		"mem_pct":               snap.MemUsedPct,
		"blocked_count":         float64(snap.BlockedCount),
		"max_block_sec":         snap.MaxBlockSec,
		"io_read_stall_ms":      snap.IOReadStallMs,
		"io_write_stall_ms":     snap.IOWriteStallMs,
		"memory_grants_pending": float64(snap.MemoryGrantsPending),
	}
	if snap.HostCPUPct != nil {
		metrics["host_cpu_pct"] = *snap.HostCPUPct
	}
	if snap.PLESec != nil {
		metrics["ple_sec"] = *snap.PLESec
	}
	if snap.TempDBUsedMB != nil {
		metrics["tempdb_used_mb"] = *snap.TempDBUsedMB
	}

	inBlackout := e.IsInBlackout(ctx, snap.TargetID, time.UnixMilli(snap.TsMs))
	now := snap.TsMs
	if now == 0 {
		now = time.Now().UnixMilli()
	}

	for _, th := range thresholds {
		if !th.Enabled {
			continue
		}
		val, ok := metrics[th.Metric]
		if !ok {
			continue
		}
		sev, threshVal, baseVal := e.evalRule(ctx, snap.TargetID, th, val, now)
		alarmKey := th.Metric + ":instance"
		hKey := snap.TargetID + "|" + th.Metric

		if sev == "" {
			e.mu.Lock()
			delete(e.breachStarts, hKey)
			e.mu.Unlock()
			if resolved, err := e.store.ResolveAlarmByKey(ctx, snap.TargetID, alarmKey); err == nil && resolved != nil {
				if e.emit != nil {
					e.emit(*resolved)
				}
			}
			continue
		}

		// Hysteresis duration check.
		e.mu.Lock()
		start, seen := e.breachStarts[hKey]
		if !seen {
			start = now
			e.breachStarts[hKey] = start
		}
		e.mu.Unlock()
		if th.DurationS > 0 && now-start < int64(th.DurationS)*1000 {
			continue
		}

		summary := fmt.Sprintf("%s is %.2f (threshold %.2f)", th.Metric, val, threshVal)
		if inBlackout {
			summary += " [suppressed_by_blackout]"
		}
		mv := val
		tv := threshVal
		alarm := storage.Alarm{
			TargetID:       snap.TargetID,
			AlarmKey:       alarmKey,
			Category:       metricCategory(th.Metric),
			Severity:       sev,
			MetricValue:    &mv,
			ThresholdValue: &tv,
			BaselineValue:  baseVal,
			Summary:        summary,
			DetailJSON:     fmt.Sprintf(`{"blackout":%t}`, inBlackout),
		}
		saved, isNew, err := e.store.UpsertActiveAlarm(ctx, alarm)
		if err != nil {
			continue
		}
		if e.emit != nil {
			e.emit(saved)
		}
		if isNew && !inBlackout && saved.State == "active" && e.notifier != nil {
			e.notifier.EnqueueAlarm(ctx, saved)
		}
	}
}

func (e *Engine) evalRule(ctx context.Context, targetID string, th storage.Threshold, val float64, tsMs int64) (severity string, thresh float64, baseline *float64) {
	switch th.Comparator {
	case "lt":
		if val <= th.CritValue {
			return "critical", th.CritValue, nil
		}
		if val <= th.WarnValue {
			return "medium", th.WarnValue, nil
		}
	case "baseline_sigma":
		tm := time.UnixMilli(tsMs).UTC()
		b, err := e.store.GetBaseline(ctx, targetID, th.Metric, int(tm.Weekday()), tm.Hour())
		if err != nil || b == nil || b.SampleCount < 12 {
			return "", 0, nil
		}
		mean := b.MeanVal
		sigma := b.StddevVal
		if sigma < 1.0 {
			sigma = 1.0 // Minimum noise floor to avoid false positives on idle servers.
		}
		if val >= mean+th.CritValue*sigma {
			return "critical", mean + th.CritValue*sigma, &mean
		}
		if val >= mean+th.WarnValue*sigma {
			return "medium", mean + th.WarnValue*sigma, &mean
		}
	default: // "gt"
		if val >= th.CritValue {
			return "critical", th.CritValue, nil
		}
		if val >= th.WarnValue {
			return "medium", th.WarnValue, nil
		}
	}
	return "", 0, nil
}

// IsInBlackout checks enabled global and target-scoped blackout windows in their configured IANA timezone.
func (e *Engine) IsInBlackout(ctx context.Context, targetID string, now time.Time) bool {
	windows, err := e.store.ListBlackouts(ctx)
	if err != nil {
		return false
	}
	for _, w := range windows {
		if !w.Enabled {
			continue
		}
		if w.TargetID != "" && w.TargetID != targetID {
			continue
		}
		if matchBlackoutWindow(w, now) {
			return true
		}
	}
	return false
}

func matchBlackoutWindow(w storage.BlackoutWindow, now time.Time) bool {
	loc, err := time.LoadLocation(w.Timezone)
	if err != nil {
		loc = time.UTC
	}
	lt := now.In(loc)
	parts := strings.Split(w.StartHHMM, ":")
	if len(parts) != 2 {
		return false
	}
	hh, err1 := strconv.Atoi(parts[0])
	mm, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || hh < 0 || hh > 23 || mm < 0 || mm > 59 {
		return false
	}
	start := time.Date(lt.Year(), lt.Month(), lt.Day(), hh, mm, 0, 0, loc)
	if w.DayOfWeek != nil && int(lt.Weekday()) != *w.DayOfWeek {
		return false
	}
	end := start.Add(time.Duration(w.DurationM) * time.Minute)
	return !lt.Before(start) && lt.Before(end)
}

func metricCategory(metric string) string {
	switch {
	case strings.Contains(metric, "cpu"):
		return "cpu"
	case strings.Contains(metric, "mem") || strings.Contains(metric, "ple"):
		return "memory"
	case strings.Contains(metric, "block") || strings.Contains(metric, "deadlock"):
		return "blocking"
	case strings.Contains(metric, "wait"):
		return "wait"
	case strings.Contains(metric, "io_"):
		return "io"
	case strings.Contains(metric, "tempdb"):
		return "tempdb"
	case strings.Contains(metric, "backup"):
		return "backup"
	case strings.Contains(metric, "hadr"):
		return "hadr"
	case strings.Contains(metric, "job"):
		return "job"
	case strings.Contains(metric, "error_log"):
		return "error_log"
	case strings.Contains(metric, "collector"):
		return "collector"
	default:
		return "database"
	}
}
