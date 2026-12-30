package storage

import (
	"context"
	"log/slog"
	"math"
	"sort"
	"time"
)

// Compactor runs ASH flushes, snapshot compaction, rollup downsampling,
// 14-day baseline recalculation, and retention pruning.
type Compactor struct {
	store         *Store
	retentionDays int
	logger        *slog.Logger
}

func NewCompactor(store *Store, retentionDays int, logger *slog.Logger) *Compactor {
	if retentionDays < 1 {
		retentionDays = 90
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Compactor{store: store, retentionDays: retentionDays, logger: logger}
}

func (c *Compactor) Run(ctx context.Context) {
	// Initial retention prune on startup per spec 02 §3.
	if err := c.PruneRetention(ctx); err != nil {
		c.logger.Warn("initial retention prune failed", slog.String("error", err.Error()))
	}

	ashTicker := time.NewTicker(10 * time.Second)
	compactTicker := time.NewTicker(15 * time.Minute)
	rollupTicker := time.NewTicker(1 * time.Hour)
	pruneTicker := time.NewTicker(6 * time.Hour)
	baselineTicker := time.NewTicker(1 * time.Hour)
	defer ashTicker.Stop()
	defer compactTicker.Stop()
	defer rollupTicker.Stop()
	defer pruneTicker.Stop()
	defer baselineTicker.Stop()

	lastBaselineDay := ""
	for {
		select {
		case <-ctx.Done():
			_ = c.store.Parquet.FlushASH()
			return
		case <-ashTicker.C:
			if err := c.store.Parquet.FlushASH(); err != nil {
				c.logger.Warn("ASH flush failed", slog.String("error", err.Error()))
			}
		case <-compactTicker.C:
			if _, err := c.CompactSnapshots(ctx); err != nil {
				c.logger.Warn("snapshot compaction failed", slog.String("error", err.Error()))
			}
		case <-rollupTicker.C:
			if err := c.ComputeRollups(ctx); err != nil {
				c.logger.Warn("rollup computation failed", slog.String("error", err.Error()))
			}
		case <-pruneTicker.C:
			if err := c.PruneRetention(ctx); err != nil {
				c.logger.Warn("retention prune failed", slog.String("error", err.Error()))
			}
		case <-baselineTicker.C:
			now := time.Now().UTC()
			day := now.Format("2006-01-02")
			if now.Hour() == 2 && lastBaselineDay != day {
				lastBaselineDay = day
				if err := c.RecomputeBaselines(ctx); err != nil {
					c.logger.Warn("baseline recalculation failed", slog.String("error", err.Error()))
				}
			}
		}
	}
}

// CompactSnapshots moves SQLite snapshots older than 60 minutes into hourly Zstd Parquet files.
func (c *Compactor) CompactSnapshots(ctx context.Context) (int, error) {
	cutoff := time.Now().UnixMilli() - HotSnapshotWindowMs
	rows, err := c.store.DB.QueryContext(ctx, `
		SELECT id, target_id, ts_ms, cpu_pct, COALESCE(host_cpu_pct, 0), mem_used_pct,
			COALESCE(ple_sec, 0), COALESCE(buffer_hit_ratio, 0), active_sessions, blocked_count,
			max_block_sec, io_read_stall_ms, io_write_stall_ms, batch_req_sec,
			COALESCE(tempdb_used_mb, 0), memory_grants_pending, payload_json
		FROM snapshots WHERE ts_ms < ? ORDER BY target_id, ts_ms ASC LIMIT 10000
	`, cutoff)
	if err != nil {
		return 0, err
	}
	byTarget := make(map[string][]ParquetSnapshot)
	var ids []int64
	for rows.Next() {
		var id int64
		var ps ParquetSnapshot
		var active, blocked, pending int
		if err := rows.Scan(&id, &ps.TargetID, &ps.TsMs, &ps.CPUPct, &ps.HostCPUPct, &ps.MemUsedPct,
			&ps.PLESec, &ps.BufferHitRatio, &active, &blocked, &ps.MaxBlockSec,
			&ps.IOReadStallMs, &ps.IOWriteStallMs, &ps.BatchReqSec, &ps.TempDBUsedMB, &pending, &ps.PayloadJSON); err != nil {
			_ = rows.Close()
			return 0, err
		}
		ps.ActiveSessions = int32(active)       // #nosec G115
		ps.BlockedCount = int32(blocked)        // #nosec G115
		ps.MemoryGrantsPending = int32(pending) // #nosec G115
		byTarget[ps.TargetID] = append(byTarget[ps.TargetID], ps)
		ids = append(ids, id)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, nil
	}

	for tid, batch := range byTarget {
		if err := AppendStream(c.store.Parquet, tid, "snapshots", batch, func(r ParquetSnapshot) int64 { return r.TsMs }); err != nil {
			return 0, err
		}
	}

	tx, err := c.store.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.PrepareContext(ctx, `DELETE FROM snapshots WHERE id = ?`)
	if err != nil {
		return 0, err
	}
	defer func() { _ = stmt.Close() }()
	for _, id := range ids {
		if _, err := stmt.ExecContext(ctx, id); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(ids), nil
}

// ComputeRollups builds 5m and 1h daily Parquet rollups for snapshots across the last 2 UTC days.
func (c *Compactor) ComputeRollups(ctx context.Context) error {
	targets, err := c.store.ListTargets(ctx, "")
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	for _, t := range targets {
		for _, offsetDays := range []int{0, 1} {
			dayStart := now.Truncate(24*time.Hour).AddDate(0, 0, -offsetDays)
			dayEnd := dayStart.Add(24*time.Hour - time.Millisecond)
			dayStr := dayStart.Format("2006-01-02")

			raw, err := ReadStreamRange(c.store.Parquet, t.ID, "snapshots", dayStart.UnixMilli(), dayEnd.UnixMilli(), func(r ParquetSnapshot) int64 { return r.TsMs })
			if err != nil || len(raw) == 0 {
				continue
			}
			for _, res := range []struct {
				name   string
				bucket int64
			}{
				{"5m", 5 * 60 * 1000},
				{"1h", 60 * 60 * 1000},
			} {
				rolled := aggregateSnapshotRollup(t.ID, raw, res.bucket)
				if err := WriteRollup(c.store.Parquet, t.ID, "snapshots", res.name, dayStr, rolled); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func aggregateSnapshotRollup(targetID string, rows []ParquetSnapshot, bucketMs int64) []ParquetSnapshot {
	type acc struct {
		count int
		sum   ParquetSnapshot
	}
	buckets := make(map[int64]*acc)
	for _, r := range rows {
		key := (r.TsMs / bucketMs) * bucketMs
		a, ok := buckets[key]
		if !ok {
			a = &acc{}
			buckets[key] = a
		}
		a.count++
		a.sum.CPUPct += r.CPUPct
		a.sum.HostCPUPct += r.HostCPUPct
		a.sum.MemUsedPct += r.MemUsedPct
		a.sum.PLESec += r.PLESec
		a.sum.BufferHitRatio += r.BufferHitRatio
		a.sum.ActiveSessions += r.ActiveSessions
		a.sum.BlockedCount += r.BlockedCount
		if r.MaxBlockSec > a.sum.MaxBlockSec {
			a.sum.MaxBlockSec = r.MaxBlockSec
		}
		a.sum.IOReadStallMs += r.IOReadStallMs
		a.sum.IOWriteStallMs += r.IOWriteStallMs
		a.sum.BatchReqSec += r.BatchReqSec
		a.sum.TempDBUsedMB += r.TempDBUsedMB
		if r.MemoryGrantsPending > a.sum.MemoryGrantsPending {
			a.sum.MemoryGrantsPending = r.MemoryGrantsPending
		}
	}
	keys := make([]int64, 0, len(buckets))
	for k := range buckets {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	out := make([]ParquetSnapshot, 0, len(keys))
	for _, k := range keys {
		a := buckets[k]
		f := float64(a.count)
		out = append(out, ParquetSnapshot{
			TargetID:            targetID,
			TsMs:                k,
			CPUPct:              a.sum.CPUPct / f,
			HostCPUPct:          a.sum.HostCPUPct / f,
			MemUsedPct:          a.sum.MemUsedPct / f,
			PLESec:              a.sum.PLESec / f,
			BufferHitRatio:      a.sum.BufferHitRatio / f,
			ActiveSessions:      int32(math.Round(float64(a.sum.ActiveSessions) / f)), // #nosec G115
			BlockedCount:        int32(math.Round(float64(a.sum.BlockedCount) / f)),   // #nosec G115
			MaxBlockSec:         a.sum.MaxBlockSec,
			IOReadStallMs:       a.sum.IOReadStallMs / f,
			IOWriteStallMs:      a.sum.IOWriteStallMs / f,
			BatchReqSec:         a.sum.BatchReqSec / f,
			TempDBUsedMB:        a.sum.TempDBUsedMB / f,
			MemoryGrantsPending: a.sum.MemoryGrantsPending,
			PayloadJSON:         "{}",
		})
	}
	return out
}

// RecomputeBaselines updates 14-day rolling (day_of_week, hour_of_day) statistics.
func (c *Compactor) RecomputeBaselines(ctx context.Context) error {
	targets, err := c.store.ListTargets(ctx, "")
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	fromMs := now.AddDate(0, 0, -14).UnixMilli()
	toMs := now.UnixMilli()

	for _, t := range targets {
		snaps, _, err := c.store.QuerySnapshotHistory(ctx, t.ID, fromMs, toMs, "5m")
		if err != nil || len(snaps) == 0 {
			continue
		}
		type slotKey struct {
			metric string
			dow    int
			hour   int
		}
		buckets := make(map[slotKey][]float64)
		add := func(metric string, tsMs int64, val float64) {
			tm := time.UnixMilli(tsMs).UTC()
			k := slotKey{metric: metric, dow: int(tm.Weekday()), hour: tm.Hour()}
			buckets[k] = append(buckets[k], val)
		}
		for _, s := range snaps {
			add("cpu_pct", s.TsMs, s.CPUPct)
			add("mem_pct", s.TsMs, s.MemUsedPct)
			add("io_read_stall_ms", s.TsMs, s.IOReadStallMs)
			add("io_write_stall_ms", s.TsMs, s.IOWriteStallMs)
			add("batch_req_sec", s.TsMs, s.BatchReqSec)
			if s.PLESec > 0 {
				add("ple_sec", s.TsMs, s.PLESec)
			}
			if s.TempDBUsedMB > 0 {
				add("tempdb_used_mb", s.TsMs, s.TempDBUsedMB)
			}
		}
		for k, vals := range buckets {
			b := computeStats(t.ID, k.metric, k.dow, k.hour, vals, toMs)
			if err := c.store.UpsertBaseline(ctx, b); err != nil {
				return err
			}
		}
	}
	return nil
}

func computeStats(targetID, metric string, dow, hour int, vals []float64, nowMs int64) Baseline {
	sort.Float64s(vals)
	n := len(vals)
	var sum float64
	for _, v := range vals {
		sum += v
	}
	mean := sum / float64(n)
	var variance float64
	for _, v := range vals {
		d := v - mean
		variance += d * d
	}
	stddev := math.Sqrt(variance / float64(n))
	pct := func(p float64) float64 {
		idx := int(math.Ceil(p*float64(n))) - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= n {
			idx = n - 1
		}
		return vals[idx]
	}
	return Baseline{
		TargetID:    targetID,
		Metric:      metric,
		DayOfWeek:   dow,
		HourOfDay:   hour,
		SampleCount: n,
		MeanVal:     mean,
		StddevVal:   stddev,
		P50Val:      pct(0.50),
		P95Val:      pct(0.95),
		P99Val:      pct(0.99),
		UpdatedAtMs: nowMs,
	}
}

// PruneRetention enforces SQLite and cold Parquet retention per docs/storage.md §3.
func (c *Compactor) PruneRetention(ctx context.Context) error {
	now := time.Now().UTC()
	runsCutoff := now.AddDate(0, 0, -30).UnixMilli()
	auditDays := c.retentionDays
	if auditDays < 365 {
		auditDays = 365
	}
	auditCutoff := now.AddDate(0, 0, -auditDays).UnixMilli()
	dataCutoff := now.AddDate(0, 0, -c.retentionDays).UnixMilli()

	queries := []struct {
		sql string
		arg any
	}{
		{`DELETE FROM collector_runs WHERE started_at_ms < ?`, runsCutoff},
		{`DELETE FROM security_audit_log WHERE ts_ms < ?`, auditCutoff},
		{`DELETE FROM diagnostic_events WHERE ts_ms < ?`, dataCutoff},
		{`DELETE FROM config_snapshots WHERE ts_ms < ?`, dataCutoff},
		{`DELETE FROM health_checks WHERE ts_ms < ?`, dataCutoff},
		{`DELETE FROM alarms WHERE state = 'resolved' AND last_seen_ms < ?`, dataCutoff},
	}
	for _, q := range queries {
		if _, err := c.store.DB.ExecContext(ctx, q.sql, q.arg); err != nil {
			return err
		}
	}

	cutoffDay := now.AddDate(0, 0, -c.retentionDays).Format("2006-01-02")
	_, err := c.store.Parquet.PruneOlderThan(cutoffDay)
	return err
}
