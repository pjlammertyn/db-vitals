package api

import (
	"context"
	"encoding/json"
	"math"
	"sort"
	"strings"

	"db-vitals/server/internal/collectors"
	"db-vitals/server/internal/storage"
)

// ObserverImpact quantifies how much load on the monitored database is caused by db-vitals itself.
type ObserverImpact struct {
	WindowS              int     `json:"window_s"`
	CollectorRuns        int     `json:"collector_runs"`
	TotalCollectorMs     int64   `json:"total_collector_ms"`
	AvgCollectorMs       float64 `json:"avg_collector_ms"`
	SlowestCollector     string  `json:"slowest_collector"`
	SlowestCollectorMs   int64   `json:"slowest_collector_ms"`
	CollectorQueriesSec  float64 `json:"collector_queries_sec"`
	CollectorTimePctCore float64 `json:"collector_time_pct_core"`
	SelfActiveSessions   int     `json:"self_active_sessions"`
	TotalActiveSessions  int     `json:"total_active_sessions"`
	SelfASHCount         int     `json:"self_ash_count"`
	TotalASHCount        int     `json:"total_ash_count"`
	SelfBlockingCount    int     `json:"self_blocking_count"`
	SessionsPctOfTotal   float64 `json:"sessions_pct_of_total"`
	CPUPctOfTotal        float64 `json:"cpu_pct_of_total"`
	RequestsPctOfTotal   float64 `json:"requests_pct_of_total"`
	LogicalReadsPct      float64 `json:"logical_reads_pct"`
	IdleTarget           bool    `json:"idle_target"`
	Verdict              string  `json:"verdict"`
}

// OverviewWaitSummary aggregates wait time by category for the data-flow overview.
type OverviewWaitSummary struct {
	WaitCategory string  `json:"wait_category"`
	WaitTimeMs   int64   `json:"wait_time_ms"`
	Pct          float64 `json:"pct"`
}

// OverviewFileSummary summarizes latest I/O stall and activity per database file or relation.
type OverviewFileSummary struct {
	DatabaseName    string  `json:"database_name"`
	FileID          int32   `json:"file_id"`
	FileType        string  `json:"file_type"`
	PhysicalName    string  `json:"physical_name"`
	AvgReadStallMs  float64 `json:"avg_read_stall_ms"`
	AvgWriteStallMs float64 `json:"avg_write_stall_ms"`
	MaxStallMs      float64 `json:"max_stall_ms"`
	TotalOps        int64   `json:"total_ops"`
	SizeMB          float64 `json:"size_mb"`
}

// OverviewPayload powers the 4-column visual data-flow overview.
type OverviewPayload struct {
	TargetID       string                    `json:"target_id"`
	TsMs           int64                     `json:"ts_ms"`
	Snapshot       *storage.ParquetSnapshot  `json:"snapshot"`
	History        []storage.ParquetSnapshot `json:"history"`
	TopWaits       []OverviewWaitSummary     `json:"top_waits"`
	TopFiles       []OverviewFileSummary     `json:"top_files"`
	TempDB         *storage.TempDBStatRow    `json:"tempdb"`
	ObserverImpact ObserverImpact            `json:"observer_impact"`
}

func round2(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return math.Round(v*100) / 100
}

func clampPct(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

func snapshotToParquet(s *storage.Snapshot) *storage.ParquetSnapshot {
	if s == nil {
		return nil
	}
	out := &storage.ParquetSnapshot{
		TargetID:            s.TargetID,
		TsMs:                s.TsMs,
		CPUPct:              s.CPUPct,
		MemUsedPct:          s.MemUsedPct,
		ActiveSessions:      int32(s.ActiveSessions), // #nosec G115 -- session counts fit int32
		BlockedCount:        int32(s.BlockedCount),   // #nosec G115 -- blocked counts fit int32
		MaxBlockSec:         s.MaxBlockSec,
		IOReadStallMs:       s.IOReadStallMs,
		IOWriteStallMs:      s.IOWriteStallMs,
		BatchReqSec:         s.BatchReqSec,
		MemoryGrantsPending: int32(s.MemoryGrantsPending), // #nosec G115 -- pending grants fit int32
		PayloadJSON:         s.PayloadJSON,
	}
	if s.HostCPUPct != nil {
		out.HostCPUPct = *s.HostCPUPct
	}
	if s.PLESec != nil {
		out.PLESec = *s.PLESec
	}
	if s.BufferHitRatio != nil {
		out.BufferHitRatio = *s.BufferHitRatio
	}
	if s.TempDBUsedMB != nil {
		out.TempDBUsedMB = *s.TempDBUsedMB
	}
	return out
}

func parseSnapshotPayloadNums(raw string) (cpuCount int, selfActive int) {
	cpuCount = 1
	if raw == "" || raw == "{}" {
		return cpuCount, 0
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return cpuCount, 0
	}
	if v, ok := m["cpu_count"].(float64); ok && v >= 1 {
		cpuCount = int(v)
	}
	if v, ok := m["self_active_sessions"].(float64); ok && v >= 0 {
		selfActive = int(v)
	}
	return cpuCount, selfActive
}

func (s *Server) computeObserverImpact(ctx context.Context, targetID string, tsMs int64, snap *storage.ParquetSnapshot, ash []storage.AshSample) ObserverImpact {
	const windowS = 60
	const windowMs = int64(windowS * 1000)

	out := ObserverImpact{
		WindowS: windowS,
		Verdict: "negligible",
	}

	runs, _ := s.store.ListCollectorRunsInWindow(ctx, targetID, tsMs-windowMs, tsMs)
	for _, r := range runs {
		if r.Status == "skipped" {
			continue
		}
		out.CollectorRuns++
		dur := r.DurationMs
		if dur < 0 {
			dur = 0
		}
		out.TotalCollectorMs += dur
		if dur >= out.SlowestCollectorMs {
			out.SlowestCollectorMs = dur
			out.SlowestCollector = r.CollectorName
		}
	}
	if out.CollectorRuns > 0 {
		out.AvgCollectorMs = round2(float64(out.TotalCollectorMs) / float64(out.CollectorRuns))
	}
	out.CollectorQueriesSec = round2(float64(out.CollectorRuns) / float64(windowS))
	out.CollectorTimePctCore = round2(clampPct(float64(out.TotalCollectorMs) / float64(windowMs) * 100.0))

	cpuCount := 1
	var snapSelfActive int
	if snap != nil {
		cpuCount, snapSelfActive = parseSnapshotPayloadNums(snap.PayloadJSON)
		out.TotalActiveSessions = int(snap.ActiveSessions)
		out.SelfActiveSessions = snapSelfActive
	}

	selfPIDs := make(map[int32]bool)
	var totalASHCPUMs, selfASHCPUMs int64
	var totalASHReads, selfASHReads int64
	for _, sample := range ash {
		out.TotalASHCount++
		totalASHCPUMs += sample.CPUMs
		totalASHReads += sample.LogicalReads
		if strings.EqualFold(sample.AppName, collectors.CollectorAppName) {
			out.SelfASHCount++
			selfASHCPUMs += sample.CPUMs
			selfASHReads += sample.LogicalReads
			selfPIDs[sample.SessionID] = true
		}
	}
	if len(selfPIDs) > 0 {
		for _, sample := range ash {
			if !strings.EqualFold(sample.AppName, collectors.CollectorAppName) && sample.BlockingPID > 0 && selfPIDs[sample.BlockingPID] {
				out.SelfBlockingCount++
			}
		}
	}

	if out.TotalASHCount > 0 {
		out.SessionsPctOfTotal = round2(clampPct(float64(out.SelfASHCount) / float64(out.TotalASHCount) * 100.0))
	} else if snapSelfActive > 0 && out.TotalActiveSessions > 0 {
		out.SessionsPctOfTotal = round2(clampPct(float64(snapSelfActive) / float64(out.TotalActiveSessions) * 100.0))
	}

	if totalASHReads > 0 {
		out.LogicalReadsPct = round2(clampPct(float64(selfASHReads) / float64(totalASHReads) * 100.0))
	}

	if totalASHCPUMs > 0 {
		out.CPUPctOfTotal = round2(clampPct(float64(selfASHCPUMs) / float64(totalASHCPUMs) * 100.0))
	} else {
		selfHostCPUPct := float64(out.TotalCollectorMs) / (float64(windowMs) * float64(cpuCount)) * 100.0
		if snap != nil && snap.CPUPct > 0 {
			denom := snap.CPUPct
			if selfHostCPUPct > denom {
				denom = selfHostCPUPct
			}
			out.CPUPctOfTotal = round2(clampPct(selfHostCPUPct / denom * 100.0))
		} else {
			out.CPUPctOfTotal = round2(clampPct(selfHostCPUPct))
		}
	}

	out.IdleTarget = snap == nil || snap.BatchReqSec < 0.5
	if snap != nil && snap.BatchReqSec > 0 {
		denom := snap.BatchReqSec
		if out.CollectorQueriesSec > denom {
			denom = out.CollectorQueriesSec
		}
		out.RequestsPctOfTotal = round2(clampPct(out.CollectorQueriesSec / denom * 100.0))
	}

	switch {
	case out.SelfBlockingCount > 0 || out.CollectorTimePctCore >= 15:
		out.Verdict = "elevated"
	case out.CollectorTimePctCore >= 5:
		out.Verdict = "moderate"
	case out.CollectorTimePctCore >= 1:
		out.Verdict = "low"
	default:
		out.Verdict = "negligible"
	}
	return out
}

func summarizeTopWaits(waits []storage.WaitStatRow, limit int) []OverviewWaitSummary {
	if limit <= 0 {
		limit = 5
	}
	totals := make(map[string]int64)
	var grand int64
	for _, w := range waits {
		if w.WaitTimeMsDelta <= 0 {
			continue
		}
		cat := w.WaitCategory
		if cat == "" {
			cat = "Other"
		}
		totals[cat] += w.WaitTimeMsDelta
		grand += w.WaitTimeMsDelta
	}
	out := make([]OverviewWaitSummary, 0, len(totals))
	for cat, ms := range totals {
		pct := 0.0
		if grand > 0 {
			pct = round2(float64(ms) / float64(grand) * 100.0)
		}
		out = append(out, OverviewWaitSummary{WaitCategory: cat, WaitTimeMs: ms, Pct: pct})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].WaitTimeMs != out[j].WaitTimeMs {
			return out[i].WaitTimeMs > out[j].WaitTimeMs
		}
		return out[i].WaitCategory < out[j].WaitCategory
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func summarizeTopFiles(rows []storage.FileIORow, limit int) []OverviewFileSummary {
	if limit <= 0 {
		limit = 6
	}
	type fileKey struct {
		db string
		id int32
	}
	latest := make(map[fileKey]storage.FileIORow)
	for _, r := range rows {
		k := fileKey{db: r.DatabaseName, id: r.FileID}
		if prev, ok := latest[k]; !ok || r.TsMs >= prev.TsMs {
			latest[k] = r
		}
	}
	out := make([]OverviewFileSummary, 0, len(latest))
	for _, r := range latest {
		var avgR, avgW float64
		if r.ReadsDelta > 0 {
			avgR = round2(r.ReadStallMsDelta / float64(r.ReadsDelta))
		}
		if r.WritesDelta > 0 {
			avgW = round2(r.WriteStallMsDelta / float64(r.WritesDelta))
		}
		maxStall := avgR
		if avgW > maxStall {
			maxStall = avgW
		}
		out = append(out, OverviewFileSummary{
			DatabaseName:    r.DatabaseName,
			FileID:          r.FileID,
			FileType:        r.FileType,
			PhysicalName:    r.PhysicalName,
			AvgReadStallMs:  avgR,
			AvgWriteStallMs: avgW,
			MaxStallMs:      maxStall,
			TotalOps:        r.ReadsDelta + r.WritesDelta,
			SizeMB:          round2(r.SizeMB),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].MaxStallMs != out[j].MaxStallMs {
			return out[i].MaxStallMs > out[j].MaxStallMs
		}
		if out[i].TotalOps != out[j].TotalOps {
			return out[i].TotalOps > out[j].TotalOps
		}
		if out[i].DatabaseName != out[j].DatabaseName {
			return out[i].DatabaseName < out[j].DatabaseName
		}
		return out[i].FileID < out[j].FileID
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func downsampleSnapshots(snaps []storage.ParquetSnapshot, maxPts int) []storage.ParquetSnapshot {
	if maxPts <= 0 || len(snaps) <= maxPts {
		if snaps == nil {
			return make([]storage.ParquetSnapshot, 0)
		}
		return snaps
	}
	out := make([]storage.ParquetSnapshot, 0, maxPts)
	step := float64(len(snaps)-1) / float64(maxPts-1)
	for i := 0; i < maxPts; i++ {
		idx := int(math.Round(float64(i) * step))
		if idx >= len(snaps) {
			idx = len(snaps) - 1
		}
		out = append(out, snaps[idx])
	}
	return out
}

func (s *Server) buildOverviewData(
	ctx context.Context,
	targetID string,
	tsMs int64,
	snap *storage.ParquetSnapshot,
	ash []storage.AshSample,
	waits []storage.WaitStatRow,
	ioRows []storage.FileIORow,
	tempdb []storage.TempDBStatRow,
) (history []storage.ParquetSnapshot, topWaits []OverviewWaitSummary, topFiles []OverviewFileSummary, latestTempDB *storage.TempDBStatRow, impact ObserverImpact) {
	rawHist, _, _ := s.store.QuerySnapshotHistory(ctx, targetID, tsMs-15*60*1000, tsMs, "raw")
	if len(rawHist) == 0 {
		rawHist, _, _ = s.store.QuerySnapshotHistory(ctx, targetID, tsMs-15*60*1000, tsMs, "")
	}
	history = downsampleSnapshots(rawHist, 60)
	topWaits = summarizeTopWaits(waits, 5)
	topFiles = summarizeTopFiles(ioRows, 6)
	if len(tempdb) > 0 {
		t := tempdb[len(tempdb)-1]
		latestTempDB = &t
	}
	impact = s.computeObserverImpact(ctx, targetID, tsMs, snap, ash)
	return history, topWaits, topFiles, latestTempDB, impact
}
