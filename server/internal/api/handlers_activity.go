package api

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"db-vitals/server/internal/collectors"
	"db-vitals/server/internal/storage"
)

const (
	emptySQLHash             = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	maxSessionHistorySamples = 5000
)

type activeSessionRow struct {
	storage.AshSample
	SampleCount int   `json:"sample_count"`
	FirstSeenMs int64 `json:"first_seen_ms"`
}

type sessionQuerySummary struct {
	SQLHash         string  `json:"sql_hash"`
	SQLText         string  `json:"sql_text"`
	DatabaseName    string  `json:"database_name"`
	SampleCount     int     `json:"sample_count"`
	FirstSeenMs     int64   `json:"first_seen_ms"`
	LastSeenMs      int64   `json:"last_seen_ms"`
	MaxDurationMs   int64   `json:"max_duration_ms"`
	TotalCPUMs      int64   `json:"total_cpu_ms"`
	MaxCPUMs        int64   `json:"max_cpu_ms"`
	MaxLogicalReads int64   `json:"max_logical_reads"`
	MaxMemGrantKB   int64   `json:"max_mem_grant_kb"`
	MaxTempDBMB     float64 `json:"max_tempdb_mb"`
	TopWaitEvent    string  `json:"top_wait_event"`
	BlockedSamples  int     `json:"blocked_samples"`
}

type sessionHistorySummary struct {
	SessionID      int32          `json:"session_id"`
	FromMs         int64          `json:"from_ms"`
	ToMs           int64          `json:"to_ms"`
	TotalSamples   int            `json:"total_samples"`
	DistinctSQL    int            `json:"distinct_sql"`
	BlockedSamples int            `json:"blocked_samples"`
	FirstSeenMs    int64          `json:"first_seen_ms"`
	LastSeenMs     int64          `json:"last_seen_ms"`
	WaitBreakdown  map[string]int `json:"wait_breakdown"`
}

func normalizeSQLHash(hash string) string {
	if hash == "" || hash == emptySQLHash {
		return ""
	}
	return hash
}

func (s *Server) registerActivityRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/targets/{id}/ash", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		fromMs, toMs := parseWindow(r, 15*time.Minute)
		groupBy := r.URL.Query().Get("group_by")
		if groupBy == "" {
			groupBy = "wait_category"
		}
		filters := parseASHFilters(r.URL.Query().Get("filter"))

		rows, err := s.store.Parquet.QueryASH(id, fromMs, toMs)
		if err != nil {
			writeErr(w, err)
			return
		}
		filtered := make([]storage.AshSample, 0, len(rows))
		totals := make(map[string]int)
		buckets := make(map[int64]map[string]int)
		for _, row := range rows {
			if !matchesASHFilter(row, filters) {
				continue
			}
			filtered = append(filtered, row)
			k := ashDimValue(row, groupBy)
			totals[k]++
			sec := (row.TsMs / 1000) * 1000
			if buckets[sec] == nil {
				buckets[sec] = make(map[string]int)
			}
			buckets[sec][k]++
		}
		type kv struct {
			Key   string `json:"key"`
			Count int    `json:"count"`
		}
		topN := make([]kv, 0, len(totals))
		for k, v := range totals {
			topN = append(topN, kv{Key: k, Count: v})
		}
		sort.Slice(topN, func(i, j int) bool { return topN[i].Count > topN[j].Count })
		writeJSON(w, http.StatusOK, map[string]any{
			"group_by": groupBy,
			"total":    len(filtered),
			"top":      topN,
			"buckets":  buckets,
		})
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/sessions", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		tsMs := parseInt64Query(r, "ts_ms", time.Now().UnixMilli())
		windowS := parseIntQuery(r, "window_s", 15)
		if windowS < 5 {
			windowS = 5
		} else if windowS > 300 {
			windowS = 300
		}
		rows, err := s.store.Parquet.QueryASH(id, tsMs-int64(windowS)*1000, tsMs)
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"sessions": dedupeActiveSessions(rows), "ts_ms": tsMs, "window_s": windowS})
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/sessions/{session_id}/history", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		parsedID, err := strconv.ParseInt(r.PathValue("session_id"), 10, 32)
		if err != nil || parsedID <= 0 {
			writeErr(w, fmt.Errorf("%w: invalid session_id", ErrValidation))
			return
		}
		sessionID := int32(parsedID)
		fromMs, toMs := parseWindow(r, time.Hour)
		rows, err := s.store.Parquet.QueryASH(id, fromMs, toMs)
		if err != nil {
			writeErr(w, err)
			return
		}

		type queryAgg struct {
			summary    sessionQuerySummary
			waitCounts map[string]int
		}

		summary := sessionHistorySummary{
			SessionID:     sessionID,
			FromMs:        fromMs,
			ToMs:          toMs,
			WaitBreakdown: make(map[string]int),
		}
		samples := make([]storage.AshSample, 0)
		byQuery := make(map[string]*queryAgg)

		for _, row := range rows {
			if row.SessionID != sessionID {
				continue
			}
			samples = append(samples, row)
			summary.TotalSamples++
			if row.BlockingPID > 0 {
				summary.BlockedSamples++
			}
			if summary.FirstSeenMs == 0 || row.TsMs < summary.FirstSeenMs {
				summary.FirstSeenMs = row.TsMs
			}
			if row.TsMs > summary.LastSeenMs {
				summary.LastSeenMs = row.TsMs
			}
			wc := row.WaitCategory
			if wc == "" {
				wc = "Unknown"
			}
			summary.WaitBreakdown[wc]++

			normHash := normalizeSQLHash(row.SQLHash)
			agg, ok := byQuery[normHash]
			if !ok {
				agg = &queryAgg{
					summary: sessionQuerySummary{
						SQLHash:         normHash,
						DatabaseName:    row.DatabaseName,
						SampleCount:     0,
						FirstSeenMs:     row.TsMs,
						LastSeenMs:      row.TsMs,
						MaxDurationMs:   row.DurationMs,
						MaxCPUMs:        row.CPUMs,
						MaxLogicalReads: row.LogicalReads,
						MaxMemGrantKB:   row.MemGrantKB,
						MaxTempDBMB:     row.TempDBMB,
					},
					waitCounts: make(map[string]int),
				}
				byQuery[normHash] = agg
			}
			agg.summary.SampleCount++
			if row.TsMs < agg.summary.FirstSeenMs {
				agg.summary.FirstSeenMs = row.TsMs
			}
			if row.TsMs > agg.summary.LastSeenMs {
				agg.summary.LastSeenMs = row.TsMs
				if row.DatabaseName != "" {
					agg.summary.DatabaseName = row.DatabaseName
				}
			}
			if row.DurationMs > agg.summary.MaxDurationMs {
				agg.summary.MaxDurationMs = row.DurationMs
			}
			agg.summary.TotalCPUMs += row.CPUMs
			if row.CPUMs > agg.summary.MaxCPUMs {
				agg.summary.MaxCPUMs = row.CPUMs
			}
			if row.LogicalReads > agg.summary.MaxLogicalReads {
				agg.summary.MaxLogicalReads = row.LogicalReads
			}
			if row.MemGrantKB > agg.summary.MaxMemGrantKB {
				agg.summary.MaxMemGrantKB = row.MemGrantKB
			}
			if row.TempDBMB > agg.summary.MaxTempDBMB {
				agg.summary.MaxTempDBMB = row.TempDBMB
			}
			if row.BlockingPID > 0 {
				agg.summary.BlockedSamples++
			}
			we := row.WaitEvent
			if we == "" {
				we = wc
			}
			agg.waitCounts[we]++
		}

		sort.Slice(samples, func(i, j int) bool { return samples[i].TsMs > samples[j].TsMs })
		if len(samples) > maxSessionHistorySamples {
			samples = samples[:maxSessionHistorySamples]
		}

		queries := make([]sessionQuerySummary, 0, len(byQuery))
		distinctSQL := 0
		for normHash, agg := range byQuery {
			topWait := ""
			topCount := -1
			for we, cnt := range agg.waitCounts {
				if cnt > topCount || (cnt == topCount && we < topWait) {
					topWait = we
					topCount = cnt
				}
			}
			agg.summary.TopWaitEvent = topWait
			if normHash != "" {
				distinctSQL++
				if entry, err := s.store.GetSQLText(r.Context(), id, normHash); err == nil {
					agg.summary.SQLText = entry.SQLText
					if agg.summary.DatabaseName == "" {
						agg.summary.DatabaseName = entry.DatabaseName
					}
				}
			}
			queries = append(queries, agg.summary)
		}
		summary.DistinctSQL = distinctSQL

		sort.Slice(queries, func(i, j int) bool {
			if queries[i].LastSeenMs != queries[j].LastSeenMs {
				return queries[i].LastSeenMs > queries[j].LastSeenMs
			}
			return queries[i].SampleCount > queries[j].SampleCount
		})

		writeJSON(w, http.StatusOK, map[string]any{
			"summary": summary,
			"queries": queries,
			"samples": samples,
		})
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/blocking", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		tsMs := parseInt64Query(r, "ts_ms", time.Now().UnixMilli())
		rows, _ := s.store.Parquet.QueryASH(id, tsMs-30*1000, tsMs)
		var blocked []storage.AshSample
		for _, row := range rows {
			if row.BlockingPID > 0 {
				blocked = append(blocked, row)
			}
		}
		var reports []storage.DiagnosticEvent
		if r.URL.Query().Get("include_reports") == "true" {
			reports, _ = s.store.ListDiagnosticEvents(r.Context(), id, "blocked_process", "", tsMs-3600*1000, tsMs, 100)
		}
		writeJSON(w, http.StatusOK, map[string]any{"blocked": blocked, "reports": reports})
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/waits", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		fromMs, toMs := parseWindow(r, time.Hour)
		includeBenign := r.URL.Query().Get("include_benign") == "true"
		poisonOnly := r.URL.Query().Get("poison_only") == "true"
		rows, err := storage.ReadStreamRange(s.store.Parquet, id, "wait_stats", fromMs, toMs, func(row storage.WaitStatRow) int64 { return row.TsMs })
		if err != nil {
			writeErr(w, err)
			return
		}
		out := make([]storage.WaitStatRow, 0, len(rows))
		for _, row := range rows {
			if poisonOnly && !row.IsPoison {
				continue
			}
			if !includeBenign && collectors.IsBenignWait(row.WaitType) {
				continue
			}
			out = append(out, row)
		}
		writeJSON(w, http.StatusOK, out)
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/perfmon", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		fromMs, toMs := parseWindow(r, time.Hour)
		rows, err := storage.ReadStreamRange(s.store.Parquet, id, "perfmon_counters", fromMs, toMs, func(row storage.PerfmonCounterRow) int64 { return row.TsMs })
		if err != nil {
			writeErr(w, err)
			return
		}
		resp := map[string]any{"counters": rows}
		if r.URL.Query().Get("include_baseline") == "true" {
			baselines, _ := s.store.ListBaselines(r.Context(), id, "")
			resp["baselines"] = baselines
		}
		writeJSON(w, http.StatusOK, resp)
	})
}

func parseASHFilters(raw string) map[string]string {
	m := make(map[string]string)
	if raw == "" {
		return m
	}
	for _, pair := range strings.Split(raw, ",") {
		parts := strings.SplitN(pair, ":", 2)
		if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
			m[parts[0]] = parts[1]
		}
	}
	return m
}

func ashDimValue(s storage.AshSample, dim string) string {
	switch dim {
	case "wait_event":
		return s.WaitEvent
	case "sql_hash":
		return s.SQLHash
	case "database_name":
		return s.DatabaseName
	case "login_name":
		return s.LoginName
	case "app_name":
		return s.AppName
	case "host_name":
		return s.HostName
	default:
		return s.WaitCategory
	}
}

func matchesASHFilter(s storage.AshSample, filters map[string]string) bool {
	for k, v := range filters {
		if ashDimValue(s, k) != v {
			return false
		}
	}
	return true
}

func dedupeActiveSessions(rows []storage.AshSample) []activeSessionRow {
	bySession := make(map[int32]activeSessionRow)
	for _, row := range rows {
		cur, ok := bySession[row.SessionID]
		if !ok {
			bySession[row.SessionID] = activeSessionRow{
				AshSample:   row,
				SampleCount: 1,
				FirstSeenMs: row.TsMs,
			}
			continue
		}
		cur.SampleCount++
		if row.TsMs < cur.FirstSeenMs {
			cur.FirstSeenMs = row.TsMs
		}
		if row.TsMs >= cur.TsMs {
			cur.AshSample = row
		}
		bySession[row.SessionID] = cur
	}
	deduped := make([]activeSessionRow, 0, len(bySession))
	for _, row := range bySession {
		deduped = append(deduped, row)
	}
	sort.Slice(deduped, func(i, j int) bool {
		iBlocked := deduped[i].BlockingPID > 0
		jBlocked := deduped[j].BlockingPID > 0
		if iBlocked != jBlocked {
			return iBlocked
		}
		if deduped[i].DurationMs != deduped[j].DurationMs {
			return deduped[i].DurationMs > deduped[j].DurationMs
		}
		return deduped[i].SessionID < deduped[j].SessionID
	})
	return deduped
}

func summarizeRunningQueries(ctx context.Context, store *storage.Store, targetID string, rows []storage.AshSample) []sessionQuerySummary {
	type queryAgg struct {
		summary    sessionQuerySummary
		waitCounts map[string]int
	}
	byQuery := make(map[string]*queryAgg)
	for _, row := range rows {
		normHash := normalizeSQLHash(row.SQLHash)
		if normHash == "" {
			continue
		}
		agg, ok := byQuery[normHash]
		if !ok {
			agg = &queryAgg{
				summary: sessionQuerySummary{
					SQLHash:         normHash,
					DatabaseName:    row.DatabaseName,
					FirstSeenMs:     row.TsMs,
					LastSeenMs:      row.TsMs,
					MaxDurationMs:   row.DurationMs,
					MaxCPUMs:        row.CPUMs,
					MaxLogicalReads: row.LogicalReads,
					MaxMemGrantKB:   row.MemGrantKB,
					MaxTempDBMB:     row.TempDBMB,
				},
				waitCounts: make(map[string]int),
			}
			byQuery[normHash] = agg
		}
		agg.summary.SampleCount++
		if row.TsMs < agg.summary.FirstSeenMs {
			agg.summary.FirstSeenMs = row.TsMs
		}
		if row.TsMs > agg.summary.LastSeenMs {
			agg.summary.LastSeenMs = row.TsMs
			if row.DatabaseName != "" {
				agg.summary.DatabaseName = row.DatabaseName
			}
		}
		if row.DurationMs > agg.summary.MaxDurationMs {
			agg.summary.MaxDurationMs = row.DurationMs
		}
		agg.summary.TotalCPUMs += row.CPUMs
		if row.CPUMs > agg.summary.MaxCPUMs {
			agg.summary.MaxCPUMs = row.CPUMs
		}
		if row.LogicalReads > agg.summary.MaxLogicalReads {
			agg.summary.MaxLogicalReads = row.LogicalReads
		}
		if row.MemGrantKB > agg.summary.MaxMemGrantKB {
			agg.summary.MaxMemGrantKB = row.MemGrantKB
		}
		if row.TempDBMB > agg.summary.MaxTempDBMB {
			agg.summary.MaxTempDBMB = row.TempDBMB
		}
		if row.BlockingPID > 0 {
			agg.summary.BlockedSamples++
		}
		we := row.WaitEvent
		if we == "" {
			we = row.WaitCategory
		}
		agg.waitCounts[we]++
	}
	out := make([]sessionQuerySummary, 0, len(byQuery))
	for normHash, agg := range byQuery {
		topWait := ""
		topCount := -1
		for we, cnt := range agg.waitCounts {
			if cnt > topCount || (cnt == topCount && we < topWait) {
				topWait = we
				topCount = cnt
			}
		}
		agg.summary.TopWaitEvent = topWait
		if entry, err := store.GetSQLText(ctx, targetID, normHash); err == nil {
			agg.summary.SQLText = entry.SQLText
			if agg.summary.DatabaseName == "" {
				agg.summary.DatabaseName = entry.DatabaseName
			}
		}
		out = append(out, agg.summary)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].MaxDurationMs != out[j].MaxDurationMs {
			return out[i].MaxDurationMs > out[j].MaxDurationMs
		}
		return out[i].SampleCount > out[j].SampleCount
	})
	return out
}
