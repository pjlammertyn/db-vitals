package api

import (
	"net/http"
	"sort"
	"strings"
	"time"

	"db-vitals/server/internal/collectors"
	"db-vitals/server/internal/storage"
)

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
		now := time.Now().UnixMilli()
		rows, err := s.store.Parquet.QueryASH(id, now-15*1000, now)
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"sessions": rows})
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
