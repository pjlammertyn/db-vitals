package api

import (
	"net/http"
	"strconv"
	"time"

	"db-vitals/server/internal/storage"
)

func (s *Server) registerCollectorRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/targets/{id}/schedules", func(w http.ResponseWriter, r *http.Request) {
		rows, err := s.store.ListSchedules(r.Context(), r.PathValue("id"))
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, rows)
	})

	mux.HandleFunc("PUT /api/v1/targets/{id}/schedules", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var items []storage.CollectorSchedule
		if err := decodeJSON(r, &items); err != nil {
			writeErr(w, err)
			return
		}
		if err := s.store.UpsertSchedules(r.Context(), id, items); err != nil {
			writeErr(w, err)
			return
		}
		if s.collector != nil {
			s.collector.ReloadTarget(r.Context(), id)
		}
		s.auditReq(r, "schedules_updated", "target", id, "ok", `{}`)
		writeJSON(w, http.StatusOK, map[string]any{"updated": len(items)})
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/collection-health", func(w http.ResponseWriter, r *http.Request) {
		rows, err := s.store.ListCollectorRuns(r.Context(), r.PathValue("id"), r.URL.Query().Get("collector"), parseIntQuery(r, "limit", 200))
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, rows)
	})

	mux.HandleFunc("POST /api/v1/targets/{id}/collectors/{name}/run", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		name := r.PathValue("name")
		if s.collector == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "collector engine unavailable"})
			return
		}
		res, err := s.collector.RunCollectorNow(r.Context(), id, name)
		if err != nil {
			writeErr(w, err)
			return
		}
		s.auditReq(r, "collector_run_now", "collector", id+"/"+name, "ok", `{}`)
		writeJSON(w, http.StatusOK, res)
	})

	// SSE stream (authenticated strictly by ticket, cookie, or mTLS — never ?token=).
	mux.HandleFunc("GET /api/v1/targets/{id}/stream", func(w http.ResponseWriter, r *http.Request) {
		s.hub.ServeHTTP(w, r, r.PathValue("id"))
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/history", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		fromMs, toMs := parseWindow(r, time.Hour)
		res := r.URL.Query().Get("resolution")
		rows, usedRes, err := s.store.QuerySnapshotHistory(r.Context(), id, fromMs, toMs, res)
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"target_id":  id,
			"resolution": usedRes,
			"from_ms":    fromMs,
			"to_ms":      toMs,
			"points":     rows,
		})
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/overview", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		tsMs := parseInt64Query(r, "ts_ms", 0)
		if tsMs <= 0 {
			tsMs = time.Now().UnixMilli()
		}
		var closest *storage.ParquetSnapshot
		if latest, err := s.store.LatestSnapshot(r.Context(), id); err == nil && latest != nil {
			closest = snapshotToParquet(latest)
		} else {
			snaps, _, _ := s.store.QuerySnapshotHistory(r.Context(), id, tsMs-5*60*1000, tsMs+60*1000, "raw")
			for i := range snaps {
				if snaps[i].TsMs <= tsMs {
					closest = &snaps[i]
				}
			}
		}
		waits, _ := storage.ReadStreamRange(s.store.Parquet, id, "wait_stats", tsMs-5*60*1000, tsMs, func(row storage.WaitStatRow) int64 { return row.TsMs })
		ioRows, _ := storage.ReadStreamRange(s.store.Parquet, id, "file_io_stats", tsMs-5*60*1000, tsMs, func(row storage.FileIORow) int64 { return row.TsMs })
		tempdb, _ := storage.ReadStreamRange(s.store.Parquet, id, "tempdb_stats", tsMs-5*60*1000, tsMs, func(row storage.TempDBStatRow) int64 { return row.TsMs })
		ash, _ := s.store.Parquet.QueryASH(id, tsMs-60*1000, tsMs)
		hist, topWaits, topFiles, latestTempDB, impact := s.buildOverviewData(r.Context(), id, tsMs, closest, ash, waits, ioRows, tempdb)
		writeJSON(w, http.StatusOK, OverviewPayload{
			TargetID:       id,
			TsMs:           tsMs,
			Snapshot:       closest,
			History:        hist,
			TopWaits:       topWaits,
			TopFiles:       topFiles,
			TempDB:         latestTempDB,
			ObserverImpact: impact,
		})
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/playback/{ts_ms}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		tsMs := parseInt64Query(r, "ts_ms", 0)
		if v := r.PathValue("ts_ms"); v != "" {
			if parsed, err := strconv.ParseInt(v, 10, 64); err == nil && parsed > 0 {
				tsMs = parsed
			}
		}
		if tsMs <= 0 {
			tsMs = time.Now().UnixMilli()
		}
		snaps, _, _ := s.store.QuerySnapshotHistory(r.Context(), id, tsMs-5*60*1000, tsMs+60*1000, "raw")
		var closest *storage.ParquetSnapshot
		for i := range snaps {
			if snaps[i].TsMs <= tsMs {
				closest = &snaps[i]
			}
		}
		if closest == nil {
			// Fall back to automatic rollup resolution for older windows (>6h).
			rollSnaps, _, _ := s.store.QuerySnapshotHistory(r.Context(), id, tsMs-3600*1000, tsMs+3600*1000, "")
			for i := range rollSnaps {
				if rollSnaps[i].TsMs <= tsMs {
					closest = &rollSnaps[i]
				}
			}
			if closest == nil && len(rollSnaps) > 0 {
				closest = &rollSnaps[0]
			}
		}
		alarms, _ := s.store.ListAlarms(r.Context(), id, "", "", tsMs-3600*1000, tsMs, 100)
		waits, _ := storage.ReadStreamRange(s.store.Parquet, id, "wait_stats", tsMs-5*60*1000, tsMs, func(row storage.WaitStatRow) int64 { return row.TsMs })
		ioRows, _ := storage.ReadStreamRange(s.store.Parquet, id, "file_io_stats", tsMs-5*60*1000, tsMs, func(row storage.FileIORow) int64 { return row.TsMs })
		tempdb, _ := storage.ReadStreamRange(s.store.Parquet, id, "tempdb_stats", tsMs-5*60*1000, tsMs, func(row storage.TempDBStatRow) int64 { return row.TsMs })
		grants, _ := storage.ReadStreamRange(s.store.Parquet, id, "memory_grants", tsMs-5*60*1000, tsMs, func(row storage.MemoryGrantRow) int64 { return row.TsMs })
		ash, _ := s.store.Parquet.QueryASH(id, tsMs-60*1000, tsMs)
		ashWindow, _ := s.store.Parquet.QueryASH(id, tsMs-15*1000, tsMs)
		sessions := dedupeActiveSessions(ashWindow)
		runningQueries := summarizeRunningQueries(r.Context(), s.store, id, ashWindow)
		blocking := make([]activeSessionRow, 0)
		for _, sess := range sessions {
			if sess.BlockingPID > 0 {
				blocking = append(blocking, sess)
			}
		}
		hist, topWaits, topFiles, _, impact := s.buildOverviewData(r.Context(), id, tsMs, closest, ash, waits, ioRows, tempdb)

		writeJSON(w, http.StatusOK, map[string]any{
			"target_id":       id,
			"ts_ms":           tsMs,
			"snapshot":        closest,
			"alarms":          alarms,
			"waits":           waits,
			"file_io":         ioRows,
			"tempdb":          tempdb,
			"memory_grants":   grants,
			"ash_count":       len(ash),
			"sessions":        sessions,
			"running_queries": runningQueries,
			"blocking":        blocking,
			"history":         hist,
			"top_waits":       topWaits,
			"top_files":       topFiles,
			"observer_impact": impact,
		})
	})
}
