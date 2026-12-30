package api

import (
	"net/http"
	"time"

	"db-vitals/server/internal/storage"
)

func (s *Server) registerResourceRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/targets/{id}/memory", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		fromMs, toMs := parseWindow(r, time.Hour)
		snap, _ := s.store.LatestSnapshot(r.Context(), id)
		clerks, _ := storage.ReadStreamRange(s.store.Parquet, id, "memory_clerks", fromMs, toMs, func(row storage.MemoryClerkRow) int64 { return row.TsMs })
		grants, _ := storage.ReadStreamRange(s.store.Parquet, id, "memory_grants", fromMs, toMs, func(row storage.MemoryGrantRow) int64 { return row.TsMs })
		writeJSON(w, http.StatusOK, map[string]any{
			"snapshot": snap,
			"clerks":   clerks,
			"grants":   grants,
		})
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/tempdb", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		fromMs, toMs := parseWindow(r, time.Hour)
		rows, err := storage.ReadStreamRange(s.store.Parquet, id, "tempdb_stats", fromMs, toMs, func(row storage.TempDBStatRow) int64 { return row.TsMs })
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, rows)
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/file-io", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		fromMs, toMs := parseWindow(r, time.Hour)
		dbFilter := r.URL.Query().Get("db")
		rows, err := storage.ReadStreamRange(s.store.Parquet, id, "file_io_stats", fromMs, toMs, func(row storage.FileIORow) int64 { return row.TsMs })
		if err != nil {
			writeErr(w, err)
			return
		}
		out := make([]storage.FileIORow, 0, len(rows))
		for _, row := range rows {
			if dbFilter != "" && row.DatabaseName != dbFilter {
				continue
			}
			out = append(out, row)
		}
		writeJSON(w, http.StatusOK, out)
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/host", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		fromMs, toMs := parseWindow(r, time.Hour)
		rows, err := storage.ReadStreamRange(s.store.Parquet, id, "host_telemetry", fromMs, toMs, func(row storage.HostTelemetryRow) int64 { return row.TsMs })
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, rows)
	})
}
