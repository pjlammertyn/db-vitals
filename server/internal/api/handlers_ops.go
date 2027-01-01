package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"db-vitals/server/internal/storage"
)

func (s *Server) registerOpsRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/targets/{id}/databases", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		now := time.Now().UnixMilli()
		rows, err := storage.ReadStreamRange(s.store.Parquet, id, "database_space", now-24*3600*1000, now, func(row storage.DatabaseSpaceRow) int64 { return row.TsMs })
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, rows)
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/hadr", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		fromMs, toMs := parseWindow(r, 6*time.Hour)
		rows, err := storage.ReadStreamRange(s.store.Parquet, id, "hadr_status", fromMs, toMs, func(row storage.HADRStatusRow) int64 { return row.TsMs })
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, rows)
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/jobs", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		fromMs, toMs := parseWindow(r, 24*time.Hour)
		anomaliesOnly := r.URL.Query().Get("anomalies_only") == "true"
		rows, err := storage.ReadStreamRange(s.store.Parquet, id, "agent_jobs", fromMs, toMs, func(row storage.AgentJobRow) int64 { return row.TsMs })
		if err != nil {
			writeErr(w, err)
			return
		}
		out := make([]storage.AgentJobRow, 0, len(rows))
		for _, row := range rows {
			if anomaliesOnly && !row.IsAnomaly {
				continue
			}
			out = append(out, row)
		}
		writeJSON(w, http.StatusOK, out)
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/services", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		runs, _ := s.store.ListCollectorRuns(r.Context(), id, "support_services", 10)
		writeJSON(w, http.StatusOK, map[string]any{"target_id": id, "services": []any{}, "recent_runs": runs})
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/error-log", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		fromMs, toMs := parseWindow(r, 24*time.Hour)
		q := strings.ToLower(r.URL.Query().Get("q"))
		events, err := s.store.ListDiagnosticEvents(r.Context(), id, "error_log", "", fromMs, toMs, 200)
		if err != nil {
			writeErr(w, err)
			return
		}
		out := make([]storage.DiagnosticEvent, 0, len(events))
		for _, ev := range events {
			if q != "" && !strings.Contains(strings.ToLower(ev.Summary), q) && !strings.Contains(strings.ToLower(ev.DetailJSON), q) {
				continue
			}
			out = append(out, ev)
		}
		writeJSON(w, http.StatusOK, out)
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/indexes", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		view := r.URL.Query().Get("view")
		if view == "" {
			view = "missing"
		}
		if view == "fragmentation" {
			if s.collector == nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "collector unavailable"})
				return
			}
			rows, err := s.collector.FetchFragmentation(r.Context(), id)
			if err != nil {
				writeErr(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"view": "fragmentation", "items": rows})
			return
		}
		raw, ts, err := s.store.GetIndexCache(r.Context(), id, view)
		if err != nil {
			writeErr(w, err)
			return
		}
		var items any = []any{}
		_ = json.Unmarshal([]byte(raw), &items)
		writeJSON(w, http.StatusOK, map[string]any{"view": view, "captured_at_ms": ts, "items": items})
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/table-growth", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		fromMs, toMs := parseWindow(r, 24*time.Hour)
		latestOnly := r.URL.Query().Get("latest_only") != "false"
		rows, err := storage.ReadStreamRange(s.store.Parquet, id, "table_growth", fromMs, toMs, func(row storage.TableGrowthRow) int64 { return row.TsMs })
		if err != nil {
			writeErr(w, err)
			return
		}
		if !latestOnly {
			sort.Slice(rows, func(i, j int) bool { return rows[i].TsMs > rows[j].TsMs })
			writeJSON(w, http.StatusOK, rows)
			return
		}
		byTable := make(map[string]storage.TableGrowthRow)
		for _, row := range rows {
			key := row.DatabaseName + "." + row.SchemaName + "." + row.TableName
			cur, ok := byTable[key]
			if !ok {
				byTable[key] = row
				continue
			}
			netRows := cur.RowsDelta + row.RowsDelta
			netMB := cur.ReservedMBDelta + row.ReservedMBDelta
			if row.TsMs >= cur.TsMs {
				cur = row
			}
			cur.RowsDelta = netRows
			cur.ReservedMBDelta = netMB
			byTable[key] = cur
		}
		out := make([]storage.TableGrowthRow, 0, len(byTable))
		for _, row := range byTable {
			out = append(out, row)
		}
		sort.Slice(out, func(i, j int) bool { return out[i].ReservedMB > out[j].ReservedMB })
		writeJSON(w, http.StatusOK, out)
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/schema-objects", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		diffOnly := r.URL.Query().Get("diff_only") == "true"
		rows, err := s.store.ListConfigSnapshots(r.Context(), id, "schema_object", diffOnly)
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, rows)
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/index-usage", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		fromMs, toMs := parseWindow(r, 24*time.Hour)
		aggregate := r.URL.Query().Get("aggregate") != "false"
		rows, err := storage.ReadStreamRange(s.store.Parquet, id, "index_usage_history", fromMs, toMs, func(row storage.IndexUsageRow) int64 { return row.TsMs })
		if err != nil {
			writeErr(w, err)
			return
		}
		if !aggregate {
			sort.Slice(rows, func(i, j int) bool { return rows[i].TsMs > rows[j].TsMs })
			writeJSON(w, http.StatusOK, rows)
			return
		}
		byIdx := make(map[string]storage.IndexUsageRow)
		for _, row := range rows {
			key := row.DatabaseName + "." + row.SchemaName + "." + row.TableName + "." + row.IndexName
			cur, ok := byIdx[key]
			if !ok {
				byIdx[key] = row
				continue
			}
			readsD := cur.ReadsDelta + row.ReadsDelta
			writesD := cur.WritesDelta + row.WritesDelta
			seeksD := cur.SeeksDelta + row.SeeksDelta
			scansD := cur.ScansDelta + row.ScansDelta
			lookupsD := cur.LookupsDelta + row.LookupsDelta
			if row.TsMs >= cur.TsMs {
				cur = row
			}
			cur.ReadsDelta = readsD
			cur.WritesDelta = writesD
			cur.SeeksDelta = seeksD
			cur.ScansDelta = scansD
			cur.LookupsDelta = lookupsD
			byIdx[key] = cur
		}
		out := make([]storage.IndexUsageRow, 0, len(byIdx))
		for _, row := range byIdx {
			out = append(out, row)
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].ReadsDelta != out[j].ReadsDelta {
				return out[i].ReadsDelta > out[j].ReadsDelta
			}
			return out[i].TotalReads > out[j].TotalReads
		})
		writeJSON(w, http.StatusOK, out)
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/events", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		fromMs, toMs := parseWindow(r, 24*time.Hour)
		events, err := s.store.ListDiagnosticEvents(r.Context(), id, r.URL.Query().Get("type"), r.URL.Query().Get("severity"), fromMs, toMs, 200)
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, events)
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/events/{event_id}/export", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		eid, err := strconv.ParseInt(r.PathValue("event_id"), 10, 64)
		if err != nil {
			writeErr(w, fmt.Errorf("%w: invalid event_id", ErrValidation))
			return
		}
		ev, err := s.store.GetDiagnosticEvent(r.Context(), id, eid)
		if err != nil {
			writeErr(w, err)
			return
		}
		ext := ".json"
		ct := "application/json"
		if ev.EventType == "deadlock" && strings.HasPrefix(strings.TrimSpace(ev.DetailJSON), "<") {
			ext = ".xdl"
			ct = "application/xml"
		}
		s.auditReq(r, "event_exported", "event", fmt.Sprintf("%s/%d", id, eid), "ok", `{}`)
		setAttachmentHeaders(w, ct, fmt.Sprintf("event-%s-%d%s", id, eid, ext))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(ev.DetailJSON))
	})
}
