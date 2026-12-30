package api

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"time"

	"db-vitals/server/internal/collectors"
	"db-vitals/server/internal/storage"
)

func (s *Server) registerQueryRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/targets/{id}/queries", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		fromMs, toMs := parseWindow(r, 24*time.Hour)
		source := r.URL.Query().Get("source")
		sortBy := r.URL.Query().Get("sort")
		regressionsOnly := r.URL.Query().Get("regressions_only") == "true"
		limit := parseIntQuery(r, "limit", 50)

		rows, err := storage.ReadStreamRange(s.store.Parquet, id, "query_stats", fromMs, toMs, func(row storage.QueryStatRow) int64 { return row.TsMs })
		if err != nil {
			writeErr(w, err)
			return
		}
		out := make([]storage.QueryStatRow, 0, len(rows))
		for _, row := range rows {
			if source != "" && row.Source != source {
				continue
			}
			if regressionsOnly && !row.IsRegression {
				continue
			}
			out = append(out, row)
		}
		sort.Slice(out, func(i, j int) bool {
			switch sortBy {
			case "cpu":
				return out[i].TotalCPUMs > out[j].TotalCPUMs
			case "reads":
				return out[i].TotalLogicalReads > out[j].TotalLogicalReads
			case "writes":
				return out[i].TotalWrites > out[j].TotalWrites
			case "executions":
				return out[i].ExecCountDelta > out[j].ExecCountDelta
			case "grants":
				return out[i].MaxGrantKB > out[j].MaxGrantKB
			case "spills":
				return out[i].TotalSpills > out[j].TotalSpills
			default:
				return out[i].TotalDurationMs > out[j].TotalDurationMs
			}
		})
		if limit > 0 && len(out) > limit {
			out = out[:limit]
		}
		writeJSON(w, http.StatusOK, out)
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/sql/{sql_hash}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		hash := r.PathValue("sql_hash")
		entry, err := s.store.GetSQLText(r.Context(), id, hash)
		if err != nil {
			writeErr(w, err)
			return
		}
		plans, _ := s.store.ListQueryPlans(r.Context(), id, hash)
		writeJSON(w, http.StatusOK, map[string]any{"sql": entry, "plans": plans})
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/sql/{sql_hash}/repro", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		hash := r.PathValue("sql_hash")
		tgt, err := s.store.GetTarget(r.Context(), id)
		if err != nil {
			writeErr(w, err)
			return
		}
		entry, err := s.store.GetSQLText(r.Context(), id, hash)
		if err != nil {
			writeErr(w, err)
			return
		}
		paramsJSON := "[]"
		if pidStr := r.URL.Query().Get("plan_id"); pidStr != "" {
			if pid, err := strconv.ParseInt(pidStr, 10, 64); err == nil {
				if pl, err := s.store.GetQueryPlan(r.Context(), id, pid); err == nil {
					paramsJSON = pl.CompiledParamsJSON
				}
			}
		}
		script := collectors.BuildReproScript(tgt.Engine, entry.SQLText, paramsJSON, s.cfg.RedactLiterals)
		s.auditReq(r, "repro_exported", "sql", id+"/"+hash, "ok", fmt.Sprintf(`{"redacted":%t}`, s.cfg.RedactLiterals))
		writeJSON(w, http.StatusOK, map[string]any{"redacted": s.cfg.RedactLiterals, "script": script})
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/plans/{plan_id}/download", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		pid, err := strconv.ParseInt(r.PathValue("plan_id"), 10, 64)
		if err != nil {
			writeErr(w, fmt.Errorf("%w: invalid plan_id", ErrValidation))
			return
		}
		pl, err := s.store.GetQueryPlan(r.Context(), id, pid)
		if err != nil {
			writeErr(w, err)
			return
		}
		ext := ".sqlplan"
		ct := "application/xml"
		if pl.PlanFormat == "pg_json" {
			ext = ".json"
			ct = "application/json"
		}
		s.auditReq(r, "plan_downloaded", "plan", fmt.Sprintf("%s/%d", id, pid), "ok", `{}`)
		setAttachmentHeaders(w, ct, fmt.Sprintf("plan-%s-%d%s", id, pid, ext))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(pl.PlanPayload))
	})

	mux.HandleFunc("POST /api/v1/targets/{id}/sql/{sql_hash}/fetch-plan", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		hash := r.PathValue("sql_hash")
		var body struct {
			Actual bool `json:"actual"`
		}
		if r.ContentLength != 0 {
			if err := decodeJSON(r, &body); err != nil && !errors.Is(err, io.EOF) {
				writeErr(w, err)
				return
			}
		}
		if s.collector == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "collector engine unavailable"})
			return
		}
		pl, err := s.collector.FetchPlan(r.Context(), id, hash, body.Actual)
		if err != nil {
			writeErr(w, err)
			return
		}
		s.auditReq(r, "fetch_plan", "sql", id+"/"+hash, "ok", fmt.Sprintf(`{"actual":%t}`, body.Actual))
		writeJSON(w, http.StatusOK, pl)
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/plans/{plan_id}/insights", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		pid, err := strconv.ParseInt(r.PathValue("plan_id"), 10, 64)
		if err != nil {
			writeErr(w, fmt.Errorf("%w: invalid plan_id", ErrValidation))
			return
		}
		pl, err := s.store.GetQueryPlan(r.Context(), id, pid)
		if err != nil {
			writeErr(w, err)
			return
		}
		insights, root, err := collectors.AnalyzePlan(pl.PlanFormat, pl.PlanPayload)
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"plan_id":  pid,
			"format":   pl.PlanFormat,
			"insights": insights,
			"root":     root,
		})
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/plans/diff", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		idA, errA := strconv.ParseInt(r.URL.Query().Get("a"), 10, 64)
		idB, errB := strconv.ParseInt(r.URL.Query().Get("b"), 10, 64)
		if errA != nil || errB != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "query params a and b must be valid plan IDs"})
			return
		}
		plA, err := s.store.GetQueryPlan(r.Context(), id, idA)
		if err != nil {
			writeErr(w, err)
			return
		}
		plB, err := s.store.GetQueryPlan(r.Context(), id, idB)
		if err != nil {
			writeErr(w, err)
			return
		}
		diff, err := collectors.DiffPlans(plA.PlanFormat, plA.PlanPayload, plB.PlanFormat, plB.PlanPayload)
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, diff)
	})
}
