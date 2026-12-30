package api

import (
	"fmt"
	"net/http"
	"time"

	"db-vitals/server/internal/intelligence"
	"db-vitals/server/internal/storage"
)

func (s *Server) registerIntelRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/targets/{id}/config", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		rows, err := s.store.ListConfigSnapshots(r.Context(), id, r.URL.Query().Get("scope"), r.URL.Query().Get("diff_only") == "true")
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, rows)
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/health-checks", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		checks, err := s.store.ListLatestHealthChecks(r.Context(), id, r.URL.Query().Get("category"), r.URL.Query().Get("severity"))
		if err != nil {
			writeErr(w, err)
			return
		}
		ts := int64(0)
		if len(checks) > 0 {
			ts = checks[0].TsMs
		}
		writeJSON(w, http.StatusOK, intelligence.ScoreFindings(checks, ts))
	})

	mux.HandleFunc("POST /api/v1/targets/{id}/health-checks/run", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		tgt, err := s.store.GetTarget(r.Context(), id)
		if err != nil {
			writeErr(w, err)
			return
		}
		score, err := intelligence.RunHealthChecks(r.Context(), s.store, tgt)
		if err != nil {
			writeErr(w, err)
			return
		}
		s.auditReq(r, "health_checks_run", "target", id, "ok", fmt.Sprintf(`{"score":%.1f}`, score.OverallScore))
		writeJSON(w, http.StatusOK, score)
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/reports/{report_type}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		reportType := r.PathValue("report_type")
		if err := intelligence.ValidateReportType(reportType); err != nil {
			writeErr(w, err)
			return
		}
		format := r.URL.Query().Get("format")
		if format == "" {
			format = "json"
		}
		fromMs, toMs := parseWindow(r, 7*24*time.Hour)
		tgt, err := s.store.GetTarget(r.Context(), id)
		if err != nil {
			writeErr(w, err)
			return
		}
		rd, err := intelligence.GenerateReport(r.Context(), s.store, tgt, reportType, fromMs, toMs)
		if err != nil {
			writeErr(w, err)
			return
		}
		s.auditReq(r, "report_exported", "report", id+"/"+reportType, "ok", fmt.Sprintf(`{"format":%q}`, format))
		switch format {
		case "csv":
			b, err := intelligence.RenderReportCSV(rd)
			if err != nil {
				writeErr(w, err)
				return
			}
			setAttachmentHeaders(w, "text/csv; charset=utf-8", fmt.Sprintf("db-vitals-%s-%s.csv", id, reportType))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(b) // #nosec G705 -- CSV attachment with formula neutralization and nosniff header
		case "html":
			b, err := intelligence.RenderReportHTML(rd)
			if err != nil {
				writeErr(w, err)
				return
			}
			w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; sandbox")
			setAttachmentHeaders(w, "text/html; charset=utf-8", fmt.Sprintf("db-vitals-%s-%s.html", id, reportType))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(b) // #nosec G705 -- rendered via html/template auto-escaping with sandboxed CSP, attachment, and nosniff headers
		default:
			writeJSON(w, http.StatusOK, rd)
		}
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/finops/profile", func(w http.ResponseWriter, r *http.Request) {
		p, err := s.store.GetFinOpsProfile(r.Context(), r.PathValue("id"))
		if err != nil {
			writeErr(w, err)
			return
		}
		if p == nil {
			writeJSON(w, http.StatusOK, map[string]any{"configured": false})
			return
		}
		writeJSON(w, http.StatusOK, p)
	})

	mux.HandleFunc("PUT /api/v1/targets/{id}/finops/profile", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var p storage.FinOpsProfile
		if err := decodeJSON(r, &p); err != nil {
			writeErr(w, err)
			return
		}
		p.TargetID = id
		saved, err := s.store.UpsertFinOpsProfile(r.Context(), p)
		if err != nil {
			writeErr(w, err)
			return
		}
		s.auditReq(r, "finops_profile_updated", "target", id, "ok", `{}`)
		writeJSON(w, http.StatusOK, saved)
	})

	mux.HandleFunc("GET /api/v1/targets/{id}/finops/insights", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		fromMs, toMs := parseWindow(r, 30*24*time.Hour)
		ins, err := intelligence.AnalyzeFinOps(r.Context(), s.store, id, fromMs, toMs)
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, ins)
	})
}
