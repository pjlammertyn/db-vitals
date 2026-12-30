package api

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"db-vitals/server/internal/config"
	"db-vitals/server/internal/security"
	"db-vitals/server/internal/storage"
)

func (s *Server) registerSystemRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": config.Version})
	})

	mux.HandleFunc("POST /api/v1/auth/sse-ticket", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			TargetID string `json:"target_id"`
		}
		if r.ContentLength != 0 {
			if err := decodeJSON(r, &body); err != nil && !errors.Is(err, io.EOF) {
				writeErr(w, err)
				return
			}
		}
		if body.TargetID != "" {
			if err := security.ValidateSlug(body.TargetID); err != nil {
				writeErr(w, fmt.Errorf("%w: %v", ErrValidation, err))
				return
			}
		}
		tk, exp, err := s.tickets.Issue(security.ActorFromRequest(r), body.TargetID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to issue ticket"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ticket":     tk,
			"expires_at": exp.UTC().Format(time.RFC3339),
			"ttl_s":      30,
		})
	})

	mux.HandleFunc("GET /api/v1/security/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"redactionEnabled":   s.cfg.RedactLiterals,
			"tlsActive":          s.cfg.TLSCert != "" && s.cfg.TLSKey != "",
			"authMode":           s.cfg.AuthMode,
			"encryptionAtRest":   s.store.Cipher.Enabled(),
			"mcpEnabled":         s.cfg.MCPEnabled || s.cfg.MCPStdio,
			"unsafeTargetsCount": s.store.CountUnsafeTLSTargets(r.Context()),
			"lastAuditTsMs":      s.store.LastAuditTimestamp(r.Context()),
		})
	})

	mux.HandleFunc("GET /api/v1/security/audit-log", func(w http.ResponseWriter, r *http.Request) {
		fromMs := parseInt64Query(r, "from", 0)
		toMs := parseInt64Query(r, "to", 0)
		action := r.URL.Query().Get("action")
		outcome := r.URL.Query().Get("outcome")
		limit := parseIntQuery(r, "limit", 200)
		entries, err := s.store.QueryAuditLog(r.Context(), fromMs, toMs, action, outcome, limit)
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, entries)
	})

	mux.HandleFunc("GET /api/v1/fleet", func(w http.ResponseWriter, r *http.Request) {
		groupID := r.URL.Query().Get("group_id")
		sevFilter := r.URL.Query().Get("severity")
		targets, err := s.store.ListTargets(r.Context(), groupID)
		if err != nil {
			writeErr(w, err)
			return
		}
		out := make([]map[string]any, 0, len(targets))
		for _, t := range targets {
			alarms, _ := s.store.ListAlarms(r.Context(), t.ID, "active", "", 0, 0, 200)
			counts := map[string]int{"info": 0, "low": 0, "medium": 0, "high": 0, "critical": 0}
			health := "healthy"
			for _, a := range alarms {
				counts[a.Severity]++
				if a.Severity == "critical" || a.Severity == "high" {
					health = "critical"
				} else if health != "critical" && (a.Severity == "medium" || a.Severity == "low") {
					health = "warning"
				}
			}
			snap, _ := s.store.LatestSnapshot(r.Context(), t.ID)
			if snap == nil {
				health = "offline"
			}
			if sevFilter != "" && counts[sevFilter] == 0 {
				continue
			}
			out = append(out, map[string]any{
				"target":       t,
				"health":       health,
				"alarm_counts": counts,
				"snapshot":     snap,
			})
		}
		writeJSON(w, http.StatusOK, out)
	})

	// Groups CRUD
	mux.HandleFunc("GET /api/v1/groups", func(w http.ResponseWriter, r *http.Request) {
		gs, err := s.store.ListGroups(r.Context())
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, gs)
	})
	mux.HandleFunc("POST /api/v1/groups", func(w http.ResponseWriter, r *http.Request) {
		var g storage.TargetGroup
		if err := decodeJSON(r, &g); err != nil {
			writeErr(w, err)
			return
		}
		created, err := s.store.CreateGroup(r.Context(), g)
		if err != nil {
			writeErr(w, err)
			return
		}
		s.auditReq(r, "group_created", "group", created.ID, "ok", `{}`)
		writeJSON(w, http.StatusCreated, created)
	})
	mux.HandleFunc("DELETE /api/v1/groups/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if err := s.store.DeleteGroup(r.Context(), id); err != nil {
			writeErr(w, err)
			return
		}
		s.auditReq(r, "group_deleted", "group", id, "ok", `{}`)
		writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
	})

	// Targets CRUD
	mux.HandleFunc("GET /api/v1/targets", func(w http.ResponseWriter, r *http.Request) {
		targets, err := s.store.ListTargets(r.Context(), r.URL.Query().Get("group_id"))
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, targets)
	})
	mux.HandleFunc("POST /api/v1/targets", func(w http.ResponseWriter, r *http.Request) {
		var t storage.Target
		if err := decodeJSON(r, &t); err != nil {
			writeErr(w, err)
			return
		}
		created, err := s.store.CreateTarget(r.Context(), t)
		if err != nil {
			writeErr(w, err)
			return
		}
		if created.TLSMode == "trust-cert-unsafe" {
			s.auditReq(r, "unsafe_tls_target_created", "target", created.ID, "ok", `{"tls_mode":"trust-cert-unsafe"}`)
		}
		if s.collector != nil && created.Enabled {
			s.collector.ReloadTarget(r.Context(), created.ID)
		}
		s.auditReq(r, "target_created", "target", created.ID, "ok", fmt.Sprintf(`{"engine":%q}`, created.Engine))
		writeJSON(w, http.StatusCreated, created)
	})
	mux.HandleFunc("GET /api/v1/targets/{id}", func(w http.ResponseWriter, r *http.Request) {
		t, err := s.store.GetTarget(r.Context(), r.PathValue("id"))
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, t)
	})
	mux.HandleFunc("PUT /api/v1/targets/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var t storage.Target
		if err := decodeJSON(r, &t); err != nil {
			writeErr(w, err)
			return
		}
		t.ID = id
		updated, err := s.store.UpdateTarget(r.Context(), t)
		if err != nil {
			writeErr(w, err)
			return
		}
		if updated.TLSMode == "trust-cert-unsafe" {
			s.auditReq(r, "unsafe_tls_target_updated", "target", updated.ID, "ok", `{"tls_mode":"trust-cert-unsafe"}`)
		}
		if s.collector != nil {
			s.collector.ReloadTarget(r.Context(), updated.ID)
		}
		s.auditReq(r, "target_updated", "target", id, "ok", `{}`)
		writeJSON(w, http.StatusOK, updated)
	})
	mux.HandleFunc("DELETE /api/v1/targets/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		purge := r.URL.Query().Get("purge_history") == "true"
		if s.collector != nil {
			s.collector.StopTarget(id)
		}
		if err := s.store.DeleteTarget(r.Context(), id, purge); err != nil {
			writeErr(w, err)
			return
		}
		s.auditReq(r, "target_deleted", "target", id, "ok", fmt.Sprintf(`{"purge_history":%t}`, purge))
		writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
	})
	mux.HandleFunc("POST /api/v1/targets/{id}/test", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if s.collector == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "collector engine unavailable"})
			return
		}
		res, err := s.collector.TestTarget(r.Context(), id)
		if err != nil {
			writeErr(w, err)
			return
		}
		s.auditReq(r, "target_tested", "target", id, "ok", fmt.Sprintf(`{"ok":%t}`, res.OK))
		writeJSON(w, http.StatusOK, res)
	})
}
