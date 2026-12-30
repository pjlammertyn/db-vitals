package api

import (
	"net/http"
	"strconv"

	"db-vitals/server/internal/storage"
)

func (s *Server) registerAlarmRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/alarms", func(w http.ResponseWriter, r *http.Request) {
		rows, err := s.store.ListAlarms(
			r.Context(),
			r.URL.Query().Get("target_id"),
			r.URL.Query().Get("state"),
			r.URL.Query().Get("severity"),
			parseInt64Query(r, "from", 0),
			parseInt64Query(r, "to", 0),
			parseIntQuery(r, "limit", 300),
		)
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, rows)
	})

	mux.HandleFunc("POST /api/v1/alarms/{alarm_id}/snooze", func(w http.ResponseWriter, r *http.Request) {
		aid, err := strconv.ParseInt(r.PathValue("alarm_id"), 10, 64)
		if err != nil {
			writeErr(w, err)
			return
		}
		var body struct {
			DurationM int    `json:"duration_m"`
			Note      string `json:"note"`
		}
		_ = decodeJSON(r, &body)
		if err := s.store.SnoozeAlarm(r.Context(), aid, body.DurationM, body.Note); err != nil {
			writeErr(w, err)
			return
		}
		s.auditReq(r, "alarm_snoozed", "alarm", r.PathValue("alarm_id"), "ok", `{}`)
		writeJSON(w, http.StatusOK, map[string]any{"id": aid, "state": "snoozed"})
	})

	mux.HandleFunc("POST /api/v1/alarms/{alarm_id}/acknowledge", func(w http.ResponseWriter, r *http.Request) {
		aid, err := strconv.ParseInt(r.PathValue("alarm_id"), 10, 64)
		if err != nil {
			writeErr(w, err)
			return
		}
		var body struct {
			Note string `json:"note"`
		}
		_ = decodeJSON(r, &body)
		if err := s.store.AcknowledgeAlarm(r.Context(), aid, body.Note); err != nil {
			writeErr(w, err)
			return
		}
		s.auditReq(r, "alarm_acknowledged", "alarm", r.PathValue("alarm_id"), "ok", `{}`)
		writeJSON(w, http.StatusOK, map[string]any{"id": aid, "state": "acknowledged"})
	})

	// Thresholds
	mux.HandleFunc("GET /api/v1/targets/{id}/thresholds", func(w http.ResponseWriter, r *http.Request) {
		rows, err := s.store.ListThresholds(r.Context(), r.PathValue("id"))
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, rows)
	})
	mux.HandleFunc("PUT /api/v1/targets/{id}/thresholds", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var items []storage.Threshold
		if err := decodeJSON(r, &items); err != nil {
			writeErr(w, err)
			return
		}
		if err := s.store.UpsertThresholds(r.Context(), id, items); err != nil {
			writeErr(w, err)
			return
		}
		s.auditReq(r, "thresholds_updated", "target", id, "ok", `{}`)
		writeJSON(w, http.StatusOK, map[string]any{"updated": len(items)})
	})

	// Alarm Templates
	mux.HandleFunc("GET /api/v1/alarm-templates", func(w http.ResponseWriter, r *http.Request) {
		rows, err := s.store.ListAlarmTemplates(r.Context())
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, rows)
	})
	mux.HandleFunc("POST /api/v1/alarm-templates", func(w http.ResponseWriter, r *http.Request) {
		var t storage.AlarmTemplate
		if err := decodeJSON(r, &t); err != nil {
			writeErr(w, err)
			return
		}
		created, err := s.store.CreateAlarmTemplate(r.Context(), t)
		if err != nil {
			writeErr(w, err)
			return
		}
		s.auditReq(r, "alarm_template_created", "template", created.ID, "ok", `{}`)
		writeJSON(w, http.StatusCreated, created)
	})
	mux.HandleFunc("PUT /api/v1/alarm-templates/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var t storage.AlarmTemplate
		if err := decodeJSON(r, &t); err != nil {
			writeErr(w, err)
			return
		}
		t.ID = id
		updated, err := s.store.UpdateAlarmTemplate(r.Context(), t)
		if err != nil {
			writeErr(w, err)
			return
		}
		s.auditReq(r, "alarm_template_updated", "template", id, "ok", `{}`)
		writeJSON(w, http.StatusOK, updated)
	})
	mux.HandleFunc("DELETE /api/v1/alarm-templates/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if err := s.store.DeleteAlarmTemplate(r.Context(), id); err != nil {
			writeErr(w, err)
			return
		}
		s.auditReq(r, "alarm_template_deleted", "template", id, "ok", `{}`)
		writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
	})
	mux.HandleFunc("POST /api/v1/alarm-templates/{id}/apply", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var body struct {
			TargetIDs []string `json:"target_ids"`
			GroupID   string   `json:"group_id"`
		}
		if err := decodeJSON(r, &body); err != nil {
			writeErr(w, err)
			return
		}
		n, err := s.store.ApplyAlarmTemplate(r.Context(), id, body.TargetIDs, body.GroupID)
		if err != nil {
			writeErr(w, err)
			return
		}
		s.auditReq(r, "alarm_template_applied", "template", id, "ok", `{}`)
		writeJSON(w, http.StatusOK, map[string]any{"applied_targets": n})
	})

	// Blackouts
	mux.HandleFunc("GET /api/v1/blackouts", func(w http.ResponseWriter, r *http.Request) {
		rows, err := s.store.ListBlackouts(r.Context())
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, rows)
	})
	mux.HandleFunc("POST /api/v1/blackouts", func(w http.ResponseWriter, r *http.Request) {
		var b storage.BlackoutWindow
		if err := decodeJSON(r, &b); err != nil {
			writeErr(w, err)
			return
		}
		created, err := s.store.CreateBlackout(r.Context(), b)
		if err != nil {
			writeErr(w, err)
			return
		}
		s.auditReq(r, "blackout_created", "blackout", created.ID, "ok", `{}`)
		writeJSON(w, http.StatusCreated, created)
	})
	mux.HandleFunc("PUT /api/v1/blackouts/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var b storage.BlackoutWindow
		if err := decodeJSON(r, &b); err != nil {
			writeErr(w, err)
			return
		}
		b.ID = id
		updated, err := s.store.UpdateBlackout(r.Context(), b)
		if err != nil {
			writeErr(w, err)
			return
		}
		s.auditReq(r, "blackout_updated", "blackout", id, "ok", `{}`)
		writeJSON(w, http.StatusOK, updated)
	})
	mux.HandleFunc("DELETE /api/v1/blackouts/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if err := s.store.DeleteBlackout(r.Context(), id); err != nil {
			writeErr(w, err)
			return
		}
		s.auditReq(r, "blackout_deleted", "blackout", id, "ok", `{}`)
		writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
	})

	// Baselines
	mux.HandleFunc("GET /api/v1/targets/{id}/baselines", func(w http.ResponseWriter, r *http.Request) {
		rows, err := s.store.ListBaselines(r.Context(), r.PathValue("id"), r.URL.Query().Get("metric"))
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, rows)
	})

	// Notification Channels
	mux.HandleFunc("GET /api/v1/notifications", func(w http.ResponseWriter, r *http.Request) {
		rows, err := s.store.ListNotificationChannels(r.Context())
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, rows)
	})
	mux.HandleFunc("POST /api/v1/notifications", func(w http.ResponseWriter, r *http.Request) {
		var c storage.NotificationChannel
		if err := decodeJSON(r, &c); err != nil {
			writeErr(w, err)
			return
		}
		created, err := s.store.CreateNotificationChannel(r.Context(), c)
		if err != nil {
			writeErr(w, err)
			return
		}
		s.auditReq(r, "notification_created", "channel", created.ID, "ok", `{}`)
		writeJSON(w, http.StatusCreated, created)
	})
	mux.HandleFunc("PUT /api/v1/notifications/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var c storage.NotificationChannel
		if err := decodeJSON(r, &c); err != nil {
			writeErr(w, err)
			return
		}
		c.ID = id
		updated, err := s.store.UpdateNotificationChannel(r.Context(), c)
		if err != nil {
			writeErr(w, err)
			return
		}
		s.auditReq(r, "notification_updated", "channel", id, "ok", `{}`)
		writeJSON(w, http.StatusOK, updated)
	})
	mux.HandleFunc("DELETE /api/v1/notifications/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if err := s.store.DeleteNotificationChannel(r.Context(), id); err != nil {
			writeErr(w, err)
			return
		}
		s.auditReq(r, "notification_deleted", "channel", id, "ok", `{}`)
		writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
	})
	mux.HandleFunc("POST /api/v1/notifications/{id}/test", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		ch, err := s.store.GetNotificationChannel(r.Context(), id)
		if err != nil {
			writeErr(w, err)
			return
		}
		if s.notifier == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "notifier unavailable"})
			return
		}
		if err := s.notifier.SendTest(r.Context(), ch); err != nil {
			s.auditReq(r, "notification_test", "channel", id, "error", `{}`)
			writeErr(w, err)
			return
		}
		s.auditReq(r, "notification_test", "channel", id, "ok", `{}`)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "channel": id})
	})
}
