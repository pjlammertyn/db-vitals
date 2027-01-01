package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"db-vitals/server/internal/alerting"
	"db-vitals/server/internal/collectors"
	"db-vitals/server/internal/config"
	"db-vitals/server/internal/security"
	"db-vitals/server/internal/sse"
	"db-vitals/server/internal/storage"
)

// Server wires all REST API v1 handlers and security middleware.
type Server struct {
	cfg       *config.Config
	store     *storage.Store
	audit     *storage.AuditLogger
	collector *collectors.Engine
	hub       *sse.Hub
	notifier  *alerting.Notifier
	tickets   *security.SSETicketStore
	limiter   *security.RateLimiter
}

func NewServer(cfg *config.Config, store *storage.Store, audit *storage.AuditLogger, collector *collectors.Engine, hub *sse.Hub, notifier *alerting.Notifier) *Server {
	return &Server{
		cfg:       cfg,
		store:     store,
		audit:     audit,
		collector: collector,
		hub:       hub,
		notifier:  notifier,
		tickets:   security.NewSSETicketStore(30 * time.Second),
		limiter:   security.NewRateLimiter(cfg.RateLimitRPS),
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.registerSystemRoutes(mux)
	s.registerCollectorRoutes(mux)
	s.registerActivityRoutes(mux)
	s.registerQueryRoutes(mux)
	s.registerResourceRoutes(mux)
	s.registerOpsRoutes(mux)
	s.registerIntelRoutes(mux)
	s.registerAlarmRoutes(mux)
	s.registerMetricsRoutes(mux)

	mw := security.HTTPMiddlewareConfig{
		AuthToken:     s.cfg.AuthToken,
		MTLSActive:    s.cfg.MTLSCA != "",
		TLSActive:     s.cfg.TLSCert != "" && s.cfg.TLSKey != "",
		AllowedOrigin: s.cfg.AllowedOrigin,
		MaxBodyBytes:  s.cfg.MaxBodyBytes,
		Limiter:       s.limiter,
		Tickets:       s.tickets,
		Audit: func(actor, ip, action, resType, resID, outcome, detail string) {
			if s.audit != nil {
				s.audit.Record(actor, ip, action, resType, resID, outcome, detail)
			}
		},
	}
	return mw.Wrap(mux)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// ErrValidation marks client-supplied request errors mapped to HTTP 400.
var ErrValidation = errors.New("validation error")

func writeErr(w http.ResponseWriter, err error) {
	if errors.Is(err, storage.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "resource not found"})
		return
	}
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body too large"})
		return
	}
	if errors.Is(err, ErrValidation) || errors.Is(err, storage.ErrValidation) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": security.ScrubLogString(err.Error())})
		return
	}
	slog.Warn("API internal error", slog.String("error", security.ScrubLogString(err.Error())))
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal server error"})
}

func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return err
		}
		return fmt.Errorf("%w: invalid JSON body: %v", ErrValidation, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return fmt.Errorf("%w: request body must contain a single JSON object", ErrValidation)
	}
	return nil
}

func parseWindow(r *http.Request, defaultDuration time.Duration) (fromMs, toMs int64) {
	now := time.Now().UnixMilli()
	toMs = parseInt64Query(r, "to", now)
	fromMs = parseInt64Query(r, "from", toMs-defaultDuration.Milliseconds())
	return fromMs, toMs
}

func parseInt64Query(r *http.Request, key string, fallback int64) int64 {
	v := r.URL.Query().Get(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return fallback
	}
	return n
}

func parseIntQuery(r *http.Request, key string, fallback int) int {
	v := r.URL.Query().Get(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func (s *Server) auditReq(r *http.Request, action, resType, resID, outcome, detail string) {
	if s.audit != nil {
		s.audit.Record(security.ActorFromRequest(r), security.ClientIP(r), action, resType, resID, outcome, detail)
	}
}

func setAttachmentHeaders(w http.ResponseWriter, contentType, filename string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q`, filename))
	w.Header().Set("X-Content-Type-Options", "nosniff")
}
