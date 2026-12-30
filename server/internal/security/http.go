package security

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// BuildTLSConfig configures TLS 1.2+ AEAD-only (TLS 1.3 preferred) with optional mTLS CA verification.
func BuildTLSConfig(certFile, keyFile, mtlsCA string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(filepath.Clean(certFile), filepath.Clean(keyFile))
	if err != nil {
		return nil, fmt.Errorf("load TLS keypair: %w", err)
	}
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
	}
	if mtlsCA != "" {
		pemBytes, err := os.ReadFile(filepath.Clean(mtlsCA)) // #nosec G304 -- operator-provided CA file
		if err != nil {
			return nil, fmt.Errorf("read mTLS CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("invalid PEM in --mtls-ca")
		}
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return cfg, nil
}

// SSETicketStore manages single-use 30-second TTL tickets for token-free SSE streams.
type SSETicketStore struct {
	mu      sync.Mutex
	ttl     time.Duration
	tickets map[string]sseTicket
}

type sseTicket struct {
	actor     string
	targetID  string
	expiresAt time.Time
}

func NewSSETicketStore(ttl time.Duration) *SSETicketStore {
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	return &SSETicketStore{ttl: ttl, tickets: make(map[string]sseTicket)}
}

func (s *SSETicketStore) Issue(actor, targetID string) (string, time.Time, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", time.Time{}, err
	}
	token := base64.RawURLEncoding.EncodeToString(buf)
	exp := time.Now().Add(s.ttl)
	s.mu.Lock()
	s.pruneLocked(time.Now())
	s.tickets[token] = sseTicket{actor: actor, targetID: targetID, expiresAt: exp}
	s.mu.Unlock()
	return token, exp, nil
}

func (s *SSETicketStore) Consume(token, targetID string) (string, bool) {
	if token == "" {
		return "", false
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	tk, ok := s.tickets[token]
	if !ok {
		return "", false
	}
	delete(s.tickets, token)
	if now.After(tk.expiresAt) {
		return "", false
	}
	if tk.targetID != "" && targetID != "" && tk.targetID != targetID {
		return "", false
	}
	return tk.actor, true
}

func (s *SSETicketStore) pruneLocked(now time.Time) {
	for k, v := range s.tickets {
		if now.After(v.expiresAt) {
			delete(s.tickets, k)
		}
	}
}

// RateLimiter implements a simple per-IP token bucket with auth-failure backoff tracking.
type RateLimiter struct {
	mu      sync.Mutex
	rps     float64
	burst   float64
	buckets map[string]*ipBucket
	fails   map[string]*failState
}

type ipBucket struct {
	tokens float64
	last   time.Time
}

const maxRateLimiterEntries = 10000

type failState struct {
	count      int
	blockedTil time.Time
	lastFail   time.Time
}

func NewRateLimiter(rps int) *RateLimiter {
	if rps < 1 {
		rps = 20
	}
	return &RateLimiter{
		rps:     float64(rps),
		burst:   float64(rps * 2),
		buckets: make(map[string]*ipBucket),
		fails:   make(map[string]*failState),
	}
}

func (rl *RateLimiter) Allow(ip string) bool {
	now := time.Now()
	rl.mu.Lock()
	defer rl.mu.Unlock()
	b, ok := rl.buckets[ip]
	if !ok {
		if len(rl.buckets) >= maxRateLimiterEntries {
			for k, v := range rl.buckets {
				if now.Sub(v.last) > 5*time.Minute {
					delete(rl.buckets, k)
				}
			}
			if len(rl.buckets) >= maxRateLimiterEntries {
				var oldestKey string
				var oldestTime time.Time
				first := true
				for k, v := range rl.buckets {
					if first || v.last.Before(oldestTime) {
						oldestKey = k
						oldestTime = v.last
						first = false
					}
				}
				if !first {
					delete(rl.buckets, oldestKey)
				}
			}
		}
		rl.buckets[ip] = &ipBucket{tokens: rl.burst - 1, last: now}
		return true
	}
	elapsed := now.Sub(b.last).Seconds()
	b.last = now
	b.tokens += elapsed * rl.rps
	if b.tokens > rl.burst {
		b.tokens = rl.burst
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (rl *RateLimiter) IsAuthBlocked(ip string) bool {
	now := time.Now()
	rl.mu.Lock()
	defer rl.mu.Unlock()
	fs, ok := rl.fails[ip]
	return ok && now.Before(fs.blockedTil)
}

func (rl *RateLimiter) RecordAuthFailure(ip string) {
	now := time.Now()
	rl.mu.Lock()
	defer rl.mu.Unlock()
	fs, ok := rl.fails[ip]
	if !ok {
		if len(rl.fails) >= maxRateLimiterEntries {
			for k, v := range rl.fails {
				if now.After(v.blockedTil) && now.Sub(v.lastFail) > 15*time.Minute {
					delete(rl.fails, k)
				}
			}
			if len(rl.fails) >= maxRateLimiterEntries {
				var oldestKey string
				var oldestTime time.Time
				first := true
				for k, v := range rl.fails {
					if first || v.lastFail.Before(oldestTime) {
						oldestKey = k
						oldestTime = v.lastFail
						first = false
					}
				}
				if !first {
					delete(rl.fails, oldestKey)
				}
			}
		}
		fs = &failState{}
		rl.fails[ip] = fs
	}
	fs.count++
	fs.lastFail = now
	if fs.count >= 5 {
		shift := fs.count - 5
		if shift > 6 {
			shift = 6
		}
		fs.blockedTil = now.Add(time.Duration(1<<shift) * time.Second)
	}
}

func (rl *RateLimiter) ClearAuthFailure(ip string) {
	rl.mu.Lock()
	delete(rl.fails, ip)
	rl.mu.Unlock()
}

// ActorFromContext stores/retrieves the authenticated actor identity.
type ctxKey string

const actorKey ctxKey = "dbv_actor"

// SetRequestActor attaches actor and returns updated request.
func SetRequestActor(r *http.Request, actor string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), actorKey, actor))
}

func ActorFromRequest(r *http.Request) string {
	if v, ok := r.Context().Value(actorKey).(string); ok && v != "" {
		return v
	}
	return "loopback"
}

// AuditHook is invoked by HTTP security middleware on auth/rate/CSRF denials.
type AuditHook func(actor, sourceIP, action, resourceType, resourceID, outcome, detailJSON string)

// HTTPMiddlewareConfig wires security headers, CORS/CSRF, rate limit, body limit, and auth.
type HTTPMiddlewareConfig struct {
	AuthToken     string
	MTLSActive    bool
	TLSActive     bool
	AllowedOrigin string
	MaxBodyBytes  int64
	Limiter       *RateLimiter
	Tickets       *SSETicketStore
	Audit         AuditHook
}

func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (m HTTPMiddlewareConfig) Wrap(next http.Handler) http.Handler {
	connectSrc := "'self'"
	if m.AllowedOrigin != "" {
		connectSrc = "'self' " + m.AllowedOrigin
	}
	csp := fmt.Sprintf(
		"default-src 'self'; connect-src %s; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none';",
		connectSrc,
	)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Security headers on every response.
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		if m.TLSActive {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}

		ip := ClientIP(r)
		if m.Limiter != nil && !m.Limiter.Allow(ip) {
			m.emitAudit("unknown", ip, "rate_limited", "http", r.URL.Path, "denied", `{}`)
			writeSecError(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}

		// Exact-origin CORS & Origin / Sec-Fetch-Site CSRF checks on /api/*.
		origin := r.Header.Get("Origin")
		if origin != "" {
			if m.AllowedOrigin != "" && origin == m.AllowedOrigin {
				h.Set("Access-Control-Allow-Origin", m.AllowedOrigin)
				h.Set("Vary", "Origin")
				h.Set("Access-Control-Allow-Credentials", "true")
				h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
				h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			} else if !sameOrigin(origin, r.Host, m.TLSActive) {
				m.emitAudit("unknown", ip, "origin_denied", "http", r.URL.Path, "denied", `{"origin":"blocked"}`)
				writeSecError(w, http.StatusForbidden, "origin not allowed")
				return
			}
		}

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		if sfs := strings.ToLower(r.Header.Get("Sec-Fetch-Site")); sfs == "cross-site" && (m.AllowedOrigin == "" || origin != m.AllowedOrigin) {
			m.emitAudit("unknown", ip, "csrf_denied", "http", r.URL.Path, "denied", `{"sec_fetch_site":"cross-site"}`)
			writeSecError(w, http.StatusForbidden, "cross-site request blocked")
			return
		}

		// Allow unauthenticated health probe.
		if r.URL.Path == "/api/v1/health" && r.Method == http.MethodGet {
			next.ServeHTTP(w, r)
			return
		}

		// Strictly reject bearer tokens in query strings everywhere (especially SSE /stream).
		if r.URL.Query().Has("token") {
			m.emitAudit("unknown", ip, "query_token_rejected", "http", r.URL.Path, "denied", `{}`)
			writeSecError(w, http.StatusUnauthorized, "query string tokens are prohibited; use Authorization header or POST /api/v1/auth/sse-ticket")
			return
		}

		// JSON-only Content-Type enforcement on mutating routes with bodies (including chunked Transfer-Encoding).
		if (r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete) && strings.HasPrefix(r.URL.Path, "/api/") {
			if r.ContentLength != 0 {
				ct := strings.ToLower(r.Header.Get("Content-Type"))
				if !strings.HasPrefix(ct, "application/json") {
					m.emitAudit("unknown", ip, "csrf_content_type_denied", "http", r.URL.Path, "denied", `{}`)
					writeSecError(w, http.StatusForbidden, "mutating requests require Content-Type: application/json")
					return
				}
			}
		}

		// Request body limit (exempting SSE).
		isSSE := strings.HasSuffix(r.URL.Path, "/stream")
		if !isSSE && m.MaxBodyBytes > 0 && r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, m.MaxBodyBytes)
		}

		// Authenticate request.
		actor, ok := m.authenticate(r, isSSE, ip)
		if !ok {
			writeSecError(w, http.StatusUnauthorized, "authentication required")
			return
		}

		next.ServeHTTP(w, SetRequestActor(r, actor))
	})
}

func (m HTTPMiddlewareConfig) authenticate(r *http.Request, isSSE bool, ip string) (string, bool) {
	// SSE ticket authentication (single-use, 30s TTL).
	if isSSE {
		ticket := r.URL.Query().Get("ticket")
		if ticket != "" && m.Tickets != nil {
			targetID := extractTargetIDFromStreamPath(r.URL.Path)
			if actor, ok := m.Tickets.Consume(ticket, targetID); ok {
				return actor, true
			}
			m.emitAudit("unknown", ip, "sse_ticket_invalid", "sse", targetID, "denied", `{}`)
			return "", false
		}
	}

	// Extract mTLS verified client cert identity if present.
	hasMTLS := false
	mtlsActor := ""
	if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.VerifiedChains[0]) > 0 {
		hasMTLS = true
		leaf := r.TLS.VerifiedChains[0][0]
		mtlsActor = "mtls:" + leaf.Subject.CommonName
		if len(leaf.DNSNames) > 0 && leaf.Subject.CommonName == "" {
			mtlsActor = "mtls:" + leaf.DNSNames[0]
		}
	}

	// If no auth token or mTLS is configured, permit loopback mode.
	if m.AuthToken == "" && !m.MTLSActive {
		return "loopback", true
	}

	if m.Limiter != nil && m.Limiter.IsAuthBlocked(ip) {
		m.emitAudit("unknown", ip, "auth_blocked", "http", r.URL.Path, "denied", `{}`)
		return "", false
	}

	switch {
	case m.MTLSActive && m.AuthToken != "":
		// token+mtls enforces AND (both client cert and bearer token required).
		if hasMTLS && authMatches(r, m.AuthToken) {
			if m.Limiter != nil {
				m.Limiter.ClearAuthFailure(ip)
			}
			return "token+" + mtlsActor, true
		}
	case m.MTLSActive:
		if hasMTLS {
			if m.Limiter != nil {
				m.Limiter.ClearAuthFailure(ip)
			}
			return mtlsActor, true
		}
	default:
		if authMatches(r, m.AuthToken) {
			if m.Limiter != nil {
				m.Limiter.ClearAuthFailure(ip)
			}
			return "token", true
		}
	}

	if m.Limiter != nil {
		m.Limiter.RecordAuthFailure(ip)
	}
	m.emitAudit("unknown", ip, "auth_failed", "http", r.URL.Path, "denied", `{}`)
	return "", false
}

func authMatches(r *http.Request, expected string) bool {
	if expected == "" {
		return false
	}
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		got := strings.TrimPrefix(auth, "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1 {
			return true
		}
	}
	if c, err := r.Cookie("db_vitals_session"); err == nil && c.Value != "" {
		if subtle.ConstantTimeCompare([]byte(c.Value), []byte(expected)) == 1 {
			return true
		}
	}
	return false
}

func sameOrigin(origin, host string, tlsActive bool) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if tlsActive && u.Scheme != "https" {
		return false
	}
	return strings.EqualFold(u.Host, host)
}

func extractTargetIDFromStreamPath(p string) string {
	// /api/v1/targets/{id}/stream
	parts := strings.Split(strings.Trim(p, "/"), "/")
	if len(parts) == 5 && parts[0] == "api" && parts[1] == "v1" && parts[2] == "targets" && parts[4] == "stream" {
		return parts[3]
	}
	return ""
}

func (m HTTPMiddlewareConfig) emitAudit(actor, ip, action, resType, resID, outcome, detail string) {
	if m.Audit != nil {
		m.Audit(actor, ip, action, resType, resID, outcome, detail)
	}
}

func writeSecError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// SanitizeCSVCell neutralizes spreadsheet formula injection per docs/api-and-security.md §2.
func SanitizeCSVCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '\t', '\r', '\n':
		return "'" + s
	}
	trimmed := strings.TrimLeft(s, " \t\r\n")
	if trimmed != "" {
		switch trimmed[0] {
		case '=', '+', '-', '@':
			return "'" + s
		}
	}
	return s
}
