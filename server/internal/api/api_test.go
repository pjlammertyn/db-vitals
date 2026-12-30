package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"db-vitals/server/internal/config"
	"db-vitals/server/internal/sse"
	"db-vitals/server/internal/storage"
)

func newTestAPIServer(t *testing.T) (*Server, http.Handler, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("s", 40)
	cfg, err := config.Parse([]string{
		"--data-dir", dir,
		"--auth-token", token,
		"--allowed-origin", "http://127.0.0.1:5173",
	})
	if err != nil {
		t.Fatal(err)
	}
	s, err := storage.Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	al, err := storage.NewAuditLogger(s, cfg.AuditLog)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = al.Close() })
	srv := NewServer(cfg, s, al, nil, sse.NewHub(10), nil)
	return srv, srv.Handler(), token
}

func TestAPISecurityAndEndpoints(t *testing.T) {
	srv, handler, token := newTestAPIServer(t)

	// 1. Health endpoint is open and carries security headers.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/health", nil))
	if rec.Code != 200 {
		t.Fatalf("health expected 200, got %d", rec.Code)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing nosniff header")
	}

	// 2. Unauthenticated call rejected with 401.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/targets", nil))
	if rec.Code != 401 {
		t.Fatalf("expected 401 without auth, got %d", rec.Code)
	}

	// 3. Query string ?token= strictly rejected.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/targets/t1/stream?token="+token, nil))
	if rec.Code != 401 {
		t.Fatalf("expected 401 for query token, got %d", rec.Code)
	}

	// 4. Disallowed Origin rejected with 403.
	req := httptest.NewRequest("GET", "/api/v1/security/status", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("expected 403 for bad origin, got %d", rec.Code)
	}

	// 5. Non-JSON mutation rejected with 403.
	req = httptest.NewRequest("POST", "/api/v1/groups", strings.NewReader("id=g1"))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("expected 403 for non-JSON POST, got %d", rec.Code)
	}

	// 6. Create target & fetch repro script (redacted) + CSV export headers.
	body := `{"id":"prod-pg-01","name":"Prod PG","engine":"postgres","dsn_env_var":"DB_VITALS_TARGET_PG_DSN","enabled":false}`
	req = httptest.NewRequest("POST", "/api/v1/targets", bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 201 {
		t.Fatalf("create target expected 201, got %d: %s", rec.Code, rec.Body.String())
	}

	_ = srv.store.UpsertSQLText(context.Background(), "prod-pg-01", "hash1", "SELECT * FROM users WHERE ssn = '123-45-6789'", "app")
	req = httptest.NewRequest("GET", "/api/v1/targets/prod-pg-01/sql/hash1/repro", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "123-45-6789") {
		t.Fatalf("expected redacted repro script, got %d: %s", rec.Code, rec.Body.String())
	}

	// 7. Report CSV export includes attachment + nosniff.
	req = httptest.NewRequest("GET", "/api/v1/targets/prod-pg-01/reports/executive_summary?format=csv", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("expected CSV attachment response, got %d headers=%v", rec.Code, rec.Header())
	}

	// 8. Issue single-use SSE ticket.
	req = httptest.NewRequest("POST", "/api/v1/auth/sse-ticket", bytes.NewBufferString(`{"target_id":"prod-pg-01"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("sse-ticket expected 200, got %d", rec.Code)
	}
	var tkResp struct {
		Ticket string `json:"ticket"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tkResp); err != nil || tkResp.Ticket == "" {
		t.Fatalf("invalid ticket response: %s", rec.Body.String())
	}

	// 9. Reject reserved secret_env_var on notification creation (SEC-01).
	badNotify := `{"id":"n1","name":"Bad","kind":"pagerduty","endpoint":"https://events.pagerduty.com/v2/enqueue","secret_env_var":"DB_VITALS_AUTH_TOKEN","enabled":true}`
	req = httptest.NewRequest("POST", "/api/v1/notifications", bytes.NewBufferString(badNotify))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatalf("expected 400 for reserved notification secret_env_var, got %d: %s", rec.Code, rec.Body.String())
	}

	// 10. Reject invalid target dsn_env_var prefix and invalid enum (SEC-01, SEC-14).
	badTarget := `{"id":"bad-t1","name":"Bad","engine":"postgres","dsn_env_var":"PG_DSN","tls_mode":"bogus","enabled":false}`
	req = httptest.NewRequest("POST", "/api/v1/targets", bytes.NewBufferString(badTarget))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatalf("expected 400 for bad target env prefix/enum, got %d: %s", rec.Code, rec.Body.String())
	}

	// 11. Reject invalid report_type (400) and verify HTML report uses sandboxed CSP + attachment (SEC-10).
	req = httptest.NewRequest("GET", "/api/v1/targets/prod-pg-01/reports/..%2Fevil?format=csv", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 400 && rec.Code != 404 {
		t.Fatalf("expected 400/404 for invalid report_type, got %d: %s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest("GET", "/api/v1/targets/prod-pg-01/reports/bad_type?format=csv", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatalf("expected 400 for bad report_type, got %d: %s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest("GET", "/api/v1/targets/prod-pg-01/reports/executive_summary?format=html", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Disposition"), "attachment") || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("expected sandboxed HTML attachment, got %d headers=%v", rec.Code, rec.Header())
	}

	// 12. Strict JSON rejects unknown fields (SEC-11).
	req = httptest.NewRequest("POST", "/api/v1/groups", bytes.NewBufferString(`{"id":"g1","name":"G1","unexpected":true}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatalf("expected 400 for unknown JSON field, got %d: %s", rec.Code, rec.Body.String())
	}

	// 13. Internal DB error returns generic 500 without leaking SQLite details (SEC-11).
	dup := `{"id":"prod-pg-01","name":"Dup","engine":"postgres","dsn_env_var":"DB_VITALS_TARGET_PG_DSN","enabled":false}`
	req = httptest.NewRequest("POST", "/api/v1/targets", bytes.NewBufferString(dup))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 500 || strings.Contains(strings.ToLower(rec.Body.String()), "sqlite") || strings.Contains(strings.ToLower(rec.Body.String()), "constraint") {
		t.Fatalf("expected scrubbed generic 500 for duplicate target, got %d: %s", rec.Code, rec.Body.String())
	}
}
