package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

func TestActiveSessionsDedupeAndHistory(t *testing.T) {
	srv, handler, token := newTestAPIServer(t)
	ctx := context.Background()

	if _, err := srv.store.CreateTarget(ctx, storage.Target{
		ID:        "mssql-sim",
		Name:      "MSSQL Sim",
		Engine:    "mssql",
		DSNEnvVar: "DB_VITALS_TARGET_MSSQL_DSN",
		Enabled:   false,
	}); err != nil {
		t.Fatal(err)
	}

	_ = srv.store.UpsertSQLText(ctx, "mssql-sim", "hash-a", "SELECT * FROM dbo.Orders WHERE OrderID = ?", "Northwind")
	_ = srv.store.UpsertSQLText(ctx, "mssql-sim", "hash-b", "UPDATE dbo.Products SET UnitsInStock = ? WHERE ProductID = ?", "Northwind")

	now := time.Now().UnixMilli()
	srv.store.Parquet.AddASHSamples("mssql-sim", []storage.AshSample{
		{TsMs: now - 4000, SessionID: 52, BlockingPID: 0, SQLHash: "hash-a", WaitCategory: "CPU", WaitEvent: "CPU", DatabaseName: "Northwind", LoginName: "dbvitals_sim", DurationMs: 5, CPUMs: 4, LogicalReads: 10},
		{TsMs: now - 2500, SessionID: 52, BlockingPID: 0, SQLHash: "hash-a", WaitCategory: "IO", WaitEvent: "PAGEIOLATCH_SH", DatabaseName: "Northwind", LoginName: "dbvitals_sim", DurationMs: 12, CPUMs: 7, LogicalReads: 40},
		{TsMs: now - 1000, SessionID: 52, BlockingPID: 100, SQLHash: "hash-b", WaitCategory: "Lock", WaitEvent: "LCK_M_X", DatabaseName: "Northwind", LoginName: "dbvitals_sim", DurationMs: 25, CPUMs: 3, LogicalReads: 8},
		{TsMs: now - 1500, SessionID: 100, BlockingPID: 0, SQLHash: "hash-b", WaitCategory: "CPU", WaitEvent: "CPU", DatabaseName: "Northwind", LoginName: "dbvitals_sim", DurationMs: 9, CPUMs: 9, LogicalReads: 15},
	})

	// 1. /sessions deduplicates by session_id and keeps latest sample with sample_count.
	req := httptest.NewRequest("GET", "/api/v1/targets/mssql-sim/sessions", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("sessions expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var sessResp struct {
		Sessions []activeSessionRow `json:"sessions"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &sessResp); err != nil {
		t.Fatalf("decode sessions: %v", err)
	}
	if len(sessResp.Sessions) != 2 {
		t.Fatalf("expected 2 deduplicated sessions, got %d: %+v", len(sessResp.Sessions), sessResp.Sessions)
	}
	if sessResp.Sessions[0].SessionID != 52 || sessResp.Sessions[0].SampleCount != 3 || sessResp.Sessions[0].SQLHash != "hash-b" {
		t.Fatalf("expected blocked session 52 first with sample_count=3 and latest hash-b, got %+v", sessResp.Sessions[0])
	}
	if sessResp.Sessions[1].SessionID != 100 || sessResp.Sessions[1].SampleCount != 1 {
		t.Fatalf("expected session 100 second with sample_count=1, got %+v", sessResp.Sessions[1])
	}

	// 2. /sessions/52/history returns summary, distinct queries with SQL text, and newest-first samples.
	req = httptest.NewRequest("GET", "/api/v1/targets/mssql-sim/sessions/52/history", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("history expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var histResp struct {
		Summary sessionHistorySummary `json:"summary"`
		Queries []sessionQuerySummary `json:"queries"`
		Samples []storage.AshSample   `json:"samples"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &histResp); err != nil {
		t.Fatalf("decode history: %v", err)
	}
	if histResp.Summary.TotalSamples != 3 || histResp.Summary.DistinctSQL != 2 || histResp.Summary.BlockedSamples != 1 {
		t.Fatalf("unexpected history summary: %+v", histResp.Summary)
	}
	if len(histResp.Queries) != 2 {
		t.Fatalf("expected 2 distinct queries, got %+v", histResp.Queries)
	}
	if histResp.Queries[0].SQLHash != "hash-b" || !strings.Contains(histResp.Queries[0].SQLText, "UPDATE dbo.Products") {
		t.Fatalf("expected latest query hash-b with resolved SQL text, got %+v", histResp.Queries[0])
	}
	if histResp.Queries[1].SQLHash != "hash-a" || histResp.Queries[1].SampleCount != 2 {
		t.Fatalf("expected query hash-a with sample_count=2, got %+v", histResp.Queries[1])
	}
	if len(histResp.Samples) != 3 || histResp.Samples[0].TsMs < histResp.Samples[1].TsMs || histResp.Samples[1].TsMs < histResp.Samples[2].TsMs {
		t.Fatalf("expected 3 samples ordered newest-first, got %+v", histResp.Samples)
	}

	// 3. Invalid session_id returns 400.
	req = httptest.NewRequest("GET", "/api/v1/targets/mssql-sim/sessions/bad/history", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatalf("expected 400 for invalid session_id, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestSQLWatchParityEndpointsMetricsAndPlayback(t *testing.T) {
	srv, handler, token := newTestAPIServer(t)
	ctx := context.Background()

	if _, err := srv.store.CreateTarget(ctx, storage.Target{
		ID:        "pg-parity",
		Name:      "PG Parity",
		Engine:    "postgres",
		DSNEnvVar: "DB_VITALS_TARGET_PG_DSN",
		Enabled:   false,
	}); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UnixMilli()
	if _, err := srv.store.InsertSnapshot(ctx, storage.Snapshot{
		TargetID:       "pg-parity",
		TsMs:           now - 30000,
		CPUPct:         42.5,
		MemUsedPct:     65.0,
		ActiveSessions: 3,
		BlockedCount:   1,
		MaxBlockSec:    4.2,
		PayloadJSON:    "{}",
	}); err != nil {
		t.Fatal(err)
	}

	// Table growth stream roundtrip (with aggregation).
	if err := storage.AppendStream(srv.store.Parquet, "pg-parity", "table_growth", []storage.TableGrowthRow{
		{TsMs: now - 60000, DatabaseName: "pagila", SchemaName: "public", TableName: "rental", RowCount: 16000, ReservedMB: 4.5, RowsDelta: 100, ReservedMBDelta: 0.2},
		{TsMs: now - 10000, DatabaseName: "pagila", SchemaName: "public", TableName: "rental", RowCount: 16250, ReservedMB: 4.9, RowsDelta: 250, ReservedMBDelta: 0.4},
	}, func(r storage.TableGrowthRow) int64 { return r.TsMs }); err != nil {
		t.Fatal(err)
	}

	// Index usage stream roundtrip.
	if err := storage.AppendStream(srv.store.Parquet, "pg-parity", "index_usage_history", []storage.IndexUsageRow{
		{TsMs: now - 60000, DatabaseName: "pagila", SchemaName: "public", TableName: "rental", IndexName: "idx_rental_pk", ReadsDelta: 50, SeeksDelta: 50, TotalReads: 500, SizeMB: 1.2},
		{TsMs: now - 10000, DatabaseName: "pagila", SchemaName: "public", TableName: "rental", IndexName: "idx_rental_pk", ReadsDelta: 75, SeeksDelta: 75, TotalReads: 575, SizeMB: 1.3},
	}, func(r storage.IndexUsageRow) int64 { return r.TsMs }); err != nil {
		t.Fatal(err)
	}

	// Schema objects drift roundtrip.
	if _, err := srv.store.InsertConfigSnapshots(ctx, "pg-parity", "schema_object", []storage.ConfigSnapshot{
		{TargetID: "pg-parity", Scope: "schema_object", EntityName: "pagila.public", ConfigKey: "U:rental", ConfigValue: "5:abc"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.store.InsertConfigSnapshots(ctx, "pg-parity", "schema_object", []storage.ConfigSnapshot{
		{TargetID: "pg-parity", Scope: "schema_object", EntityName: "pagila.public", ConfigKey: "U:rental", ConfigValue: "6:def"},
	}); err != nil {
		t.Fatal(err)
	}

	// Historical ASH + SQL text for point-in-time playback.
	_ = srv.store.UpsertSQLText(ctx, "pg-parity", "pb-hash-1", "SELECT * FROM rental WHERE customer_id = ?", "pagila")
	pastTs := now - 30000
	srv.store.Parquet.AddASHSamples("pg-parity", []storage.AshSample{
		{TsMs: pastTs - 2000, SessionID: 44, BlockingPID: 12, SQLHash: "pb-hash-1", WaitCategory: "Lock", WaitEvent: "transactionid", DatabaseName: "pagila", DurationMs: 4200, CPUMs: 15, LogicalReads: 200},
		{TsMs: pastTs - 1000, SessionID: 44, BlockingPID: 12, SQLHash: "pb-hash-1", WaitCategory: "Lock", WaitEvent: "transactionid", DatabaseName: "pagila", DurationMs: 5200, CPUMs: 18, LogicalReads: 250},
	})

	// 1. /metrics requires auth and returns Prometheus text exposition format.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != 401 {
		t.Fatalf("expected /metrics without token to return 401, got %d", rec.Code)
	}
	req := httptest.NewRequest("GET", "/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("expected 200 text/plain from /metrics, got %d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
	metricsBody := rec.Body.String()
	for _, want := range []string{
		`db_vitals_up{target_id="pg-parity",engine="postgres",platform="onprem"} 1`,
		`db_vitals_cpu_percent{target_id="pg-parity",engine="postgres"} 42.5000`,
		`db_vitals_active_alarms{target_id="pg-parity",severity="critical"} 0`,
	} {
		if !strings.Contains(metricsBody, want) {
			t.Fatalf("/metrics missing %q in:\n%s", want, metricsBody)
		}
	}

	// 2. /table-growth aggregates deltas.
	req = httptest.NewRequest("GET", "/api/v1/targets/pg-parity/table-growth?latest_only=true", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("table-growth expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var tg []storage.TableGrowthRow
	if err := json.Unmarshal(rec.Body.Bytes(), &tg); err != nil || len(tg) != 1 || tg[0].RowsDelta != 350 || tg[0].RowCount != 16250 {
		t.Fatalf("unexpected table-growth response: %+v err=%v", tg, err)
	}

	// 3. /index-usage aggregates deltas.
	req = httptest.NewRequest("GET", "/api/v1/targets/pg-parity/index-usage?aggregate=true", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("index-usage expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var iu []storage.IndexUsageRow
	if err := json.Unmarshal(rec.Body.Bytes(), &iu); err != nil || len(iu) != 1 || iu[0].ReadsDelta != 125 || iu[0].TotalReads != 575 {
		t.Fatalf("unexpected index-usage response: %+v err=%v", iu, err)
	}

	// 4. /schema-objects?diff_only=true returns changed DDL object.
	req = httptest.NewRequest("GET", "/api/v1/targets/pg-parity/schema-objects?diff_only=true", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "U:rental") {
		t.Fatalf("unexpected schema-objects response: %d %s", rec.Code, rec.Body.String())
	}

	// 5. Enriched /playback/{ts_ms} returns deduplicated sessions, running_queries w/ SQL text, and blocking.
	req = httptest.NewRequest("GET", fmt.Sprintf("/api/v1/targets/pg-parity/playback/%d", pastTs), nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("playback expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var pb struct {
		Sessions       []activeSessionRow    `json:"sessions"`
		RunningQueries []sessionQuerySummary `json:"running_queries"`
		Blocking       []activeSessionRow    `json:"blocking"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pb); err != nil {
		t.Fatalf("decode playback: %v", err)
	}
	if len(pb.Sessions) != 1 || pb.Sessions[0].SessionID != 44 || pb.Sessions[0].SampleCount != 2 {
		t.Fatalf("unexpected playback sessions: %+v", pb.Sessions)
	}
	if len(pb.RunningQueries) != 1 || !strings.Contains(pb.RunningQueries[0].SQLText, "FROM rental") {
		t.Fatalf("unexpected playback running_queries: %+v", pb.RunningQueries)
	}
	if len(pb.Blocking) != 1 || pb.Blocking[0].BlockingPID != 12 {
		t.Fatalf("unexpected playback blocking: %+v", pb.Blocking)
	}

	// 6. Historical /sessions?ts_ms=... returns session at pastTs.
	req = httptest.NewRequest("GET", fmt.Sprintf("/api/v1/targets/pg-parity/sessions?ts_ms=%d", pastTs), nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"session_id":44`) {
		t.Fatalf("unexpected historical sessions response: %d %s", rec.Code, rec.Body.String())
	}
}

func TestOverviewAndObserverImpact(t *testing.T) {
	srv, handler, token := newTestAPIServer(t)
	ctx := context.Background()

	if _, err := srv.store.CreateTarget(ctx, storage.Target{
		ID:        "obs-mssql",
		Name:      "Observer Test",
		Engine:    "mssql",
		DSNEnvVar: "DB_VITALS_TARGET_MSSQL_DSN",
		Enabled:   false,
	}); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UnixMilli()
	if _, err := srv.store.InsertSnapshot(ctx, storage.Snapshot{
		TargetID:       "obs-mssql",
		TsMs:           now - 2000,
		CPUPct:         35.0,
		MemUsedPct:     58.0,
		ActiveSessions: 5,
		BlockedCount:   0,
		IOReadStallMs:  6.5,
		IOWriteStallMs: 18.2,
		BatchReqSec:    120.0,
		PayloadJSON:    `{"cpu_count":4,"self_active_sessions":1}`,
	}); err != nil {
		t.Fatal(err)
	}

	// 10 collector runs totaling 60ms in the trailing 60s window.
	for i := 0; i < 10; i++ {
		if err := srv.store.RecordCollectorRun(ctx, storage.CollectorRun{
			TargetID:      "obs-mssql",
			CollectorName: "overview_snapshot",
			StartedAtMs:   now - int64((i+1)*2000),
			DurationMs:    6,
			Status:        "ok",
			RowsCollected: 1,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// 1 db-vitals ASH sample + 9 workload ASH samples (10.0% self sessions).
	samples := make([]storage.AshSample, 0, 10)
	samples = append(samples, storage.AshSample{
		TsMs: now - 5000, SessionID: 99, AppName: "db-vitals", WaitCategory: "CPU", WaitEvent: "CPU",
		CPUMs: 5, LogicalReads: 100,
	})
	for i := 0; i < 9; i++ {
		samples = append(samples, storage.AshSample{
			TsMs: now - 5000, SessionID: int32(10 + i), AppName: "orders-api", WaitCategory: "CPU", WaitEvent: "CPU",
			CPUMs: 50, LogicalReads: 1000,
		})
	}
	srv.store.Parquet.AddASHSamples("obs-mssql", samples)

	_ = storage.AppendStream(srv.store.Parquet, "obs-mssql", "wait_stats", []storage.WaitStatRow{
		{TsMs: now - 3000, WaitType: "PAGEIOLATCH_SH", WaitCategory: "I/O", WaitTimeMsDelta: 400},
		{TsMs: now - 3000, WaitType: "SOS_SCHEDULER_YIELD", WaitCategory: "CPU", WaitTimeMsDelta: 100},
	}, func(r storage.WaitStatRow) int64 { return r.TsMs })

	_ = storage.AppendStream(srv.store.Parquet, "obs-mssql", "file_io_stats", []storage.FileIORow{
		{TsMs: now - 3000, DatabaseName: "Orders", FileID: 1, FileType: "ROWS", PhysicalName: "/var/opt/mssql/data/Orders.mdf", ReadsDelta: 10, WritesDelta: 5, ReadStallMsDelta: 220, WriteStallMsDelta: 50, SizeMB: 512},
	}, func(r storage.FileIORow) int64 { return r.TsMs })

	_ = storage.AppendStream(srv.store.Parquet, "obs-mssql", "tempdb_stats", []storage.TempDBStatRow{
		{TsMs: now - 3000, UserObjectsMB: 12, InternalObjectsMB: 4, VersionStoreMB: 2},
	}, func(r storage.TempDBStatRow) int64 { return r.TsMs })

	// 1. Verify GET /overview.
	req := httptest.NewRequest("GET", fmt.Sprintf("/api/v1/targets/obs-mssql/overview?ts_ms=%d", now), nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("overview expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var ov OverviewPayload
	if err := json.Unmarshal(rec.Body.Bytes(), &ov); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if ov.ObserverImpact.CollectorRuns != 10 || ov.ObserverImpact.TotalCollectorMs != 60 {
		t.Fatalf("unexpected collector run stats: %+v", ov.ObserverImpact)
	}
	if ov.ObserverImpact.SessionsPctOfTotal != 10.0 || ov.ObserverImpact.SelfBlockingCount != 0 || ov.ObserverImpact.Verdict != "negligible" {
		t.Fatalf("unexpected observer impact: %+v", ov.ObserverImpact)
	}
	if len(ov.TopWaits) != 2 || ov.TopWaits[0].WaitCategory != "I/O" {
		t.Fatalf("unexpected top waits: %+v", ov.TopWaits)
	}
	if len(ov.TopFiles) != 1 || ov.TopFiles[0].MaxStallMs != 22.0 {
		t.Fatalf("unexpected top files: %+v", ov.TopFiles)
	}

	// 2. Verify /playback/{ts_ms} also carries observer_impact, history, top_waits, top_files.
	req = httptest.NewRequest("GET", fmt.Sprintf("/api/v1/targets/obs-mssql/playback/%d", now), nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("playback expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var pb struct {
		History        []storage.ParquetSnapshot `json:"history"`
		TopWaits       []OverviewWaitSummary     `json:"top_waits"`
		TopFiles       []OverviewFileSummary     `json:"top_files"`
		ObserverImpact ObserverImpact            `json:"observer_impact"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pb); err != nil {
		t.Fatalf("decode playback: %v", err)
	}
	if pb.ObserverImpact.CollectorRuns != 10 || len(pb.TopWaits) != 2 || len(pb.TopFiles) != 1 {
		t.Fatalf("unexpected playback overview fields: %+v", pb)
	}
}
