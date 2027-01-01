package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestValidateLoopbackDSN(t *testing.T) {
	allowed := []struct {
		engine string
		dsn    string
	}{
		{"postgres", "postgres://sim:pass@127.0.0.1:15432/pagila?sslmode=disable"},
		{"postgres", "postgres://sim:pass@localhost:5432/pagila"},
		{"postgres", "postgres://sim:pass@[::1]:5432/pagila"},
		{"postgres", "host=127.0.0.1 port=15432 user=sim dbname=pagila"},
		{"mssql", "sqlserver://sim:pass@127.0.0.1:11433?database=Northwind"},
		{"mssql", "server=127.0.0.1,11433;user id=sim;database=Northwind"},
		{"mssql", "server=localhost;user id=sim;database=Northwind"},
	}
	for _, tc := range allowed {
		if err := validateLoopbackDSN(tc.engine, tc.dsn, false); err != nil {
			t.Errorf("expected loopback DSN allowed (%s %q), got: %v", tc.engine, tc.dsn, err)
		}
	}

	rejected := []struct {
		engine string
		dsn    string
	}{
		{"postgres", "postgres://sim:pass@10.0.0.5:5432/prod"},
		{"postgres", "host=prod-db.internal port=5432 user=sim"},
		{"mssql", "sqlserver://sim:pass@192.168.1.50:1433?database=prod"},
		{"mssql", "server=sql.example.com,1433;user id=sim"},
	}
	for _, tc := range rejected {
		if err := validateLoopbackDSN(tc.engine, tc.dsn, false); err == nil {
			t.Errorf("expected non-loopback DSN rejected (%s %q)", tc.engine, tc.dsn)
		}
		if err := validateLoopbackDSN(tc.engine, tc.dsn, true); err != nil {
			t.Errorf("expected non-loopback DSN allowed with override (%s %q): %v", tc.engine, tc.dsn, err)
		}
	}
}

func TestValidateTargetDSNAllowedHosts(t *testing.T) {
	hosts := []string{"postgres", "mssql"}
	if err := validateTargetDSN("postgres", "postgres://sim:pass@postgres:5432/pagila", false, hosts); err != nil {
		t.Fatalf("expected allowlisted host postgres allowed: %v", err)
	}
	if err := validateTargetDSN("mssql", "sqlserver://sim:pass@mssql:1433?database=Northwind", false, hosts); err != nil {
		t.Fatalf("expected allowlisted host mssql allowed: %v", err)
	}
	if err := validateTargetDSN("postgres", "postgres://sim:pass@evil.example:5432/pagila", false, hosts); err == nil {
		t.Fatal("expected non-allowlisted host rejected")
	}
}

func TestConfigNormalizationAndPresets(t *testing.T) {
	for _, p := range Presets() {
		if _, err := normalizeAndValidateConfig(p.Config); err != nil {
			t.Errorf("preset %q invalid: %v", p.ID, err)
		}
	}
	bad := defaultTargetConfig()
	bad.SelectPct = 50
	bad.InsertPct = 10
	bad.UpdatePct = 0
	bad.DeletePct = 0
	bad.ReportingPct = 0
	bad.TempDBPct = 0
	if _, err := normalizeAndValidateConfig(bad); err == nil {
		t.Fatal("expected mix summing to 60% to fail validation")
	}
}

func TestLatencyRingStats(t *testing.T) {
	var r latencyRing
	for i := 1; i <= 100; i++ {
		r.add(float64(i))
	}
	avg, p95 := r.stats()
	if avg != 50.5 || p95 != 95 {
		t.Fatalf("unexpected latency stats: avg=%v p95=%v", avg, p95)
	}
}

func TestHTTPAPIStateAndValidation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctrl := newController(ctx, "", "", false)
	defer ctrl.close()
	h := newLoadsimHandler(ctrl, "")

	req := httptest.NewRequest(http.MethodGet, "/api/state", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/state expected 200, got %d", rec.Code)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing nosniff header")
	}
	var payload StatePayload
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if len(payload.Targets) != 2 || payload.Targets[0].SchemaName != "pagila" || payload.Targets[1].SchemaName != "Northwind" {
		t.Fatalf("unexpected targets payload: %+v", payload.Targets)
	}
	if len(payload.Presets) < 5 {
		t.Fatalf("expected built-in presets, got %d", len(payload.Presets))
	}

	// Unconfigured target returns 400 on config mutation.
	body, _ := json.Marshal(defaultTargetConfig())
	putReq := httptest.NewRequest(http.MethodPut, "/api/targets/postgres/config", bytes.NewReader(body))
	putRec := httptest.NewRecorder()
	h.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unconfigured target, got %d", putRec.Code)
	}

	// Unknown target returns 404.
	nfReq := httptest.NewRequest(http.MethodPost, "/api/targets/oracle/start", nil)
	nfRec := httptest.NewRecorder()
	h.ServeHTTP(nfRec, nfReq)
	if nfRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown target, got %d", nfRec.Code)
	}
}
