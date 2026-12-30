package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"db-vitals/server/internal/storage"
)

func TestMCPReadOnlySurfaceAndAudit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	s, err := storage.Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	al, err := storage.NewAuditLogger(s, filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = al.Close() }()

	if len(ReadOnlyTools) != 12 {
		t.Fatalf("expected exactly 12 curated MCP tools, got %d", len(ReadOnlyTools))
	}

	srv := NewServer(s, al, true)
	ctx := context.Background()

	// Unknown/arbitrary SQL tool must be denied.
	resp := srv.HandleRPC(ctx, "mcp-stdio", "stdio", rpcRequest{
		JSONRPC: "2.0", ID: 1, Method: "tools/call",
		Params: json.RawMessage(`{"name":"exec_sql","arguments":{"query":"SELECT 1"}}`),
	})
	if resp.Error == nil {
		t.Fatal("expected arbitrary SQL tool to be rejected")
	}

	// list_targets succeeds and writes audit row.
	resp2 := srv.HandleRPC(ctx, "mcp-stdio", "stdio", rpcRequest{
		JSONRPC: "2.0", ID: 2, Method: "tools/call",
		Params: json.RawMessage(`{"name":"list_targets","arguments":{}}`),
	})
	if resp2.Error != nil {
		t.Fatalf("list_targets failed: %+v", resp2.Error)
	}
	logs, err := s.QueryAuditLog(ctx, 0, 0, "mcp_call", "", 10)
	if err != nil || len(logs) != 2 {
		t.Fatalf("expected 2 audited MCP calls, got %d err=%v", len(logs), err)
	}
	if !strings.Contains(logs[0].Action, "mcp_call") {
		t.Fatalf("unexpected audit action: %+v", logs[0])
	}
}

func TestMCPHTTPCSRFAndAuthGuards(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	s, err := storage.Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	al, err := storage.NewAuditLogger(s, filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = al.Close() }()

	tok := strings.Repeat("m", 32)
	h := NewServer(s, al, true).HTTPHandlerWithAuth(tok)
	rpcBody := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`

	// Origin header rejected (403).
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8081/mcp", strings.NewReader(rpcBody))
	req.Host = "127.0.0.1:8081"
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for Origin header, got %d", rec.Code)
	}

	// Cross-site Sec-Fetch-Site rejected (403).
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8081/mcp", strings.NewReader(rpcBody))
	req.Host = "127.0.0.1:8081"
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-site Sec-Fetch-Site, got %d", rec.Code)
	}

	// DNS rebinding Host rejected (403).
	req = httptest.NewRequest(http.MethodPost, "http://evil.example:8081/mcp", strings.NewReader(rpcBody))
	req.Host = "evil.example:8081"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback Host, got %d", rec.Code)
	}

	// Non-JSON Content-Type rejected (415).
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8081/mcp", strings.NewReader(rpcBody))
	req.Host = "127.0.0.1:8081"
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for text/plain, got %d", rec.Code)
	}

	// Missing bearer token rejected (401).
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8081/mcp", strings.NewReader(rpcBody))
	req.Host = "127.0.0.1:8081"
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", rec.Code)
	}

	// Valid loopback JSON-RPC with bearer token succeeds (200).
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8081/mcp", strings.NewReader(rpcBody))
	req.Host = "127.0.0.1:8081"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected 200 with nosniff, got %d headers=%v", rec.Code, rec.Header())
	}
}
