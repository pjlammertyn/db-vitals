package mcp

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"db-vitals/server/internal/collectors"
	"db-vitals/server/internal/config"
	"db-vitals/server/internal/intelligence"
	"db-vitals/server/internal/security"
	"db-vitals/server/internal/storage"
)

const MaxMCPResponseBytes = 64 * 1024

// Server implements the built-in read-only MCP server (12 curated tools, redacted, audited, 64 KB cap).
type Server struct {
	store          *storage.Store
	audit          *storage.AuditLogger
	redactLiterals bool
	mu             sync.Mutex
	lastCall       map[string]time.Time
}

func NewServer(store *storage.Store, audit *storage.AuditLogger, redactLiterals bool) *Server {
	return &Server{
		store:          store,
		audit:          audit,
		redactLiterals: redactLiterals,
		lastCall:       make(map[string]time.Time),
	}
}

type ToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// Exactly the 12 curated read-only tools from docs/alerting-and-mcp.md §3.
var ReadOnlyTools = []ToolDef{
	{Name: "list_targets", Description: "Lists monitored targets, engines, platforms, and connection states.", InputSchema: objSchema(nil)},
	{Name: "get_fleet_health", Description: "Returns current heat-map health statuses and active alarm counts.", InputSchema: objSchema(nil)},
	{Name: "get_wait_stats", Description: "Wait statistics deltas over a requested time window (poison waits flagged).", InputSchema: targetWindowSchema()},
	{Name: "get_top_queries", Description: "Top queries/procedures by duration, CPU, reads, writes, grants, or spills.", InputSchema: targetWindowSchema()},
	{Name: "get_query_store_regressions", Description: "Queries exhibiting plan regressions in Query Store or pg_stat_statements.", InputSchema: targetWindowSchema()},
	{Name: "get_blocking_and_deadlocks", Description: "Blocking trees, blocked process reports, and summarized deadlock graphs.", InputSchema: targetSchema()},
	{Name: "get_memory_and_tempdb", Description: "PLE, buffer hit ratio, memory clerks, active/waiting grants, and TempDB usage.", InputSchema: targetSchema()},
	{Name: "get_active_alarms", Description: "Active/snoozed/acknowledged alarms with baseline context.", InputSchema: objSchema(map[string]any{"target_id": map[string]string{"type": "string"}})},
	{Name: "get_config_and_health_checks", Description: "Config drift diffs, trace flags, and Health Check findings/recommendations.", InputSchema: targetSchema()},
	{Name: "get_repro_script", Description: "Generates SSMS/psql repro script for a sql_hash (redacted when --redact-literals).", InputSchema: objSchema(map[string]any{"target_id": map[string]string{"type": "string"}, "sql_hash": map[string]string{"type": "string"}})},
	{Name: "get_finops_summary", Description: "Right-sizing, top-dollar queries, and index storage waste.", InputSchema: targetSchema()},
	{Name: "get_collection_health", Description: "Per-collector status, latencies, skipped reasons, and recent errors.", InputSchema: targetSchema()},
}

func objSchema(props map[string]any) map[string]any {
	if props == nil {
		props = map[string]any{}
	}
	return map[string]any{"type": "object", "properties": props}
}

func targetSchema() map[string]any {
	return objSchema(map[string]any{"target_id": map[string]string{"type": "string"}})
}

func targetWindowSchema() map[string]any {
	return objSchema(map[string]any{
		"target_id": map[string]string{"type": "string"},
		"from_ms":   map[string]string{"type": "integer"},
		"to_ms":     map[string]string{"type": "integer"},
	})
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcResponse struct {
	JSONRPC string `json:"jsonrpc"`
	ID      any    `json:"id"`
	Result  any    `json:"result,omitempty"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

// HandleRPC processes a single JSON-RPC 2.0 MCP message.
func (s *Server) HandleRPC(ctx context.Context, actor, sourceIP string, req rpcRequest) rpcResponse {
	resp := rpcResponse{JSONRPC: "2.0", ID: req.ID}
	switch req.Method {
	case "initialize":
		resp.Result = map[string]any{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "db-vitals-mcp", "version": config.Version},
		}
	case "tools/list":
		resp.Result = map[string]any{"tools": ReadOnlyTools}
	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			resp.Error = &struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			}{-32602, "invalid params"}
			return resp
		}
		out, err := s.callTool(ctx, actor, sourceIP, params.Name, params.Arguments)
		if err != nil {
			resp.Error = &struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			}{-32000, err.Error()}
			return resp
		}
		resp.Result = map[string]any{
			"content": []map[string]any{{"type": "text", "text": out}},
		}
	default:
		resp.Error = &struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		}{-32601, "method not found"}
	}
	return resp
}

func (s *Server) allowTool(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if last, ok := s.lastCall[name]; ok && time.Since(last) < 100*time.Millisecond {
		return false
	}
	s.lastCall[name] = time.Now()
	return true
}

func (s *Server) callTool(ctx context.Context, actor, sourceIP, name string, args map[string]any) (string, error) {
	if !s.allowTool(name) {
		s.audit.Record(actor, sourceIP, "mcp_rate_limited", "mcp_tool", name, "denied", `{}`)
		return "", fmt.Errorf("rate limit exceeded for tool %s", name)
	}
	tid, _ := args["target_id"].(string)
	now := time.Now().UnixMilli()
	fromMs := now - 3600*1000
	toMs := now
	if f, ok := args["from_ms"].(float64); ok && f > 0 {
		fromMs = int64(f)
	}
	if t, ok := args["to_ms"].(float64); ok && t > 0 {
		toMs = int64(t)
	}

	var data any
	var err error
	switch name {
	case "list_targets":
		data, err = s.store.ListTargets(ctx, "")
	case "get_fleet_health":
		targets, e := s.store.ListTargets(ctx, "")
		err = e
		if err == nil {
			var fleet []map[string]any
			for _, t := range targets {
				alarms, _ := s.store.ListAlarms(ctx, t.ID, "active", "", 0, 0, 100)
				snap, _ := s.store.LatestSnapshot(ctx, t.ID)
				fleet = append(fleet, map[string]any{"target_id": t.ID, "name": t.Name, "engine": t.Engine, "platform": t.Platform, "active_alarms": len(alarms), "snapshot": snap})
			}
			data = fleet
		}
	case "get_wait_stats":
		data, err = storage.ReadStreamRange(s.store.Parquet, tid, "wait_stats", fromMs, toMs, func(r storage.WaitStatRow) int64 { return r.TsMs })
	case "get_top_queries":
		data, err = storage.ReadStreamRange(s.store.Parquet, tid, "query_stats", fromMs, toMs, func(r storage.QueryStatRow) int64 { return r.TsMs })
	case "get_query_store_regressions":
		rows, e := storage.ReadStreamRange(s.store.Parquet, tid, "query_stats", fromMs, toMs, func(r storage.QueryStatRow) int64 { return r.TsMs })
		err = e
		var regs []storage.QueryStatRow
		for _, r := range rows {
			if r.IsRegression {
				regs = append(regs, r)
			}
		}
		data = regs
	case "get_blocking_and_deadlocks":
		snap, _ := s.store.LatestSnapshot(ctx, tid)
		events, e := s.store.ListDiagnosticEvents(ctx, tid, "deadlock", "", fromMs, toMs, 50)
		err = e
		data = map[string]any{"latest_snapshot": snap, "deadlocks": events}
	case "get_memory_and_tempdb":
		snap, _ := s.store.LatestSnapshot(ctx, tid)
		clerks, _ := storage.ReadStreamRange(s.store.Parquet, tid, "memory_clerks", fromMs, toMs, func(r storage.MemoryClerkRow) int64 { return r.TsMs })
		tempdb, _ := storage.ReadStreamRange(s.store.Parquet, tid, "tempdb_stats", fromMs, toMs, func(r storage.TempDBStatRow) int64 { return r.TsMs })
		data = map[string]any{"snapshot": snap, "memory_clerks": clerks, "tempdb": tempdb}
	case "get_active_alarms":
		data, err = s.store.ListAlarms(ctx, tid, "active", "", 0, 0, 100)
	case "get_config_and_health_checks":
		cfgs, _ := storeListSafe(s.store.ListConfigSnapshots(ctx, tid, "", true))
		checks, e := s.store.ListLatestHealthChecks(ctx, tid, "", "")
		err = e
		data = map[string]any{"config_diffs": cfgs, "health_checks": checks}
	case "get_repro_script":
		sqlHash, _ := args["sql_hash"].(string)
		tgt, e := s.store.GetTarget(ctx, tid)
		if e != nil {
			err = e
			break
		}
		entry, e := s.store.GetSQLText(ctx, tid, sqlHash)
		if e != nil {
			err = e
			break
		}
		data = map[string]any{"repro_script": collectors.BuildReproScript(tgt.Engine, entry.SQLText, "[]", s.redactLiterals)}
	case "get_finops_summary":
		data, err = intelligence.AnalyzeFinOps(ctx, s.store, tid, 0, 0)
	case "get_collection_health":
		data, err = s.store.ListCollectorRuns(ctx, tid, "", 100)
	default:
		s.audit.Record(actor, sourceIP, "mcp_call", "mcp_tool", name, "denied", `{"reason":"unknown_tool"}`)
		return "", fmt.Errorf("unknown or disallowed MCP tool %q", name)
	}

	if err != nil {
		s.audit.Record(actor, sourceIP, "mcp_call", "mcp_tool", name, "error", fmt.Sprintf(`{"target":%q}`, tid))
		return "", err
	}
	b, err := json.Marshal(data)
	if err != nil {
		return "", err
	}
	if len(b) > MaxMCPResponseBytes {
		b = append(b[:MaxMCPResponseBytes-32], []byte(`... [truncated at 64KB]`)...)
	}
	s.audit.Record(actor, sourceIP, "mcp_call", "mcp_tool", name, "ok", fmt.Sprintf(`{"target":%q,"bytes":%d}`, tid, len(b)))
	return string(b), nil
}

func storeListSafe[T any](v []T, _ error) ([]T, error) { return v, nil }

// ServeStdio runs newline-delimited JSON-RPC over stdin/stdout.
func (s *Server) ServeStdio(ctx context.Context, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	enc := json.NewEncoder(out)
	for scanner.Scan() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		var req rpcRequest
		if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
			continue
		}
		resp := s.HandleRPC(ctx, "mcp-stdio", "stdio", req)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

// HTTPHandler serves MCP JSON-RPC on loopback HTTP without bearer authentication.
func (s *Server) HTTPHandler() http.Handler {
	return s.HTTPHandlerWithAuth("")
}

func isLoopbackHostHeader(hostHeader string) bool {
	if hostHeader == "" {
		return false
	}
	host := hostHeader
	if h, _, err := net.SplitHostPort(hostHeader); err == nil {
		host = h
	}
	host = strings.Trim(strings.ToLower(host), "[]")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// HTTPHandlerWithAuth serves MCP JSON-RPC on loopback HTTP with Origin, Host, Sec-Fetch-Site,
// Content-Type, and optional bearer-token protection against browser CSRF and DNS rebinding.
func (s *Server) HTTPHandlerWithAuth(authToken string) http.Handler {
	mux := http.NewServeMux()
	setHeaders := func(w http.ResponseWriter) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	}

	mux.HandleFunc("POST /mcp", func(w http.ResponseWriter, r *http.Request) {
		setHeaders(w)
		ip := security.ClientIP(r)

		if r.Header.Get("Origin") != "" {
			s.audit.Record("unknown", ip, "mcp_origin_denied", "mcp", "/mcp", "denied", `{}`)
			http.Error(w, `{"error":"origin header prohibited on MCP endpoint"}`, http.StatusForbidden)
			return
		}
		if sfs := strings.ToLower(r.Header.Get("Sec-Fetch-Site")); sfs != "" && sfs != "none" {
			s.audit.Record("unknown", ip, "mcp_csrf_denied", "mcp", "/mcp", "denied", `{}`)
			http.Error(w, `{"error":"cross-site request blocked"}`, http.StatusForbidden)
			return
		}
		if !isLoopbackHostHeader(r.Host) {
			s.audit.Record("unknown", ip, "mcp_host_denied", "mcp", "/mcp", "denied", `{}`)
			http.Error(w, `{"error":"non-loopback Host header rejected"}`, http.StatusForbidden)
			return
		}
		ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
		if !strings.HasPrefix(ct, "application/json") {
			http.Error(w, `{"error":"Content-Type must be application/json"}`, http.StatusUnsupportedMediaType)
			return
		}
		if authToken != "" {
			auth := r.Header.Get("Authorization")
			got := strings.TrimPrefix(auth, "Bearer ")
			if !strings.HasPrefix(auth, "Bearer ") || subtle.ConstantTimeCompare([]byte(got), []byte(authToken)) != 1 {
				s.audit.Record("unknown", ip, "mcp_auth_failed", "mcp", "/mcp", "denied", `{}`)
				http.Error(w, `{"error":"authentication required"}`, http.StatusUnauthorized)
				return
			}
		}

		r.Body = http.MaxBytesReader(w, r.Body, 256*1024)
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		var req rpcRequest
		if err := dec.Decode(&req); err != nil {
			http.Error(w, `{"error":"invalid JSON-RPC"}`, http.StatusBadRequest)
			return
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			http.Error(w, `{"error":"invalid JSON-RPC: trailing data"}`, http.StatusBadRequest)
			return
		}
		resp := s.HandleRPC(r.Context(), "mcp-loopback", ip, req)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		setHeaders(w)
		if !isLoopbackHostHeader(r.Host) {
			http.Error(w, `{"error":"non-loopback Host header rejected"}`, http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","mode":"mcp-readonly"}`))
	})
	return mux
}
