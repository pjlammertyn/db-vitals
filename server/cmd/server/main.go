package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"db-vitals/server/internal/alerting"
	"db-vitals/server/internal/api"
	"db-vitals/server/internal/collectors"
	"db-vitals/server/internal/config"
	"db-vitals/server/internal/mcp"
	"db-vitals/server/internal/security"
	"db-vitals/server/internal/sse"
	"db-vitals/server/internal/storage"
)

type eventBridge struct {
	ctx    context.Context
	hub    *sse.Hub
	alerts *alerting.Engine
}

func (b eventBridge) OnSnapshot(snap storage.Snapshot) {
	b.hub.Publish(snap.TargetID, sse.Event{
		Type: "snapshot",
		ID:   snap.TsMs,
		Data: snap,
	})
	b.alerts.EvaluateSnapshot(b.ctx, snap)
	if snap.BlockedCount > 0 {
		b.hub.Publish(snap.TargetID, sse.Event{
			Type: "blocking",
			ID:   snap.TsMs,
			Data: map[string]any{
				"targetId":    snap.TargetID,
				"tsMs":        snap.TsMs,
				"victims":     snap.BlockedCount,
				"maxBlockSec": snap.MaxBlockSec,
			},
		})
	}
}

func (b eventBridge) OnCollectorStatus(targetID, collector, status, reason string) {
	b.hub.Publish(targetID, sse.Event{
		Type: "collector_status",
		Data: map[string]any{
			"targetId":  targetID,
			"collector": collector,
			"status":    status,
			"reason":    reason,
		},
	})
}

func main() {
	cfg, err := config.Parse(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "db-vitals-server startup failed: %v\n", err)
		os.Exit(1)
	}

	level := slog.LevelInfo
	switch cfg.LogLevel {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	baseHandler := slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level})
	logger := slog.New(security.NewRedactingHandler(baseHandler))
	slog.SetDefault(logger)

	cipher, err := security.NewCipher(cfg.DataKey)
	if err != nil {
		logger.Error("failed to initialize encryption cipher", slog.String("error", err.Error()))
		os.Exit(1)
	}

	store, err := storage.Open(cfg.DataDir, cipher)
	if err != nil {
		logger.Error("failed to open storage", slog.String("error", err.Error()))
		os.Exit(1)
	}
	defer func() { _ = store.Close() }()

	audit, err := storage.NewAuditLogger(store, cfg.AuditLog)
	if err != nil {
		logger.Error("failed to open audit log", slog.String("error", err.Error()))
		os.Exit(1)
	}
	defer func() { _ = audit.Close() }()

	if cfg.AuthTokenFromFlag {
		logger.Warn("SECURITY WARNING: --auth-token passed via CLI flag exposes token in process arguments; prefer DB_VITALS_AUTH_TOKEN or DB_VITALS_AUTH_TOKEN_FILE")
	}

	if cfg.UnsafeAllowRawLiterals {
		logger.Warn("SECURITY WARNING: --unsafe-allow-raw-literals enabled; SQL literal redaction is OFF")
		audit.Record("system", "local", "unsafe_raw_literals_enabled", "server", "config", "ok", `{"redaction_enabled":false}`)
	}

	audit.Record("system", "local", "server_started", "server", config.Version, "ok",
		fmt.Sprintf(`{"allow_remote":%t,"tls":%t,"auth_mode":%q,"redaction":%t,"encryption_at_rest":%t,"mcp_enabled":%t,"mcp_stdio":%t}`,
			cfg.AllowRemote, cfg.TLSCert != "", cfg.AuthMode, cfg.RedactLiterals, cipher.Enabled(), cfg.MCPEnabled, cfg.MCPStdio))

	// Apply optional bootstrap config (idempotent).
	if cfg.BootstrapConfig != nil {
		applyBootstrap(context.Background(), store, cfg.BootstrapConfig, logger)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Dedicated stdio MCP mode.
	if cfg.MCPStdio {
		mcpSrv := mcp.NewServer(store, audit, cfg.RedactLiterals)
		if err := mcpSrv.ServeStdio(ctx, os.Stdin, os.Stdout); err != nil && !errors.Is(err, context.Canceled) {
			logger.Error("mcp stdio server exited with error", slog.String("error", err.Error()))
			os.Exit(1)
		}
		return
	}

	hub := sse.NewHub(cfg.MaxSSEClients)
	notifier := alerting.NewNotifier(store, cfg.WebhookAllowlist, logger)
	notifier.Start(ctx)

	alerts := alerting.NewEngine(store, notifier, func(a storage.Alarm) {
		hub.Publish(a.TargetID, sse.Event{Type: "alarm", ID: a.LastSeenMs, Data: a})
	})

	bridge := eventBridge{ctx: ctx, hub: hub, alerts: alerts}
	collectorEngine := collectors.NewEngine(store, bridge, cfg.RedactLiterals, logger)
	collectorEngine.SetHostAllowlist(cfg.WebhookAllowlist)
	if err := collectorEngine.Start(ctx); err != nil {
		logger.Error("failed to start collector engine", slog.String("error", err.Error()))
		os.Exit(1)
	}
	defer collectorEngine.Stop()

	compactor := storage.NewCompactor(store, cfg.RetentionDays, logger)
	go compactor.Run(ctx)

	apiSrv := api.NewServer(cfg, store, audit, collectorEngine, hub, notifier)
	httpSrv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           apiSrv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	if cfg.TLSCert != "" && cfg.TLSKey != "" {
		tlsCfg, err := security.BuildTLSConfig(cfg.TLSCert, cfg.TLSKey, cfg.MTLSCA)
		if err != nil {
			logger.Error("failed to build TLS config", slog.String("error", err.Error()))
			os.Exit(1)
		}
		httpSrv.TLSConfig = tlsCfg
	}

	var mcpHTTPSrv *http.Server
	if cfg.MCPEnabled {
		mcpSrv := mcp.NewServer(store, audit, cfg.RedactLiterals)
		mcpHTTPSrv = &http.Server{
			Addr:              cfg.MCPAddr,
			Handler:           mcpSrv.HTTPHandlerWithAuth(cfg.AuthToken),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		go func() {
			logger.Info("db-vitals MCP server listening (loopback read-only)", slog.String("addr", cfg.MCPAddr))
			if err := mcpHTTPSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("MCP HTTP server failed", slog.String("error", err.Error()))
			}
		}()
	}

	go func() {
		logger.Info("db-vitals server listening",
			slog.String("addr", cfg.Addr),
			slog.String("auth_mode", cfg.AuthMode),
			slog.Bool("redaction_enabled", cfg.RedactLiterals))
		var err error
		if httpSrv.TLSConfig != nil {
			err = httpSrv.ListenAndServeTLS("", "")
		} else {
			err = httpSrv.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("HTTP server failed", slog.String("error", err.Error()))
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if mcpHTTPSrv != nil {
		_ = mcpHTTPSrv.Shutdown(shutdownCtx)
	}
	_ = httpSrv.Shutdown(shutdownCtx)
	logger.Info("db-vitals server stopped cleanly")
}

func applyBootstrap(ctx context.Context, store *storage.Store, bc *config.BootstrapConfig, logger *slog.Logger) {
	for _, g := range bc.Groups {
		if _, err := store.CreateGroup(ctx, storage.TargetGroup{ID: g.ID, Name: g.Name, Description: g.Description}); err != nil {
			logger.Debug("bootstrap group skipped", slog.String("id", g.ID), slog.String("reason", err.Error()))
		}
	}
	for _, t := range bc.Targets {
		enabled := true
		if t.Enabled != nil {
			enabled = *t.Enabled
		}
		if _, err := store.CreateTarget(ctx, storage.Target{
			ID: t.ID, GroupID: t.GroupID, Name: t.Name, Engine: t.Engine, Platform: t.Platform,
			DSNEnvVar: t.DSNEnvVar, TLSMode: t.TLSMode, HostTelemetryKind: t.HostTelemetryKind,
			HostEndpoint: t.HostEndpoint, HostCredEnvVar: t.HostCredEnvVar,
			HostKeyFingerprint: t.HostKeyFingerprint, PollIntervalS: t.PollIntervalS, Enabled: enabled,
		}); err != nil {
			logger.Debug("bootstrap target skipped", slog.String("id", t.ID), slog.String("reason", err.Error()))
		}
	}
	for _, s := range bc.Schedules {
		enabled := true
		if s.Enabled != nil {
			enabled = *s.Enabled
		}
		_ = store.UpsertSchedules(ctx, s.TargetID, []storage.CollectorSchedule{{
			TargetID: s.TargetID, CollectorName: s.CollectorName, Enabled: enabled,
			IntervalS: s.IntervalS, RunAtHHMM: s.RunAtHHMM, SpreadMaxM: s.SpreadMaxM, TimeoutMs: s.TimeoutMs,
		}})
	}
}
