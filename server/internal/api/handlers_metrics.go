package api

import (
	"fmt"
	"net/http"
	"strings"

	"db-vitals/server/internal/intelligence"
)

func promEscapeLabel(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	return r.Replace(s)
}

func (s *Server) registerMetricsRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		targets, err := s.store.ListTargets(ctx, "")
		if err != nil {
			writeErr(w, err)
			return
		}
		var b strings.Builder
		writeHelp := func(name, help string) {
			fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name)
		}

		writeHelp("db_vitals_up", "1 if latest snapshot is available for the target, 0 otherwise.")
		writeHelp("db_vitals_cpu_percent", "Database CPU utilization percentage.")
		writeHelp("db_vitals_memory_used_percent", "Database memory utilization percentage.")
		writeHelp("db_vitals_ple_seconds", "Page Life Expectancy in seconds (SQL Server).")
		writeHelp("db_vitals_buffer_hit_ratio", "Buffer cache hit ratio.")
		writeHelp("db_vitals_active_sessions", "Active user sessions.")
		writeHelp("db_vitals_blocked_sessions", "Currently blocked sessions.")
		writeHelp("db_vitals_max_block_seconds", "Longest current block wait in seconds.")
		writeHelp("db_vitals_io_read_stall_ms", "Average read I/O stall in milliseconds.")
		writeHelp("db_vitals_io_write_stall_ms", "Average write I/O stall in milliseconds.")
		writeHelp("db_vitals_batch_requests_per_sec", "Batch requests / queries per second.")
		writeHelp("db_vitals_tempdb_used_mb", "TempDB space used in MB.")
		writeHelp("db_vitals_memory_grants_pending", "Memory grants currently pending.")
		writeHelp("db_vitals_host_cpu_percent", "Opt-in host OS CPU utilization percentage.")
		writeHelp("db_vitals_active_alarms", "Active alarm count grouped by severity.")
		writeHelp("db_vitals_health_score", "Latest overall Health Check score (0-100).")
		writeHelp("db_vitals_collector_last_status", "Latest collector status (1=ok, 0=error/timeout, -1=skipped).")
		writeHelp("db_vitals_collector_last_duration_ms", "Latest collector execution duration in milliseconds.")

		severities := []string{"critical", "high", "medium", "low", "info"}
		for _, t := range targets {
			tid := promEscapeLabel(t.ID)
			eng := promEscapeLabel(t.Engine)
			plat := promEscapeLabel(t.Platform)
			snap, _ := s.store.LatestSnapshot(ctx, t.ID)
			up := 0
			if snap != nil {
				up = 1
			}
			fmt.Fprintf(&b, "db_vitals_up{target_id=\"%s\",engine=\"%s\",platform=\"%s\"} %d\n", tid, eng, plat, up)
			if snap != nil {
				fmt.Fprintf(&b, "db_vitals_cpu_percent{target_id=\"%s\",engine=\"%s\"} %.4f\n", tid, eng, snap.CPUPct)
				fmt.Fprintf(&b, "db_vitals_memory_used_percent{target_id=\"%s\",engine=\"%s\"} %.4f\n", tid, eng, snap.MemUsedPct)
				if snap.PLESec != nil {
					fmt.Fprintf(&b, "db_vitals_ple_seconds{target_id=\"%s\",engine=\"%s\"} %.4f\n", tid, eng, *snap.PLESec)
				}
				if snap.BufferHitRatio != nil {
					fmt.Fprintf(&b, "db_vitals_buffer_hit_ratio{target_id=\"%s\",engine=\"%s\"} %.6f\n", tid, eng, *snap.BufferHitRatio)
				}
				fmt.Fprintf(&b, "db_vitals_active_sessions{target_id=\"%s\",engine=\"%s\"} %d\n", tid, eng, snap.ActiveSessions)
				fmt.Fprintf(&b, "db_vitals_blocked_sessions{target_id=\"%s\",engine=\"%s\"} %d\n", tid, eng, snap.BlockedCount)
				fmt.Fprintf(&b, "db_vitals_max_block_seconds{target_id=\"%s\",engine=\"%s\"} %.4f\n", tid, eng, snap.MaxBlockSec)
				fmt.Fprintf(&b, "db_vitals_io_read_stall_ms{target_id=\"%s\",engine=\"%s\"} %.4f\n", tid, eng, snap.IOReadStallMs)
				fmt.Fprintf(&b, "db_vitals_io_write_stall_ms{target_id=\"%s\",engine=\"%s\"} %.4f\n", tid, eng, snap.IOWriteStallMs)
				fmt.Fprintf(&b, "db_vitals_batch_requests_per_sec{target_id=\"%s\",engine=\"%s\"} %.4f\n", tid, eng, snap.BatchReqSec)
				if snap.TempDBUsedMB != nil {
					fmt.Fprintf(&b, "db_vitals_tempdb_used_mb{target_id=\"%s\",engine=\"%s\"} %.4f\n", tid, eng, *snap.TempDBUsedMB)
				}
				fmt.Fprintf(&b, "db_vitals_memory_grants_pending{target_id=\"%s\",engine=\"%s\"} %d\n", tid, eng, snap.MemoryGrantsPending)
				if snap.HostCPUPct != nil {
					fmt.Fprintf(&b, "db_vitals_host_cpu_percent{target_id=\"%s\",engine=\"%s\"} %.4f\n", tid, eng, *snap.HostCPUPct)
				}
			}

			counts := make(map[string]int, len(severities))
			if alarms, err := s.store.ListAlarms(ctx, t.ID, "active", "", 0, 0, 500); err == nil {
				for _, a := range alarms {
					counts[strings.ToLower(a.Severity)]++
				}
			}
			for _, sev := range severities {
				fmt.Fprintf(&b, "db_vitals_active_alarms{target_id=\"%s\",severity=\"%s\"} %d\n", tid, sev, counts[sev])
			}

			if checks, err := s.store.ListLatestHealthChecks(ctx, t.ID, "", ""); err == nil && len(checks) > 0 {
				score := intelligence.ScoreFindings(checks, checks[0].TsMs)
				fmt.Fprintf(&b, "db_vitals_health_score{target_id=\"%s\"} %.2f\n", tid, score.OverallScore)
			}

			if runs, err := s.store.ListCollectorRuns(ctx, t.ID, "", 100); err == nil {
				seen := make(map[string]bool)
				for _, run := range runs {
					if seen[run.CollectorName] {
						continue
					}
					seen[run.CollectorName] = true
					st := 0
					switch run.Status {
					case "ok":
						st = 1
					case "skipped":
						st = -1
					}
					cname := promEscapeLabel(run.CollectorName)
					fmt.Fprintf(&b, "db_vitals_collector_last_status{target_id=\"%s\",collector=\"%s\"} %d\n", tid, cname, st)
					fmt.Fprintf(&b, "db_vitals_collector_last_duration_ms{target_id=\"%s\",collector=\"%s\"} %d\n", tid, cname, run.DurationMs)
				}
			}
		}

		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(b.String()))
	})
}
