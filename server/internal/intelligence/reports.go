package intelligence

import (
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"html/template"
	"time"

	"db-vitals/server/internal/security"
	"db-vitals/server/internal/storage"
)

type ReportData struct {
	ReportType  string         `json:"report_type"`
	TargetID    string         `json:"target_id"`
	TargetName  string         `json:"target_name"`
	FromMs      int64          `json:"from_ms"`
	ToMs        int64          `json:"to_ms"`
	GeneratedAt string         `json:"generated_at"`
	Summary     map[string]any `json:"summary"`
	Rows        []ReportRow    `json:"rows"`
}

type ReportRow struct {
	Metric string `json:"metric"`
	Value  string `json:"value"`
	Detail string `json:"detail"`
}

var validReportTypes = map[string]bool{
	"executive_summary": true,
	"capacity":          true,
	"top_workload":      true,
	"availability":      true,
	"health_audit":      true,
}

// ValidateReportType ensures reportType matches an explicit allowlist before filename/export use.
func ValidateReportType(reportType string) error {
	if !validReportTypes[reportType] {
		return fmt.Errorf("%w: invalid report_type %q", storage.ErrValidation, reportType)
	}
	return nil
}

// GenerateReport builds capacity, executive_summary, top_workload, availability, or health_audit reports.
func GenerateReport(ctx context.Context, store *storage.Store, target storage.Target, reportType string, fromMs, toMs int64) (ReportData, error) {
	if err := ValidateReportType(reportType); err != nil {
		return ReportData{}, err
	}
	if toMs <= 0 {
		toMs = time.Now().UnixMilli()
	}
	if fromMs <= 0 {
		fromMs = toMs - 7*24*3600*1000
	}
	rd := ReportData{
		ReportType:  reportType,
		TargetID:    target.ID,
		TargetName:  target.Name,
		FromMs:      fromMs,
		ToMs:        toMs,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Summary:     map[string]any{"engine": target.Engine, "platform": target.Platform},
	}

	switch reportType {
	case "capacity":
		spaces, _ := storage.ReadStreamRange(store.Parquet, target.ID, "database_space", fromMs, toMs, func(r storage.DatabaseSpaceRow) int64 { return r.TsMs })
		rd.Summary["samples"] = len(spaces)
		for _, sp := range spaces {
			rd.Rows = append(rd.Rows, ReportRow{
				Metric: sp.DatabaseName,
				Value:  fmt.Sprintf("%.1f MB data / %.1f MB log", sp.DataSizeMB, sp.LogSizeMB),
				Detail: fmt.Sprintf("VLF=%d state=%s", sp.VLFCount, sp.StateDesc),
			})
		}
	case "top_workload":
		qs, _ := storage.ReadStreamRange(store.Parquet, target.ID, "query_stats", fromMs, toMs, func(r storage.QueryStatRow) int64 { return r.TsMs })
		rd.Summary["queries_sampled"] = len(qs)
		for _, q := range qs {
			rd.Rows = append(rd.Rows, ReportRow{
				Metric: q.SQLHash,
				Value:  fmt.Sprintf("%.1f ms total", q.TotalDurationMs),
				Detail: fmt.Sprintf("db=%s execs=%d reads=%d", q.DatabaseName, q.ExecCountDelta, q.TotalLogicalReads),
			})
		}
	case "availability":
		events, _ := store.ListDiagnosticEvents(ctx, target.ID, "", "critical", fromMs, toMs, 200)
		rd.Summary["critical_events"] = len(events)
		for _, ev := range events {
			rd.Rows = append(rd.Rows, ReportRow{
				Metric: ev.EventType,
				Value:  ev.Severity,
				Detail: ev.Summary,
			})
		}
	case "health_audit":
		checks, _ := store.ListLatestHealthChecks(ctx, target.ID, "", "")
		score := ScoreFindings(checks, toMs)
		rd.Summary["overall_score"] = score.OverallScore
		for _, c := range checks {
			rd.Rows = append(rd.Rows, ReportRow{Metric: c.RuleID, Value: c.Severity, Detail: c.Title})
		}
	default: // executive_summary
		alarms, _ := store.ListAlarms(ctx, target.ID, "", "", fromMs, toMs, 500)
		checks, _ := store.ListLatestHealthChecks(ctx, target.ID, "", "")
		score := ScoreFindings(checks, toMs)
		rd.Summary["alarm_count"] = len(alarms)
		rd.Summary["health_score"] = score.OverallScore
		rd.Rows = append(rd.Rows,
			ReportRow{Metric: "Alarms in Window", Value: fmt.Sprintf("%d", len(alarms)), Detail: "Total alarms observed"},
			ReportRow{Metric: "Health Check Score", Value: fmt.Sprintf("%.1f / 100", score.OverallScore), Detail: fmt.Sprintf("%d active findings", len(checks))},
		)
	}
	return rd, nil
}

// RenderReportCSV renders ReportData with formula-injection neutralization.
func RenderReportCSV(rd ReportData) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write([]string{"report_type", "target_id", "metric", "value", "detail"}); err != nil {
		return nil, err
	}
	for _, row := range rd.Rows {
		if err := w.Write([]string{
			security.SanitizeCSVCell(rd.ReportType),
			security.SanitizeCSVCell(rd.TargetID),
			security.SanitizeCSVCell(row.Metric),
			security.SanitizeCSVCell(row.Value),
			security.SanitizeCSVCell(row.Detail),
		}); err != nil {
			return nil, err
		}
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}

var printReportTmpl = template.Must(template.New("report").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>db-vitals Report: {{.ReportType}} — {{.TargetName}}</title>
<style>
body { font-family: system-ui, sans-serif; margin: 2rem; color: #111; }
h1 { margin-bottom: .25rem; }
.meta { color: #555; font-size: .9rem; margin-bottom: 1.5rem; }
table { width: 100%; border-collapse: collapse; }
th, td { border: 1px solid #ccc; padding: .5rem; text-align: left; }
th { background: #f4f4f5; }
@media print { body { margin: .5in; } }
</style>
</head>
<body>
<h1>db-vitals — {{.ReportType}}</h1>
<div class="meta">Target: {{.TargetName}} ({{.TargetID}}) · Generated: {{.GeneratedAt}}</div>
<table>
<thead><tr><th>Metric</th><th>Value</th><th>Detail</th></tr></thead>
<tbody>
{{range .Rows}}<tr><td>{{.Metric}}</td><td>{{.Value}}</td><td>{{.Detail}}</td></tr>{{else}}<tr><td colspan="3">No data in selected window.</td></tr>{{end}}
</tbody>
</table>
</body>
</html>`))

// RenderReportHTML renders a safe auto-escaped print-ready HTML report.
func RenderReportHTML(rd ReportData) ([]byte, error) {
	var buf bytes.Buffer
	if err := printReportTmpl.Execute(&buf, rd); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
