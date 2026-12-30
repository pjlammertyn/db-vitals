package intelligence

import (
	"context"
	"encoding/json"
	"math"
	"sort"
	"time"

	"db-vitals/server/internal/storage"
)

type FinOpsInsights struct {
	TargetID                 string                 `json:"target_id"`
	HasProfile               bool                   `json:"has_profile"`
	Profile                  *storage.FinOpsProfile `json:"profile,omitempty"`
	P95CPUPct                float64                `json:"p95_cpu_pct"`
	P95MemPct                float64                `json:"p95_mem_pct"`
	RightSizingStatus        string                 `json:"right_sizing_status"`
	EstMonthlySavingsUSD     float64                `json:"est_monthly_savings_usd"`
	UnusedIndexWasteGB       float64                `json:"unused_index_waste_gb"`
	UnusedIndexWasteUSD      float64                `json:"unused_index_waste_usd"`
	TopQueryCostAttributions []QueryCostRow         `json:"top_query_cost_attributions"`
}

type QueryCostRow struct {
	SQLHash       string  `json:"sql_hash"`
	DatabaseName  string  `json:"database_name"`
	CPUSharePct   float64 `json:"cpu_share_pct"`
	EstMonthlyUSD float64 `json:"est_monthly_usd"`
}

// AnalyzeFinOps calculates right-sizing, query compute cost attribution, and unused index storage waste.
func AnalyzeFinOps(ctx context.Context, store *storage.Store, targetID string, fromMs, toMs int64) (FinOpsInsights, error) {
	if toMs <= 0 {
		toMs = time.Now().UnixMilli()
	}
	if fromMs <= 0 {
		fromMs = toMs - 30*24*3600*1000
	}
	out := FinOpsInsights{TargetID: targetID, RightSizingStatus: "insufficient_data"}

	profile, err := store.GetFinOpsProfile(ctx, targetID)
	if err != nil {
		return out, err
	}
	if profile != nil {
		out.HasProfile = true
		out.Profile = profile
	}

	// 30-day p95 CPU & Memory from 1h rollups.
	snaps, _, err := store.QuerySnapshotHistory(ctx, targetID, fromMs, toMs, "1h")
	if err == nil && len(snaps) > 0 {
		cpus := make([]float64, 0, len(snaps))
		mems := make([]float64, 0, len(snaps))
		for _, s := range snaps {
			cpus = append(cpus, s.CPUPct)
			mems = append(mems, s.MemUsedPct)
		}
		out.P95CPUPct = percentile(cpus, 0.95)
		out.P95MemPct = percentile(mems, 0.95)
		switch {
		case out.P95CPUPct < 25 && out.P95MemPct < 45:
			out.RightSizingStatus = "over_provisioned"
			if profile != nil {
				out.EstMonthlySavingsUSD = math.Round(profile.MonthlyComputeUSD*0.35*100) / 100
			}
		case out.P95CPUPct > 85 || out.P95MemPct > 90:
			out.RightSizingStatus = "under_provisioned"
		default:
			out.RightSizingStatus = "right_sized"
		}
	}

	// Query cost attribution.
	if profile != nil && profile.MonthlyComputeUSD > 0 {
		qs, _ := storage.ReadStreamRange(store.Parquet, targetID, "query_stats", fromMs, toMs, func(r storage.QueryStatRow) int64 { return r.TsMs })
		byHash := make(map[string]*QueryCostRow)
		totalWeight := 0.0
		for _, q := range qs {
			w := q.TotalCPUMs
			if w <= 0 {
				w = q.TotalDurationMs
			}
			if w <= 0 {
				continue
			}
			totalWeight += w
			row, ok := byHash[q.SQLHash]
			if !ok {
				row = &QueryCostRow{SQLHash: q.SQLHash, DatabaseName: q.DatabaseName}
				byHash[q.SQLHash] = row
			}
			row.CPUSharePct += w
		}
		if totalWeight > 0 {
			for _, row := range byHash {
				share := row.CPUSharePct / totalWeight
				row.CPUSharePct = math.Round(share*10000) / 100
				row.EstMonthlyUSD = math.Round(profile.MonthlyComputeUSD*share*100) / 100
				out.TopQueryCostAttributions = append(out.TopQueryCostAttributions, *row)
			}
			sort.Slice(out.TopQueryCostAttributions, func(i, j int) bool {
				return out.TopQueryCostAttributions[i].EstMonthlyUSD > out.TopQueryCostAttributions[j].EstMonthlyUSD
			})
			if len(out.TopQueryCostAttributions) > 10 {
				out.TopQueryCostAttributions = out.TopQueryCostAttributions[:10]
			}
		}
	}

	// Unused index storage waste.
	if raw, _, err := store.GetIndexCache(ctx, targetID, "unused"); err == nil && raw != "" {
		var items []struct {
			SizeMB float64 `json:"size_mb"`
		}
		if json.Unmarshal([]byte(raw), &items) == nil {
			mb := 0.0
			for _, it := range items {
				mb += it.SizeMB
			}
			out.UnusedIndexWasteGB = math.Round((mb/1024.0)*100) / 100
			if profile != nil && profile.StorageGB > 0 {
				unitUSD := profile.MonthlyStorageUSD / profile.StorageGB
				out.UnusedIndexWasteUSD = math.Round(out.UnusedIndexWasteGB*unitUSD*100) / 100
			}
		}
	}
	return out, nil
}

func percentile(vals []float64, p float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	sort.Float64s(vals)
	idx := int(math.Ceil(p*float64(len(vals)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(vals) {
		idx = len(vals) - 1
	}
	return vals[idx]
}
