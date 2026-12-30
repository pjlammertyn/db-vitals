package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"
)

// Snapshots

func (s *Store) InsertSnapshot(ctx context.Context, snap Snapshot) (int64, error) {
	if snap.TsMs == 0 {
		snap.TsMs = time.Now().UnixMilli()
	}
	snap.PayloadJSON = truncateString(snap.PayloadJSON, MaxSnapshotPayloadBytes)
	if snap.PayloadJSON == "" {
		snap.PayloadJSON = "{}"
	}
	res, err := s.DB.ExecContext(ctx, `
		INSERT INTO snapshots (target_id, ts_ms, cpu_pct, host_cpu_pct, mem_used_pct, ple_sec, buffer_hit_ratio,
			active_sessions, blocked_count, max_block_sec, io_read_stall_ms, io_write_stall_ms,
			batch_req_sec, tempdb_used_mb, memory_grants_pending, payload_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, snap.TargetID, snap.TsMs, snap.CPUPct, snap.HostCPUPct, snap.MemUsedPct, snap.PLESec, snap.BufferHitRatio,
		snap.ActiveSessions, snap.BlockedCount, snap.MaxBlockSec, snap.IOReadStallMs, snap.IOWriteStallMs,
		snap.BatchReqSec, snap.TempDBUsedMB, snap.MemoryGrantsPending, snap.PayloadJSON)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) LatestSnapshot(ctx context.Context, targetID string) (*Snapshot, error) {
	var snap Snapshot
	var hostCPU, ple, bhr, tempdb sql.NullFloat64
	err := s.DB.QueryRowContext(ctx, `
		SELECT id, target_id, ts_ms, cpu_pct, host_cpu_pct, mem_used_pct, ple_sec, buffer_hit_ratio,
			active_sessions, blocked_count, max_block_sec, io_read_stall_ms, io_write_stall_ms,
			batch_req_sec, tempdb_used_mb, memory_grants_pending, payload_json
		FROM snapshots WHERE target_id = ? ORDER BY ts_ms DESC LIMIT 1
	`, targetID).Scan(&snap.ID, &snap.TargetID, &snap.TsMs, &snap.CPUPct, &hostCPU, &snap.MemUsedPct,
		&ple, &bhr, &snap.ActiveSessions, &snap.BlockedCount, &snap.MaxBlockSec, &snap.IOReadStallMs,
		&snap.IOWriteStallMs, &snap.BatchReqSec, &tempdb, &snap.MemoryGrantsPending, &snap.PayloadJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	applyNullFloats(&snap, hostCPU, ple, bhr, tempdb)
	return &snap, nil
}

func applyNullFloats(snap *Snapshot, hostCPU, ple, bhr, tempdb sql.NullFloat64) {
	if hostCPU.Valid {
		v := hostCPU.Float64
		snap.HostCPUPct = &v
	}
	if ple.Valid {
		v := ple.Float64
		snap.PLESec = &v
	}
	if bhr.Valid {
		v := bhr.Float64
		snap.BufferHitRatio = &v
	}
	if tempdb.Valid {
		v := tempdb.Float64
		snap.TempDBUsedMB = &v
	}
}

func (s *Store) QueryHotSnapshots(ctx context.Context, targetID string, fromMs, toMs int64) ([]Snapshot, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT id, target_id, ts_ms, cpu_pct, host_cpu_pct, mem_used_pct, ple_sec, buffer_hit_ratio,
			active_sessions, blocked_count, max_block_sec, io_read_stall_ms, io_write_stall_ms,
			batch_req_sec, tempdb_used_mb, memory_grants_pending, payload_json
		FROM snapshots WHERE target_id = ? AND ts_ms >= ? AND ts_ms <= ? ORDER BY ts_ms ASC
	`, targetID, fromMs, toMs)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]Snapshot, 0)
	for rows.Next() {
		var snap Snapshot
		var hostCPU, ple, bhr, tempdb sql.NullFloat64
		if err := rows.Scan(&snap.ID, &snap.TargetID, &snap.TsMs, &snap.CPUPct, &hostCPU, &snap.MemUsedPct,
			&ple, &bhr, &snap.ActiveSessions, &snap.BlockedCount, &snap.MaxBlockSec, &snap.IOReadStallMs,
			&snap.IOWriteStallMs, &snap.BatchReqSec, &tempdb, &snap.MemoryGrantsPending, &snap.PayloadJSON); err != nil {
			return nil, err
		}
		applyNullFloats(&snap, hostCPU, ple, bhr, tempdb)
		out = append(out, snap)
	}
	return out, rows.Err()
}

// QuerySnapshotHistory merges hot SQLite snapshots and cold Parquet (or rollups).
// resolution=raw is capped at 6 hours per docs/storage.md §3.
func (s *Store) QuerySnapshotHistory(ctx context.Context, targetID string, fromMs, toMs int64, resolution string) ([]ParquetSnapshot, string, error) {
	if toMs <= 0 {
		toMs = time.Now().UnixMilli()
	}
	if fromMs <= 0 {
		fromMs = toMs - HotSnapshotWindowMs
	}
	window := toMs - fromMs
	if resolution == "" || resolution == "auto" {
		switch {
		case window <= 6*3600*1000:
			resolution = "raw"
		case window <= 7*24*3600*1000:
			resolution = "5m"
		default:
			resolution = "1h"
		}
	}
	if resolution == "raw" && window > MaxRawHistoryWindowMs {
		return nil, resolution, errors.New("resolution=raw is capped at 6 hours; use resolution=5m, 1h, or auto")
	}

	var out []ParquetSnapshot
	if resolution == "5m" || resolution == "1h" {
		rolled, err := ReadRollupRange(s.Parquet, targetID, "snapshots", resolution, fromMs, toMs, func(r ParquetSnapshot) int64 { return r.TsMs })
		if err != nil {
			return nil, resolution, err
		}
		out = append(out, rolled...)
	} else {
		cold, err := ReadStreamRange(s.Parquet, targetID, "snapshots", fromMs, toMs, func(r ParquetSnapshot) int64 { return r.TsMs })
		if err != nil {
			return nil, resolution, err
		}
		out = append(out, cold...)
	}

	// Merge hot SQLite rows (may overlap compaction boundary; dedupe by TsMs).
	hot, err := s.QueryHotSnapshots(ctx, targetID, fromMs, toMs)
	if err != nil {
		return nil, resolution, err
	}
	seen := make(map[int64]bool, len(out))
	for _, r := range out {
		seen[r.TsMs] = true
	}
	for _, h := range hot {
		if seen[h.TsMs] {
			continue
		}
		out = append(out, snapshotToParquet(h))
		seen[h.TsMs] = true
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TsMs < out[j].TsMs })
	return out, resolution, nil
}

func snapshotToParquet(h Snapshot) ParquetSnapshot {
	ps := ParquetSnapshot{
		TargetID:            h.TargetID,
		TsMs:                h.TsMs,
		CPUPct:              h.CPUPct,
		MemUsedPct:          h.MemUsedPct,
		ActiveSessions:      int32(h.ActiveSessions), // #nosec G115 -- session counts fit int32
		BlockedCount:        int32(h.BlockedCount),   // #nosec G115
		MaxBlockSec:         h.MaxBlockSec,
		IOReadStallMs:       h.IOReadStallMs,
		IOWriteStallMs:      h.IOWriteStallMs,
		BatchReqSec:         h.BatchReqSec,
		MemoryGrantsPending: int32(h.MemoryGrantsPending), // #nosec G115
		PayloadJSON:         h.PayloadJSON,
	}
	if h.HostCPUPct != nil {
		ps.HostCPUPct = *h.HostCPUPct
	}
	if h.PLESec != nil {
		ps.PLESec = *h.PLESec
	}
	if h.BufferHitRatio != nil {
		ps.BufferHitRatio = *h.BufferHitRatio
	}
	if h.TempDBUsedMB != nil {
		ps.TempDBUsedMB = *h.TempDBUsedMB
	}
	return ps
}

// SQL Dictionary (optional AES-256-GCM encrypted)

func (s *Store) UpsertSQLText(ctx context.Context, targetID, sqlHash, sqlText, dbName string) error {
	now := time.Now().UnixMilli()
	sqlText = truncateString(sqlText, MaxSQLTextBytes)
	enc, err := s.Cipher.Encrypt(fmt.Sprintf("%s|sql_dictionary|%s", targetID, sqlHash), sqlText)
	if err != nil {
		return err
	}
	_, err = s.DB.ExecContext(ctx, `
		INSERT INTO sql_dictionary (target_id, sql_hash, sql_text, database_name, first_seen_ms, last_seen_ms)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(target_id, sql_hash) DO UPDATE SET last_seen_ms = excluded.last_seen_ms,
			sql_text = excluded.sql_text,
			database_name = CASE WHEN excluded.database_name <> '' THEN excluded.database_name ELSE sql_dictionary.database_name END
	`, targetID, sqlHash, enc, dbName, now, now)
	return err
}

func (s *Store) GetSQLText(ctx context.Context, targetID, sqlHash string) (*SQLEntry, error) {
	var e SQLEntry
	err := s.DB.QueryRowContext(ctx, `
		SELECT target_id, sql_hash, sql_text, database_name, first_seen_ms, last_seen_ms
		FROM sql_dictionary WHERE target_id = ? AND sql_hash = ?
	`, targetID, sqlHash).Scan(&e.TargetID, &e.SQLHash, &e.SQLText, &e.DatabaseName, &e.FirstSeenMs, &e.LastSeenMs)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	plain, err := s.Cipher.Decrypt(fmt.Sprintf("%s|sql_dictionary|%s", targetID, sqlHash), e.SQLText)
	if err != nil {
		return nil, err
	}
	e.SQLText = plain
	return &e, nil
}

// Query Plans (optional AES-256-GCM encrypted)

func (s *Store) InsertQueryPlan(ctx context.Context, p QueryPlan) (int64, error) {
	if p.CapturedAtMs == 0 {
		p.CapturedAtMs = time.Now().UnixMilli()
	}
	p.PlanPayload = truncateString(p.PlanPayload, MaxPlanPayloadBytes)
	if p.CompiledParamsJSON == "" {
		p.CompiledParamsJSON = "[]"
	}
	res, err := s.DB.ExecContext(ctx, `
		INSERT INTO query_plans (target_id, sql_hash, plan_hash, captured_at_ms, plan_kind, plan_format, compiled_params_json, plan_payload)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, p.TargetID, p.SQLHash, p.PlanHash, p.CapturedAtMs, p.PlanKind, p.PlanFormat, p.CompiledParamsJSON, p.PlanPayload)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	if s.Cipher.Enabled() {
		aad := fmt.Sprintf("%s|query_plans|%d", p.TargetID, id)
		encParams, err := s.Cipher.Encrypt(aad+":params", p.CompiledParamsJSON)
		if err != nil {
			return 0, err
		}
		encPlan, err := s.Cipher.Encrypt(aad+":payload", p.PlanPayload)
		if err != nil {
			return 0, err
		}
		_, err = s.DB.ExecContext(ctx, `UPDATE query_plans SET compiled_params_json=?, plan_payload=? WHERE id=?`, encParams, encPlan, id)
		if err != nil {
			return 0, err
		}
	}
	return id, nil
}

func (s *Store) ListQueryPlans(ctx context.Context, targetID, sqlHash string) ([]QueryPlan, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT id, target_id, sql_hash, plan_hash, captured_at_ms, plan_kind, plan_format, compiled_params_json
		FROM query_plans WHERE target_id = ? AND sql_hash = ? ORDER BY captured_at_ms DESC
	`, targetID, sqlHash)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]QueryPlan, 0)
	for rows.Next() {
		var p QueryPlan
		if err := rows.Scan(&p.ID, &p.TargetID, &p.SQLHash, &p.PlanHash, &p.CapturedAtMs, &p.PlanKind, &p.PlanFormat, &p.CompiledParamsJSON); err != nil {
			return nil, err
		}
		aad := fmt.Sprintf("%s|query_plans|%d:params", p.TargetID, p.ID)
		if plain, err := s.Cipher.Decrypt(aad, p.CompiledParamsJSON); err == nil {
			p.CompiledParamsJSON = plain
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) GetQueryPlan(ctx context.Context, targetID string, planID int64) (QueryPlan, error) {
	var p QueryPlan
	err := s.DB.QueryRowContext(ctx, `
		SELECT id, target_id, sql_hash, plan_hash, captured_at_ms, plan_kind, plan_format, compiled_params_json, plan_payload
		FROM query_plans WHERE target_id = ? AND id = ?
	`, targetID, planID).Scan(&p.ID, &p.TargetID, &p.SQLHash, &p.PlanHash, &p.CapturedAtMs, &p.PlanKind, &p.PlanFormat, &p.CompiledParamsJSON, &p.PlanPayload)
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	if err != nil {
		return p, err
	}
	aad := fmt.Sprintf("%s|query_plans|%d", p.TargetID, p.ID)
	p.CompiledParamsJSON, err = s.Cipher.Decrypt(aad+":params", p.CompiledParamsJSON)
	if err != nil {
		return p, err
	}
	p.PlanPayload, err = s.Cipher.Decrypt(aad+":payload", p.PlanPayload)
	return p, err
}

// Diagnostic Events (optional AES-256-GCM encrypted detail_json)

func (s *Store) InsertDiagnosticEvent(ctx context.Context, e DiagnosticEvent) (int64, error) {
	if e.TsMs == 0 {
		e.TsMs = time.Now().UnixMilli()
	}
	e.DetailJSON = truncateString(e.DetailJSON, MaxEventDetailBytes)
	if e.DetailJSON == "" {
		e.DetailJSON = "{}"
	}
	res, err := s.DB.ExecContext(ctx, `
		INSERT INTO diagnostic_events (target_id, ts_ms, event_type, severity, fingerprint, summary, detail_json)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, e.TargetID, e.TsMs, e.EventType, e.Severity, e.Fingerprint, e.Summary, e.DetailJSON)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	if s.Cipher.Enabled() {
		aad := fmt.Sprintf("%s|diagnostic_events|%d", e.TargetID, id)
		enc, err := s.Cipher.Encrypt(aad, e.DetailJSON)
		if err != nil {
			return 0, err
		}
		_, err = s.DB.ExecContext(ctx, `UPDATE diagnostic_events SET detail_json=? WHERE id=?`, enc, id)
		if err != nil {
			return 0, err
		}
	}
	return id, nil
}

func (s *Store) ListDiagnosticEvents(ctx context.Context, targetID, eventType, severity string, fromMs, toMs int64, limit int) ([]DiagnosticEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	q := `SELECT id, target_id, ts_ms, event_type, severity, fingerprint, summary, detail_json FROM diagnostic_events WHERE target_id = ?`
	args := []any{targetID}
	if eventType != "" {
		q += ` AND event_type = ?`
		args = append(args, eventType)
	}
	if severity != "" {
		q += ` AND severity = ?`
		args = append(args, severity)
	}
	if fromMs > 0 {
		q += ` AND ts_ms >= ?`
		args = append(args, fromMs)
	}
	if toMs > 0 {
		q += ` AND ts_ms <= ?`
		args = append(args, toMs)
	}
	q += ` ORDER BY ts_ms DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]DiagnosticEvent, 0)
	for rows.Next() {
		var e DiagnosticEvent
		if err := rows.Scan(&e.ID, &e.TargetID, &e.TsMs, &e.EventType, &e.Severity, &e.Fingerprint, &e.Summary, &e.DetailJSON); err != nil {
			return nil, err
		}
		aad := fmt.Sprintf("%s|diagnostic_events|%d", e.TargetID, e.ID)
		if plain, err := s.Cipher.Decrypt(aad, e.DetailJSON); err == nil {
			e.DetailJSON = plain
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) GetDiagnosticEvent(ctx context.Context, targetID string, eventID int64) (DiagnosticEvent, error) {
	var e DiagnosticEvent
	err := s.DB.QueryRowContext(ctx, `
		SELECT id, target_id, ts_ms, event_type, severity, fingerprint, summary, detail_json
		FROM diagnostic_events WHERE target_id = ? AND id = ?
	`, targetID, eventID).Scan(&e.ID, &e.TargetID, &e.TsMs, &e.EventType, &e.Severity, &e.Fingerprint, &e.Summary, &e.DetailJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return e, ErrNotFound
	}
	if err != nil {
		return e, err
	}
	aad := fmt.Sprintf("%s|diagnostic_events|%d", e.TargetID, e.ID)
	e.DetailJSON, err = s.Cipher.Decrypt(aad, e.DetailJSON)
	return e, err
}

// Config Snapshots (with drift tracking)

func (s *Store) InsertConfigSnapshots(ctx context.Context, targetID, scope string, items []ConfigSnapshot) (int, error) {
	now := time.Now().UnixMilli()
	changes := 0
	for _, item := range items {
		var prev sql.NullString
		err := s.DB.QueryRowContext(ctx, `
			SELECT config_value FROM config_snapshots
			WHERE target_id = ? AND scope = ? AND entity_name = ? AND config_key = ?
			ORDER BY ts_ms DESC, id DESC LIMIT 1
		`, targetID, scope, item.EntityName, item.ConfigKey).Scan(&prev)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return changes, err
		}
		var prevVal any
		if prev.Valid {
			prevVal = prev.String
			if prev.String == item.ConfigValue {
				continue // Store baseline + drift changes only.
			}
			changes++
		}
		if _, err := s.DB.ExecContext(ctx, `
			INSERT INTO config_snapshots (target_id, ts_ms, scope, entity_name, config_key, config_value, prev_value)
			VALUES (?, ?, ?, ?, ?, ?, ?)
		`, targetID, now, scope, item.EntityName, item.ConfigKey, item.ConfigValue, prevVal); err != nil {
			return changes, err
		}
	}
	return changes, nil
}

func (s *Store) ListConfigSnapshots(ctx context.Context, targetID, scope string, diffOnly bool) ([]ConfigSnapshot, error) {
	q := `SELECT id, target_id, ts_ms, scope, entity_name, config_key, config_value, prev_value FROM config_snapshots WHERE target_id = ?`
	args := []any{targetID}
	if scope != "" {
		q += ` AND scope = ?`
		args = append(args, scope)
	}
	if diffOnly {
		q += ` AND prev_value IS NOT NULL AND prev_value <> config_value`
	}
	q += ` ORDER BY ts_ms DESC, id DESC, scope, config_key LIMIT 500`
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]ConfigSnapshot, 0)
	for rows.Next() {
		var c ConfigSnapshot
		var prev sql.NullString
		if err := rows.Scan(&c.ID, &c.TargetID, &c.TsMs, &c.Scope, &c.EntityName, &c.ConfigKey, &c.ConfigValue, &prev); err != nil {
			return nil, err
		}
		if prev.Valid {
			v := prev.String
			c.PrevValue = &v
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ListLatestConfigSnapshots returns the newest snapshot per (scope, entity_name, config_key)
// ordered by ts_ms DESC, id DESC without historical drift evicting baseline keys.
func (s *Store) ListLatestConfigSnapshots(ctx context.Context, targetID string) ([]ConfigSnapshot, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT id, target_id, ts_ms, scope, entity_name, config_key, config_value, prev_value
		FROM (
			SELECT id, target_id, ts_ms, scope, entity_name, config_key, config_value, prev_value,
				ROW_NUMBER() OVER (PARTITION BY scope, entity_name, config_key ORDER BY ts_ms DESC, id DESC) AS rn
			FROM config_snapshots
			WHERE target_id = ?
		)
		WHERE rn = 1
		ORDER BY ts_ms DESC, id DESC, scope, config_key
	`, targetID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]ConfigSnapshot, 0)
	for rows.Next() {
		var c ConfigSnapshot
		var prev sql.NullString
		if err := rows.Scan(&c.ID, &c.TargetID, &c.TsMs, &c.Scope, &c.EntityName, &c.ConfigKey, &c.ConfigValue, &prev); err != nil {
			return nil, err
		}
		if prev.Valid {
			v := prev.String
			c.PrevValue = &v
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Health Checks

func (s *Store) ReplaceHealthChecks(ctx context.Context, targetID string, tsMs int64, items []HealthCheck) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO health_checks (target_id, ts_ms, category, rule_id, severity, score_impact, title, finding, recommendation)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()
	for _, hc := range items {
		if _, err := stmt.ExecContext(ctx, targetID, tsMs, hc.Category, hc.RuleID, hc.Severity, hc.ScoreImpact, hc.Title, hc.Finding, hc.Recommendation); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) ListLatestHealthChecks(ctx context.Context, targetID, category, severity string) ([]HealthCheck, error) {
	var latestTs int64
	_ = s.DB.QueryRowContext(ctx, `SELECT COALESCE(MAX(ts_ms), 0) FROM health_checks WHERE target_id = ?`, targetID).Scan(&latestTs)
	if latestTs == 0 {
		return []HealthCheck{}, nil
	}
	q := `SELECT id, target_id, ts_ms, category, rule_id, severity, score_impact, title, finding, recommendation
		FROM health_checks WHERE target_id = ? AND ts_ms = ?`
	args := []any{targetID, latestTs}
	if category != "" {
		q += ` AND category = ?`
		args = append(args, category)
	}
	if severity != "" {
		q += ` AND severity = ?`
		args = append(args, severity)
	}
	q += ` ORDER BY score_impact DESC, severity`
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]HealthCheck, 0)
	for rows.Next() {
		var h HealthCheck
		if err := rows.Scan(&h.ID, &h.TargetID, &h.TsMs, &h.Category, &h.RuleID, &h.Severity, &h.ScoreImpact, &h.Title, &h.Finding, &h.Recommendation); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// FinOps Profiles

func (s *Store) GetFinOpsProfile(ctx context.Context, targetID string) (*FinOpsProfile, error) {
	var p FinOpsProfile
	err := s.DB.QueryRowContext(ctx, `
		SELECT target_id, provider, tier_sku, vcores, storage_gb, monthly_compute_usd, monthly_storage_usd, currency, updated_at_ms
		FROM finops_profiles WHERE target_id = ?
	`, targetID).Scan(&p.TargetID, &p.Provider, &p.TierSKU, &p.VCores, &p.StorageGB, &p.MonthlyComputeUSD, &p.MonthlyStorageUSD, &p.Currency, &p.UpdatedAtMs)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &p, err
}

func (s *Store) UpsertFinOpsProfile(ctx context.Context, p FinOpsProfile) (FinOpsProfile, error) {
	if p.Currency == "" {
		p.Currency = "USD"
	}
	p.UpdatedAtMs = time.Now().UnixMilli()
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO finops_profiles (target_id, provider, tier_sku, vcores, storage_gb, monthly_compute_usd, monthly_storage_usd, currency, updated_at_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(target_id) DO UPDATE SET
			provider=excluded.provider, tier_sku=excluded.tier_sku, vcores=excluded.vcores, storage_gb=excluded.storage_gb,
			monthly_compute_usd=excluded.monthly_compute_usd, monthly_storage_usd=excluded.monthly_storage_usd,
			currency=excluded.currency, updated_at_ms=excluded.updated_at_ms
	`, p.TargetID, p.Provider, p.TierSKU, p.VCores, p.StorageGB, p.MonthlyComputeUSD, p.MonthlyStorageUSD, p.Currency, p.UpdatedAtMs)
	return p, err
}

// Index Cache (daily-cached missing/unused/duplicate advisor results)

func (s *Store) PutIndexCache(ctx context.Context, targetID, viewKind, payloadJSON string) error {
	now := time.Now().UnixMilli()
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO index_cache (target_id, view_kind, ts_ms, payload_json)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(target_id, view_kind) DO UPDATE SET ts_ms=excluded.ts_ms, payload_json=excluded.payload_json
	`, targetID, viewKind, now, truncateString(payloadJSON, MaxEventDetailBytes))
	return err
}

func (s *Store) GetIndexCache(ctx context.Context, targetID, viewKind string) (string, int64, error) {
	var payload string
	var ts int64
	err := s.DB.QueryRowContext(ctx, `SELECT payload_json, ts_ms FROM index_cache WHERE target_id = ? AND view_kind = ?`, targetID, viewKind).Scan(&payload, &ts)
	if errors.Is(err, sql.ErrNoRows) {
		return "[]", 0, nil
	}
	return payload, ts, err
}
