package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"db-vitals/server/internal/security"
)

var (
	ErrNotFound   = errors.New("not found")
	ErrValidation = errors.New("validation error")
)

// Target Groups

func (s *Store) ListGroups(ctx context.Context) ([]TargetGroup, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, name, description, created_at FROM target_groups ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]TargetGroup, 0)
	for rows.Next() {
		var g TargetGroup
		if err := rows.Scan(&g.ID, &g.Name, &g.Description, &g.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Store) CreateGroup(ctx context.Context, g TargetGroup) (TargetGroup, error) {
	if err := security.ValidateSlug(g.ID); err != nil {
		return g, fmt.Errorf("%w: %v", ErrValidation, err)
	}
	if g.Name == "" {
		return g, fmt.Errorf("%w: group name is required", ErrValidation)
	}
	if g.CreatedAt == 0 {
		g.CreatedAt = time.Now().UnixMilli()
	}
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO target_groups (id, name, description, created_at) VALUES (?, ?, ?, ?)
	`, g.ID, g.Name, g.Description, g.CreatedAt)
	return g, err
}

func (s *Store) DeleteGroup(ctx context.Context, id string) error {
	if err := security.ValidateSlug(id); err != nil {
		return fmt.Errorf("%w: %v", ErrValidation, err)
	}
	res, err := s.DB.ExecContext(ctx, `DELETE FROM target_groups WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// Targets

func (s *Store) ListTargets(ctx context.Context, groupID string) ([]Target, error) {
	q := `SELECT id, COALESCE(group_id,''), name, engine, platform, dsn_env_var, tls_mode, host_telemetry_kind,
		host_endpoint, host_cred_env_var, host_key_fingerprint, poll_interval_s, enabled, created_at FROM targets`
	var args []any
	if groupID != "" {
		q += ` WHERE group_id = ?`
		args = append(args, groupID)
	}
	q += ` ORDER BY name`
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]Target, 0)
	for rows.Next() {
		var t Target
		var enabled int
		if err := rows.Scan(&t.ID, &t.GroupID, &t.Name, &t.Engine, &t.Platform, &t.DSNEnvVar, &t.TLSMode,
			&t.HostTelemetryKind, &t.HostEndpoint, &t.HostCredEnvVar, &t.HostKeyFingerprint,
			&t.PollIntervalS, &enabled, &t.CreatedAt); err != nil {
			return nil, err
		}
		t.Enabled = enabled == 1
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) GetTarget(ctx context.Context, id string) (Target, error) {
	var t Target
	var enabled int
	err := s.DB.QueryRowContext(ctx, `
		SELECT id, COALESCE(group_id,''), name, engine, platform, dsn_env_var, tls_mode, host_telemetry_kind,
			host_endpoint, host_cred_env_var, host_key_fingerprint, poll_interval_s, enabled, created_at
		FROM targets WHERE id = ?
	`, id).Scan(&t.ID, &t.GroupID, &t.Name, &t.Engine, &t.Platform, &t.DSNEnvVar, &t.TLSMode,
		&t.HostTelemetryKind, &t.HostEndpoint, &t.HostCredEnvVar, &t.HostKeyFingerprint,
		&t.PollIntervalS, &enabled, &t.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return t, ErrNotFound
	}
	t.Enabled = enabled == 1
	return t, err
}

var (
	validPlatforms = map[string]bool{
		"onprem": true, "azure_sql_db": true, "azure_sql_mi": true,
		"aws_rds": true, "gcp_cloudsql": true, "other": true,
	}
	validTLSModes = map[string]bool{
		"verify-full": true, "verify-ca": true, "require": true, "trust-cert-unsafe": true,
	}
	validHostTelemetryKinds = map[string]bool{
		"none": true, "linux_ssh": true, "windows_winrm": true, "vmware": true, "hyperv": true,
	}
)

func validateTargetFields(t *Target) error {
	if err := security.ValidateSlug(t.ID); err != nil {
		return fmt.Errorf("%w: %v", ErrValidation, err)
	}
	if t.Name == "" {
		return fmt.Errorf("%w: target name is required", ErrValidation)
	}
	if t.Engine != "mssql" && t.Engine != "postgres" {
		return fmt.Errorf("%w: invalid engine %q: must be mssql or postgres", ErrValidation, t.Engine)
	}
	if t.Platform == "" {
		t.Platform = "onprem"
	}
	if !validPlatforms[t.Platform] {
		return fmt.Errorf("%w: invalid platform %q", ErrValidation, t.Platform)
	}
	if t.DSNEnvVar == "" {
		return fmt.Errorf("%w: dsn_env_var is required (plaintext DSNs are prohibited)", ErrValidation)
	}
	if err := security.ValidateSecretEnvVar(t.DSNEnvVar, security.EnvPrefixTargetDSN); err != nil {
		return fmt.Errorf("%w: dsn_env_var: %v", ErrValidation, err)
	}
	if t.TLSMode == "" {
		t.TLSMode = "verify-full"
	}
	if !validTLSModes[t.TLSMode] {
		return fmt.Errorf("%w: invalid tls_mode %q", ErrValidation, t.TLSMode)
	}
	if t.HostTelemetryKind == "" {
		t.HostTelemetryKind = "none"
	}
	if !validHostTelemetryKinds[t.HostTelemetryKind] {
		return fmt.Errorf("%w: invalid host_telemetry_kind %q", ErrValidation, t.HostTelemetryKind)
	}
	if t.HostCredEnvVar != "" {
		if err := security.ValidateSecretEnvVar(t.HostCredEnvVar, security.EnvPrefixHostCred); err != nil {
			return fmt.Errorf("%w: host_cred_env_var: %v", ErrValidation, err)
		}
	}
	switch t.HostTelemetryKind {
	case "linux_ssh":
		if t.HostKeyFingerprint == "" {
			return fmt.Errorf("%w: host_key_fingerprint is mandatory when host_telemetry_kind = 'linux_ssh'", ErrValidation)
		}
		if t.HostEndpoint == "" {
			return fmt.Errorf("%w: host_endpoint is required when host_telemetry_kind = 'linux_ssh'", ErrValidation)
		}
		addr := t.HostEndpoint
		if at := strings.IndexByte(addr, '@'); at > 0 {
			addr = addr[at+1:]
		}
		if _, _, err := security.ValidateHostPort(addr); err != nil {
			if _, _, err2 := security.ValidateHostPort(addr + ":22"); err2 != nil {
				return fmt.Errorf("%w: invalid linux_ssh host_endpoint: %v", ErrValidation, err)
			}
		}
	case "windows_winrm", "vmware", "hyperv":
		if _, err := security.ValidateWebhookURL(t.HostEndpoint); err != nil {
			return fmt.Errorf("%w: invalid %s host_endpoint: %v", ErrValidation, t.HostTelemetryKind, err)
		}
	}
	if t.PollIntervalS == 0 {
		t.PollIntervalS = 5
	}
	if t.PollIntervalS < 2 || t.PollIntervalS > 60 {
		return fmt.Errorf("%w: poll_interval_s must be between 2 and 60", ErrValidation)
	}
	return nil
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (s *Store) CreateTarget(ctx context.Context, t Target) (Target, error) {
	if err := validateTargetFields(&t); err != nil {
		return t, err
	}
	if t.CreatedAt == 0 {
		t.CreatedAt = time.Now().UnixMilli()
	}
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO targets (id, group_id, name, engine, platform, dsn_env_var, tls_mode, host_telemetry_kind,
			host_endpoint, host_cred_env_var, host_key_fingerprint, poll_interval_s, enabled, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, t.ID, nullIfEmpty(t.GroupID), t.Name, t.Engine, t.Platform, t.DSNEnvVar, t.TLSMode,
		t.HostTelemetryKind, t.HostEndpoint, t.HostCredEnvVar, t.HostKeyFingerprint,
		t.PollIntervalS, boolToInt(t.Enabled), t.CreatedAt)
	return t, err
}

func (s *Store) UpdateTarget(ctx context.Context, t Target) (Target, error) {
	if err := validateTargetFields(&t); err != nil {
		return t, err
	}
	res, err := s.DB.ExecContext(ctx, `
		UPDATE targets SET group_id=?, name=?, engine=?, platform=?, dsn_env_var=?, tls_mode=?,
			host_telemetry_kind=?, host_endpoint=?, host_cred_env_var=?, host_key_fingerprint=?,
			poll_interval_s=?, enabled=?
		WHERE id = ?
	`, nullIfEmpty(t.GroupID), t.Name, t.Engine, t.Platform, t.DSNEnvVar, t.TLSMode,
		t.HostTelemetryKind, t.HostEndpoint, t.HostCredEnvVar, t.HostKeyFingerprint,
		t.PollIntervalS, boolToInt(t.Enabled), t.ID)
	if err != nil {
		return t, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return t, ErrNotFound
	}
	return s.GetTarget(ctx, t.ID)
}

func (s *Store) UpdateTargetPlatform(ctx context.Context, id, platform string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE targets SET platform = ? WHERE id = ?`, platform, id)
	return err
}

func (s *Store) DeleteTarget(ctx context.Context, id string, purgeHistory bool) error {
	if err := security.ValidateSlug(id); err != nil {
		return fmt.Errorf("%w: %v", ErrValidation, err)
	}
	res, err := s.DB.ExecContext(ctx, `DELETE FROM targets WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if purgeHistory && s.Parquet != nil {
		return s.Parquet.PurgeTargetHistory(id)
	}
	return nil
}

func (s *Store) CountUnsafeTLSTargets(ctx context.Context) int {
	var n int
	_ = s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM targets WHERE tls_mode = 'trust-cert-unsafe'`).Scan(&n)
	return n
}

// Collector Schedules & Runs

func (s *Store) ListSchedules(ctx context.Context, targetID string) ([]CollectorSchedule, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT target_id, collector_name, enabled, interval_s, run_at_hhmm, spread_max_m, timeout_ms
		FROM collector_schedules WHERE target_id = ? ORDER BY collector_name
	`, targetID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]CollectorSchedule, 0)
	for rows.Next() {
		var sc CollectorSchedule
		var en int
		var runAt sql.NullString
		if err := rows.Scan(&sc.TargetID, &sc.CollectorName, &en, &sc.IntervalS, &runAt, &sc.SpreadMaxM, &sc.TimeoutMs); err != nil {
			return nil, err
		}
		sc.Enabled = en == 1
		if runAt.Valid {
			v := runAt.String
			sc.RunAtHHMM = &v
		}
		out = append(out, sc)
	}
	return out, rows.Err()
}

func (s *Store) UpsertSchedules(ctx context.Context, targetID string, schedules []CollectorSchedule) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO collector_schedules (target_id, collector_name, enabled, interval_s, run_at_hhmm, spread_max_m, timeout_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(target_id, collector_name) DO UPDATE SET
			enabled=excluded.enabled, interval_s=excluded.interval_s, run_at_hhmm=excluded.run_at_hhmm,
			spread_max_m=excluded.spread_max_m, timeout_ms=excluded.timeout_ms
	`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()
	for _, sc := range schedules {
		if sc.IntervalS < 1 {
			return fmt.Errorf("invalid interval_s for %s", sc.CollectorName)
		}
		if sc.TimeoutMs == 0 {
			sc.TimeoutMs = 5000
		}
		if sc.SpreadMaxM < 0 || sc.SpreadMaxM > 120 {
			sc.SpreadMaxM = 60
		}
		var runAt any
		if sc.RunAtHHMM != nil && *sc.RunAtHHMM != "" {
			runAt = *sc.RunAtHHMM
		}
		if _, err := stmt.ExecContext(ctx, targetID, sc.CollectorName, boolToInt(sc.Enabled), sc.IntervalS, runAt, sc.SpreadMaxM, sc.TimeoutMs); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) RecordCollectorRun(ctx context.Context, r CollectorRun) error {
	if r.StartedAtMs == 0 {
		r.StartedAtMs = time.Now().UnixMilli()
	}
	r.ErrorMessage = security.ScrubLogString(truncateString(r.ErrorMessage, 2048))
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO collector_runs (target_id, collector_name, started_at_ms, duration_ms, status, rows_collected, error_code, error_message)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, r.TargetID, r.CollectorName, r.StartedAtMs, r.DurationMs, r.Status, r.RowsCollected, r.ErrorCode, r.ErrorMessage)
	return err
}

func (s *Store) ListCollectorRuns(ctx context.Context, targetID, collector string, limit int) ([]CollectorRun, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	q := `SELECT id, target_id, collector_name, started_at_ms, duration_ms, status, rows_collected, error_code, error_message
		FROM collector_runs WHERE target_id = ?`
	args := []any{targetID}
	if collector != "" {
		q += ` AND collector_name = ?`
		args = append(args, collector)
	}
	q += ` ORDER BY started_at_ms DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]CollectorRun, 0)
	for rows.Next() {
		var r CollectorRun
		if err := rows.Scan(&r.ID, &r.TargetID, &r.CollectorName, &r.StartedAtMs, &r.DurationMs, &r.Status, &r.RowsCollected, &r.ErrorCode, &r.ErrorMessage); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) ListCollectorRunsInWindow(ctx context.Context, targetID string, fromMs, toMs int64) ([]CollectorRun, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT id, target_id, collector_name, started_at_ms, duration_ms, status, rows_collected, error_code, error_message
		FROM collector_runs
		WHERE target_id = ? AND started_at_ms >= ? AND started_at_ms <= ?
		ORDER BY started_at_ms DESC, id DESC
		LIMIT 2000
	`, targetID, fromMs, toMs)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]CollectorRun, 0)
	for rows.Next() {
		var r CollectorRun
		if err := rows.Scan(&r.ID, &r.TargetID, &r.CollectorName, &r.StartedAtMs, &r.DurationMs, &r.Status, &r.RowsCollected, &r.ErrorCode, &r.ErrorMessage); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
