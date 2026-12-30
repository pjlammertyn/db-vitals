package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"db-vitals/server/internal/security"
)

// Alarm Templates

func (s *Store) ListAlarmTemplates(ctx context.Context) ([]AlarmTemplate, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, name, engine, rules_json, is_default, created_at FROM alarm_templates ORDER BY is_default DESC, name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]AlarmTemplate, 0)
	for rows.Next() {
		var t AlarmTemplate
		var def int
		if err := rows.Scan(&t.ID, &t.Name, &t.Engine, &t.RulesJSON, &def, &t.CreatedAt); err != nil {
			return nil, err
		}
		t.IsDefault = def == 1
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) GetAlarmTemplate(ctx context.Context, id string) (AlarmTemplate, error) {
	var t AlarmTemplate
	var def int
	err := s.DB.QueryRowContext(ctx, `SELECT id, name, engine, rules_json, is_default, created_at FROM alarm_templates WHERE id = ?`, id).
		Scan(&t.ID, &t.Name, &t.Engine, &t.RulesJSON, &def, &t.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return t, ErrNotFound
	}
	t.IsDefault = def == 1
	return t, err
}

func (s *Store) CreateAlarmTemplate(ctx context.Context, t AlarmTemplate) (AlarmTemplate, error) {
	if err := security.ValidateSlug(t.ID); err != nil {
		return t, err
	}
	if t.Engine == "" {
		t.Engine = "all"
	}
	if t.RulesJSON == "" {
		t.RulesJSON = "[]"
	}
	if t.CreatedAt == 0 {
		t.CreatedAt = time.Now().UnixMilli()
	}
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO alarm_templates (id, name, engine, rules_json, is_default, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, t.ID, t.Name, t.Engine, t.RulesJSON, boolToInt(t.IsDefault), t.CreatedAt)
	return t, err
}

func (s *Store) UpdateAlarmTemplate(ctx context.Context, t AlarmTemplate) (AlarmTemplate, error) {
	if err := security.ValidateSlug(t.ID); err != nil {
		return t, err
	}
	res, err := s.DB.ExecContext(ctx, `
		UPDATE alarm_templates SET name=?, engine=?, rules_json=?, is_default=? WHERE id=?
	`, t.Name, t.Engine, t.RulesJSON, boolToInt(t.IsDefault), t.ID)
	if err != nil {
		return t, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return t, ErrNotFound
	}
	return s.GetAlarmTemplate(ctx, t.ID)
}

func (s *Store) DeleteAlarmTemplate(ctx context.Context, id string) error {
	if err := security.ValidateSlug(id); err != nil {
		return err
	}
	res, err := s.DB.ExecContext(ctx, `DELETE FROM alarm_templates WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ApplyAlarmTemplate(ctx context.Context, templateID string, targetIDs []string, groupID string) (int, error) {
	tmpl, err := s.GetAlarmTemplate(ctx, templateID)
	if err != nil {
		return 0, err
	}
	var rules []DefaultThresholdRule
	if err := json.Unmarshal([]byte(tmpl.RulesJSON), &rules); err != nil {
		return 0, fmt.Errorf("invalid rules_json: %w", err)
	}
	if groupID != "" {
		targets, err := s.ListTargets(ctx, groupID)
		if err != nil {
			return 0, err
		}
		for _, t := range targets {
			targetIDs = append(targetIDs, t.ID)
		}
	}
	applied := 0
	for _, tid := range targetIDs {
		ts := make([]Threshold, 0, len(rules))
		for _, r := range rules {
			comp := r.Comparator
			if comp == "" {
				comp = "gt"
			}
			ts = append(ts, Threshold{
				TargetID:   tid,
				Metric:     r.Metric,
				Comparator: comp,
				WarnValue:  r.WarnValue,
				CritValue:  r.CritValue,
				DurationS:  r.DurationS,
				Enabled:    r.Enabled,
			})
		}
		if err := s.UpsertThresholds(ctx, tid, ts); err != nil {
			return applied, err
		}
		applied++
	}
	return applied, nil
}

// Thresholds

func (s *Store) ListThresholds(ctx context.Context, targetID string) ([]Threshold, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT target_id, metric, comparator, warn_value, crit_value, duration_s, enabled
		FROM thresholds WHERE target_id = ? ORDER BY metric
	`, targetID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]Threshold, 0)
	for rows.Next() {
		var th Threshold
		var en int
		if err := rows.Scan(&th.TargetID, &th.Metric, &th.Comparator, &th.WarnValue, &th.CritValue, &th.DurationS, &en); err != nil {
			return nil, err
		}
		th.Enabled = en == 1
		out = append(out, th)
	}
	return out, rows.Err()
}

func (s *Store) UpsertThresholds(ctx context.Context, targetID string, items []Threshold) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO thresholds (target_id, metric, comparator, warn_value, crit_value, duration_s, enabled)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(target_id, metric) DO UPDATE SET
			comparator=excluded.comparator, warn_value=excluded.warn_value, crit_value=excluded.crit_value,
			duration_s=excluded.duration_s, enabled=excluded.enabled
	`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()
	for _, th := range items {
		if th.Comparator == "" {
			th.Comparator = "gt"
		}
		if _, err := stmt.ExecContext(ctx, targetID, th.Metric, th.Comparator, th.WarnValue, th.CritValue, th.DurationS, boolToInt(th.Enabled)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Blackout Windows

func (s *Store) ListBlackouts(ctx context.Context) ([]BlackoutWindow, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT id, COALESCE(target_id,''), name, day_of_week, cron_expr, start_hhmm, duration_m, timezone, enabled
		FROM blackout_windows ORDER BY name
	`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]BlackoutWindow, 0)
	for rows.Next() {
		var b BlackoutWindow
		var dow sql.NullInt64
		var en int
		if err := rows.Scan(&b.ID, &b.TargetID, &b.Name, &dow, &b.CronExpr, &b.StartHHMM, &b.DurationM, &b.Timezone, &en); err != nil {
			return nil, err
		}
		if dow.Valid {
			v := int(dow.Int64)
			b.DayOfWeek = &v
		}
		b.Enabled = en == 1
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Store) CreateBlackout(ctx context.Context, b BlackoutWindow) (BlackoutWindow, error) {
	if err := security.ValidateSlug(b.ID); err != nil {
		return b, fmt.Errorf("%w: %v", ErrValidation, err)
	}
	if b.Timezone == "" {
		b.Timezone = "UTC"
	}
	if _, err := time.LoadLocation(b.Timezone); err != nil {
		return b, fmt.Errorf("%w: invalid timezone %q: %v", ErrValidation, b.Timezone, err)
	}
	if b.DurationM <= 0 {
		return b, fmt.Errorf("%w: duration_m must be > 0", ErrValidation)
	}
	var dow any
	if b.DayOfWeek != nil {
		dow = *b.DayOfWeek
	}
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO blackout_windows (id, target_id, name, day_of_week, cron_expr, start_hhmm, duration_m, timezone, enabled)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, b.ID, nullIfEmpty(b.TargetID), b.Name, dow, b.CronExpr, b.StartHHMM, b.DurationM, b.Timezone, boolToInt(b.Enabled))
	return b, err
}

func (s *Store) UpdateBlackout(ctx context.Context, b BlackoutWindow) (BlackoutWindow, error) {
	if err := security.ValidateSlug(b.ID); err != nil {
		return b, fmt.Errorf("%w: %v", ErrValidation, err)
	}
	if b.Timezone == "" {
		b.Timezone = "UTC"
	}
	if _, err := time.LoadLocation(b.Timezone); err != nil {
		return b, fmt.Errorf("%w: invalid timezone %q: %v", ErrValidation, b.Timezone, err)
	}
	if b.DurationM <= 0 {
		return b, fmt.Errorf("%w: duration_m must be > 0", ErrValidation)
	}
	var dow any
	if b.DayOfWeek != nil {
		dow = *b.DayOfWeek
	}
	res, err := s.DB.ExecContext(ctx, `
		UPDATE blackout_windows SET target_id=?, name=?, day_of_week=?, cron_expr=?, start_hhmm=?, duration_m=?, timezone=?, enabled=?
		WHERE id=?
	`, nullIfEmpty(b.TargetID), b.Name, dow, b.CronExpr, b.StartHHMM, b.DurationM, b.Timezone, boolToInt(b.Enabled), b.ID)
	if err != nil {
		return b, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return b, ErrNotFound
	}
	return b, nil
}

func (s *Store) DeleteBlackout(ctx context.Context, id string) error {
	if err := security.ValidateSlug(id); err != nil {
		return fmt.Errorf("%w: %v", ErrValidation, err)
	}
	res, err := s.DB.ExecContext(ctx, `DELETE FROM blackout_windows WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// Alarms

func (s *Store) UpsertActiveAlarm(ctx context.Context, a Alarm) (Alarm, bool, error) {
	var existingID int64
	var existingState string
	var snoozedUntil sql.NullInt64
	err := s.DB.QueryRowContext(ctx, `
		SELECT id, state, snoozed_until_ms FROM alarms
		WHERE target_id = ? AND alarm_key = ? AND state IN ('active', 'snoozed', 'acknowledged')
		ORDER BY last_seen_ms DESC LIMIT 1
	`, a.TargetID, a.AlarmKey).Scan(&existingID, &existingState, &snoozedUntil)

	now := time.Now().UnixMilli()
	if errors.Is(err, sql.ErrNoRows) {
		if a.FirstSeenMs == 0 {
			a.FirstSeenMs = now
		}
		if a.LastSeenMs == 0 {
			a.LastSeenMs = now
		}
		a.State = "active"
		if a.DetailJSON == "" {
			a.DetailJSON = "{}"
		}
		res, err := s.DB.ExecContext(ctx, `
			INSERT INTO alarms (target_id, alarm_key, category, severity, state, first_seen_ms, last_seen_ms,
				metric_value, threshold_value, baseline_value, summary, detail_json)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, a.TargetID, a.AlarmKey, a.Category, a.Severity, a.State, a.FirstSeenMs, a.LastSeenMs,
			a.MetricValue, a.ThresholdValue, a.BaselineValue, a.Summary, truncateString(a.DetailJSON, 16384))
		if err != nil {
			return a, false, err
		}
		a.ID, _ = res.LastInsertId()
		return a, true, nil
	}
	if err != nil {
		return a, false, err
	}

	newState := existingState
	if existingState == "snoozed" && snoozedUntil.Valid && now >= snoozedUntil.Int64 {
		newState = "active"
	}
	_, err = s.DB.ExecContext(ctx, `
		UPDATE alarms SET severity=?, state=?, last_seen_ms=?, metric_value=?, threshold_value=?, baseline_value=?, summary=?, detail_json=?
		WHERE id = ?
	`, a.Severity, newState, now, a.MetricValue, a.ThresholdValue, a.BaselineValue, a.Summary, truncateString(a.DetailJSON, 16384), existingID)
	a.ID = existingID
	a.State = newState
	a.LastSeenMs = now
	return a, false, err
}

func (s *Store) ResolveAlarmByKey(ctx context.Context, targetID, alarmKey string) (*Alarm, error) {
	now := time.Now().UnixMilli()
	var a Alarm
	err := s.DB.QueryRowContext(ctx, `
		SELECT id, target_id, alarm_key, category, severity, state, first_seen_ms, summary
		FROM alarms WHERE target_id = ? AND alarm_key = ? AND state IN ('active', 'snoozed', 'acknowledged')
		ORDER BY last_seen_ms DESC LIMIT 1
	`, targetID, alarmKey).Scan(&a.ID, &a.TargetID, &a.AlarmKey, &a.Category, &a.Severity, &a.State, &a.FirstSeenMs, &a.Summary)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_, err = s.DB.ExecContext(ctx, `UPDATE alarms SET state='resolved', resolved_at_ms=?, last_seen_ms=? WHERE id=?`, now, now, a.ID)
	a.State = "resolved"
	a.ResolvedAtMs = &now
	a.LastSeenMs = now
	return &a, err
}

func (s *Store) ListAlarms(ctx context.Context, targetID, state, severity string, fromMs, toMs int64, limit int) ([]Alarm, error) {
	if limit <= 0 || limit > 1000 {
		limit = 300
	}
	q := `SELECT id, target_id, alarm_key, category, severity, state, first_seen_ms, last_seen_ms,
		resolved_at_ms, snoozed_until_ms, ack_note, metric_value, threshold_value, baseline_value, summary, detail_json
		FROM alarms WHERE 1=1`
	var args []any
	if targetID != "" {
		q += ` AND target_id = ?`
		args = append(args, targetID)
	}
	if state != "" {
		q += ` AND state = ?`
		args = append(args, state)
	}
	if severity != "" {
		q += ` AND severity = ?`
		args = append(args, severity)
	}
	if fromMs > 0 {
		q += ` AND last_seen_ms >= ?`
		args = append(args, fromMs)
	}
	if toMs > 0 {
		q += ` AND first_seen_ms <= ?`
		args = append(args, toMs)
	}
	q += ` ORDER BY last_seen_ms DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]Alarm, 0)
	for rows.Next() {
		var a Alarm
		var resAt, snz sql.NullInt64
		var mv, tv, bv sql.NullFloat64
		if err := rows.Scan(&a.ID, &a.TargetID, &a.AlarmKey, &a.Category, &a.Severity, &a.State,
			&a.FirstSeenMs, &a.LastSeenMs, &resAt, &snz, &a.AckNote, &mv, &tv, &bv, &a.Summary, &a.DetailJSON); err != nil {
			return nil, err
		}
		if resAt.Valid {
			v := resAt.Int64
			a.ResolvedAtMs = &v
		}
		if snz.Valid {
			v := snz.Int64
			a.SnoozedUntilMs = &v
		}
		if mv.Valid {
			v := mv.Float64
			a.MetricValue = &v
		}
		if tv.Valid {
			v := tv.Float64
			a.ThresholdValue = &v
		}
		if bv.Valid {
			v := bv.Float64
			a.BaselineValue = &v
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) SnoozeAlarm(ctx context.Context, alarmID int64, durationM int, note string) error {
	if durationM <= 0 {
		durationM = 60
	}
	until := time.Now().Add(time.Duration(durationM) * time.Minute).UnixMilli()
	res, err := s.DB.ExecContext(ctx, `UPDATE alarms SET state='snoozed', snoozed_until_ms=?, ack_note=? WHERE id=?`, until, note, alarmID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) AcknowledgeAlarm(ctx context.Context, alarmID int64, note string) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE alarms SET state='acknowledged', ack_note=? WHERE id=?`, note, alarmID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// Notification Channels

func (s *Store) ListNotificationChannels(ctx context.Context) ([]NotificationChannel, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT id, name, kind, endpoint, secret_env_var, min_severity, enabled, config_json
		FROM notification_channels ORDER BY name
	`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]NotificationChannel, 0)
	for rows.Next() {
		var c NotificationChannel
		var en int
		if err := rows.Scan(&c.ID, &c.Name, &c.Kind, &c.Endpoint, &c.SecretEnvVar, &c.MinSeverity, &en, &c.ConfigJSON); err != nil {
			return nil, err
		}
		c.Enabled = en == 1
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) GetNotificationChannel(ctx context.Context, id string) (NotificationChannel, error) {
	var c NotificationChannel
	var en int
	err := s.DB.QueryRowContext(ctx, `
		SELECT id, name, kind, endpoint, secret_env_var, min_severity, enabled, config_json
		FROM notification_channels WHERE id = ?
	`, id).Scan(&c.ID, &c.Name, &c.Kind, &c.Endpoint, &c.SecretEnvVar, &c.MinSeverity, &en, &c.ConfigJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	c.Enabled = en == 1
	return c, err
}

var (
	validNotificationKinds = map[string]bool{
		"smtp": true, "slack": true, "teams": true, "pagerduty": true, "webhook": true,
	}
	validSeverities = map[string]bool{
		"info": true, "low": true, "medium": true, "high": true, "critical": true,
	}
)

func validateNotificationChannel(c *NotificationChannel) error {
	if err := security.ValidateSlug(c.ID); err != nil {
		return fmt.Errorf("%w: %v", ErrValidation, err)
	}
	if c.Name == "" {
		return fmt.Errorf("%w: notification channel name is required", ErrValidation)
	}
	if !validNotificationKinds[c.Kind] {
		return fmt.Errorf("%w: invalid notification kind %q", ErrValidation, c.Kind)
	}
	if c.MinSeverity == "" {
		c.MinSeverity = "medium"
	}
	if !validSeverities[c.MinSeverity] {
		return fmt.Errorf("%w: invalid min_severity %q", ErrValidation, c.MinSeverity)
	}
	if c.SecretEnvVar != "" {
		if err := security.ValidateSecretEnvVar(c.SecretEnvVar, security.EnvPrefixNotifySecret); err != nil {
			return fmt.Errorf("%w: secret_env_var: %v", ErrValidation, err)
		}
	}
	if c.Kind == "smtp" {
		if _, _, err := security.ValidateHostPort(c.Endpoint); err != nil {
			return fmt.Errorf("%w: invalid smtp endpoint: %v", ErrValidation, err)
		}
	} else {
		if _, err := security.ValidateWebhookURL(c.Endpoint); err != nil {
			return fmt.Errorf("%w: %v", ErrValidation, err)
		}
	}
	if c.ConfigJSON == "" {
		c.ConfigJSON = "{}"
	}
	return nil
}

func (s *Store) CreateNotificationChannel(ctx context.Context, c NotificationChannel) (NotificationChannel, error) {
	if err := validateNotificationChannel(&c); err != nil {
		return c, err
	}
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO notification_channels (id, name, kind, endpoint, secret_env_var, min_severity, enabled, config_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, c.ID, c.Name, c.Kind, c.Endpoint, c.SecretEnvVar, c.MinSeverity, boolToInt(c.Enabled), c.ConfigJSON)
	return c, err
}

func (s *Store) UpdateNotificationChannel(ctx context.Context, c NotificationChannel) (NotificationChannel, error) {
	if err := validateNotificationChannel(&c); err != nil {
		return c, err
	}
	res, err := s.DB.ExecContext(ctx, `
		UPDATE notification_channels SET name=?, kind=?, endpoint=?, secret_env_var=?, min_severity=?, enabled=?, config_json=?
		WHERE id=?
	`, c.Name, c.Kind, c.Endpoint, c.SecretEnvVar, c.MinSeverity, boolToInt(c.Enabled), c.ConfigJSON, c.ID)
	if err != nil {
		return c, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return c, ErrNotFound
	}
	return s.GetNotificationChannel(ctx, c.ID)
}

func (s *Store) DeleteNotificationChannel(ctx context.Context, id string) error {
	if err := security.ValidateSlug(id); err != nil {
		return fmt.Errorf("%w: %v", ErrValidation, err)
	}
	res, err := s.DB.ExecContext(ctx, `DELETE FROM notification_channels WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// Baselines

func (s *Store) ListBaselines(ctx context.Context, targetID, metric string) ([]Baseline, error) {
	q := `SELECT target_id, metric, day_of_week, hour_of_day, sample_count, mean_val, stddev_val, p50_val, p95_val, p99_val, updated_at_ms
		FROM baselines WHERE target_id = ?`
	args := []any{targetID}
	if metric != "" {
		q += ` AND metric = ?`
		args = append(args, metric)
	}
	q += ` ORDER BY metric, day_of_week, hour_of_day`
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]Baseline, 0)
	for rows.Next() {
		var b Baseline
		if err := rows.Scan(&b.TargetID, &b.Metric, &b.DayOfWeek, &b.HourOfDay, &b.SampleCount,
			&b.MeanVal, &b.StddevVal, &b.P50Val, &b.P95Val, &b.P99Val, &b.UpdatedAtMs); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Store) GetBaseline(ctx context.Context, targetID, metric string, dow, hour int) (*Baseline, error) {
	var b Baseline
	err := s.DB.QueryRowContext(ctx, `
		SELECT target_id, metric, day_of_week, hour_of_day, sample_count, mean_val, stddev_val, p50_val, p95_val, p99_val, updated_at_ms
		FROM baselines WHERE target_id = ? AND metric = ? AND day_of_week = ? AND hour_of_day = ?
	`, targetID, metric, dow, hour).Scan(&b.TargetID, &b.Metric, &b.DayOfWeek, &b.HourOfDay, &b.SampleCount,
		&b.MeanVal, &b.StddevVal, &b.P50Val, &b.P95Val, &b.P99Val, &b.UpdatedAtMs)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &b, err
}

func (s *Store) UpsertBaseline(ctx context.Context, b Baseline) error {
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO baselines (target_id, metric, day_of_week, hour_of_day, sample_count, mean_val, stddev_val, p50_val, p95_val, p99_val, updated_at_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(target_id, metric, day_of_week, hour_of_day) DO UPDATE SET
			sample_count=excluded.sample_count, mean_val=excluded.mean_val, stddev_val=excluded.stddev_val,
			p50_val=excluded.p50_val, p95_val=excluded.p95_val, p99_val=excluded.p99_val, updated_at_ms=excluded.updated_at_ms
	`, b.TargetID, b.Metric, b.DayOfWeek, b.HourOfDay, b.SampleCount, b.MeanVal, b.StddevVal, b.P50Val, b.P95Val, b.P99Val, b.UpdatedAtMs)
	return err
}
