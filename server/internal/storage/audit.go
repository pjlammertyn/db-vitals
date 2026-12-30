package storage

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"db-vitals/server/internal/security"
)

// AuditLogger writes append-only audit events to both SQLite and the 0600 JSONL file.
type AuditLogger struct {
	mu      sync.Mutex
	store   *Store
	logPath string
	file    *os.File
}

func NewAuditLogger(store *Store, logPath string) (*AuditLogger, error) {
	clean := filepath.Clean(logPath)
	if err := security.EnsureSecureDir(filepath.Dir(clean)); err != nil {
		return nil, fmt.Errorf("ensure audit log dir: %w", err)
	}
	f, err := os.OpenFile(clean, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- operator-configured audit log path
	if err != nil {
		return nil, fmt.Errorf("open audit log %q: %w", clean, err)
	}
	if err := os.Chmod(clean, 0o600); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("chmod audit log: %w", err)
	}
	return &AuditLogger{store: store, logPath: clean, file: f}, nil
}

func (a *AuditLogger) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.file != nil {
		err := a.file.Close()
		a.file = nil
		return err
	}
	return nil
}

// Record appends an entry to security_audit_log and audit.jsonl.
func (a *AuditLogger) Record(actor, sourceIP, action, resourceType, resourceID, outcome, detailJSON string) {
	if actor == "" {
		actor = "system"
	}
	if outcome != "ok" && outcome != "denied" && outcome != "error" {
		outcome = "ok"
	}
	if strings.TrimSpace(detailJSON) == "" {
		detailJSON = "{}"
	}
	detailJSON = security.ScrubLogString(detailJSON)
	now := time.Now().UnixMilli()

	entry := AuditLogEntry{
		TsMs:         now,
		Actor:        actor,
		SourceIP:     sourceIP,
		Action:       action,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Outcome:      outcome,
		DetailJSON:   truncateString(detailJSON, 8192),
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	if a.store != nil && a.store.DB != nil {
		res, err := a.store.DB.Exec(`
			INSERT INTO security_audit_log (ts_ms, actor, source_ip, action, resource_type, resource_id, outcome, detail_json)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		`, entry.TsMs, entry.Actor, entry.SourceIP, entry.Action, entry.ResourceType, entry.ResourceID, entry.Outcome, entry.DetailJSON)
		if err == nil {
			if id, err := res.LastInsertId(); err == nil {
				entry.ID = id
			}
		}
	}

	if a.file != nil {
		if b, err := json.Marshal(entry); err == nil {
			b = append(b, '\n')
			_, _ = a.file.Write(b)
		}
	}
}

// Query reads audit entries with optional time range, action, and outcome filters.
func (s *Store) QueryAuditLog(ctx context.Context, fromMs, toMs int64, action, outcome string, limit int) ([]AuditLogEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	query := `SELECT id, ts_ms, actor, source_ip, action, resource_type, resource_id, outcome, detail_json FROM security_audit_log WHERE 1=1`
	var args []any
	if fromMs > 0 {
		query += ` AND ts_ms >= ?`
		args = append(args, fromMs)
	}
	if toMs > 0 {
		query += ` AND ts_ms <= ?`
		args = append(args, toMs)
	}
	if action != "" {
		query += ` AND action = ?`
		args = append(args, action)
	}
	if outcome != "" {
		query += ` AND outcome = ?`
		args = append(args, outcome)
	}
	query += ` ORDER BY ts_ms DESC, id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := make([]AuditLogEntry, 0)
	for rows.Next() {
		var e AuditLogEntry
		if err := rows.Scan(&e.ID, &e.TsMs, &e.Actor, &e.SourceIP, &e.Action, &e.ResourceType, &e.ResourceID, &e.Outcome, &e.DetailJSON); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// LastAuditTimestamp returns the latest audit event timestamp in epoch ms (0 if empty).
func (s *Store) LastAuditTimestamp(ctx context.Context) int64 {
	var ts int64
	_ = s.DB.QueryRowContext(ctx, `SELECT COALESCE(MAX(ts_ms), 0) FROM security_audit_log`).Scan(&ts)
	return ts
}
