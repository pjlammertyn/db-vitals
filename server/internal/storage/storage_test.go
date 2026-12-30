package storage

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"db-vitals/server/internal/security"
)

func TestStoreSchemaEncryptionAuditAndParquet(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, cipher)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	ctx := context.Background()
	tmpls, err := s.ListAlarmTemplates(ctx)
	if err != nil || len(tmpls) == 0 {
		t.Fatalf("expected seeded default alarm template, got %v err=%v", tmpls, err)
	}

	// File perms enforced at 0600.
	info, err := os.Stat(s.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("expected 0600 db file perms, got %04o", info.Mode().Perm())
	}

	// Target CRUD.
	tgt, err := s.CreateTarget(ctx, Target{
		ID:        "prod-pg-1",
		Name:      "Prod PG",
		Engine:    "postgres",
		DSNEnvVar: "DB_VITALS_TARGET_PG_DSN",
		Enabled:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if tgt.TLSMode != "verify-full" {
		t.Fatalf("expected verify-full default tls_mode, got %q", tgt.TLSMode)
	}

	// Encrypted SQL text roundtrip.
	if err := s.UpsertSQLText(ctx, tgt.ID, "abc123", "SELECT * FROM t WHERE x = ?", "app"); err != nil {
		t.Fatal(err)
	}
	entry, err := s.GetSQLText(ctx, tgt.ID, "abc123")
	if err != nil || entry.SQLText != "SELECT * FROM t WHERE x = ?" {
		t.Fatalf("sql roundtrip failed: %v %v", entry, err)
	}
	// Verify raw SQLite value is encrypted.
	var raw string
	if err := s.DB.QueryRow(`SELECT sql_text FROM sql_dictionary WHERE target_id=?`, tgt.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if raw == entry.SQLText {
		t.Fatal("expected sql_text to be encrypted at rest")
	}

	// Audit logger writes both SQLite and JSONL.
	auditPath := filepath.Join(dir, "audit.jsonl")
	al, err := NewAuditLogger(s, auditPath)
	if err != nil {
		t.Fatal(err)
	}
	al.Record("token", "127.0.0.1", "target_created", "target", tgt.ID, "ok", `{}`)
	_ = al.Close()
	logs, err := s.QueryAuditLog(ctx, 0, 0, "target_created", "ok", 10)
	if err != nil || len(logs) != 1 {
		t.Fatalf("expected 1 audit log row, got %d err=%v", len(logs), err)
	}
	if _, err := os.Stat(auditPath); err != nil {
		t.Fatal(err)
	}

	// ASH ring buffer + flush + Parquet query.
	now := time.Now().UnixMilli()
	s.Parquet.AddASHSamples(tgt.ID, []AshSample{{TsMs: now, SessionID: 12, WaitCategory: "CPU", WaitEvent: "CPU", DatabaseName: "app"}})
	if err := s.Parquet.FlushASH(); err != nil {
		t.Fatal(err)
	}
	ash, err := s.Parquet.QueryASH(tgt.ID, now-1000, now+1000)
	if err != nil || len(ash) != 1 {
		t.Fatalf("expected 1 ASH sample, got %d err=%v", len(ash), err)
	}

	// Snapshot compaction moves rows older than 60m to Parquet.
	oldTs := now - 2*3600*1000
	if _, err := s.InsertSnapshot(ctx, Snapshot{TargetID: tgt.ID, TsMs: oldTs, CPUPct: 44.5, MemUsedPct: 60.0, PayloadJSON: "{}"}); err != nil {
		t.Fatal(err)
	}
	compactor := NewCompactor(s, 90, nil)
	n, err := compactor.CompactSnapshots(ctx)
	if err != nil || n != 1 {
		t.Fatalf("expected 1 compacted snapshot, got %d err=%v", n, err)
	}
	hist, res, err := s.QuerySnapshotHistory(ctx, tgt.ID, oldTs-60000, oldTs+60000, "raw")
	if err != nil || len(hist) != 1 || res != "raw" {
		t.Fatalf("expected compacted snapshot in history, got %v res=%s err=%v", hist, res, err)
	}

	// Raw history > 6h must be rejected.
	if _, _, err := s.QuerySnapshotHistory(ctx, tgt.ID, now-8*3600*1000, now, "raw"); err == nil {
		t.Fatal("expected >6h raw history query to be rejected")
	}
}
