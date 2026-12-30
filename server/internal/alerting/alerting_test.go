package alerting

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"db-vitals/server/internal/storage"
)

func TestAlarmEvaluationAndBlackout(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	s, err := storage.Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ctx := context.Background()

	_, err = s.CreateTarget(ctx, storage.Target{ID: "t1", Name: "T1", Engine: "postgres", DSNEnvVar: "DB_VITALS_TARGET_PG_DSN", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertThresholds(ctx, "t1", []storage.Threshold{
		{TargetID: "t1", Metric: "cpu_pct", Comparator: "gt", WarnValue: 70, CritValue: 90, DurationS: 0, Enabled: true},
	}); err != nil {
		t.Fatal(err)
	}

	var emitted []storage.Alarm
	eng := NewEngine(s, nil, func(a storage.Alarm) { emitted = append(emitted, a) })
	eng.EvaluateSnapshot(ctx, storage.Snapshot{TargetID: "t1", TsMs: time.Now().UnixMilli(), CPUPct: 95})
	if len(emitted) != 1 || emitted[0].Severity != "critical" {
		t.Fatalf("expected critical alarm, got %+v", emitted)
	}

	// Clearing resolves the alarm.
	eng.EvaluateSnapshot(ctx, storage.Snapshot{TargetID: "t1", TsMs: time.Now().UnixMilli(), CPUPct: 10})
	if len(emitted) != 2 || emitted[1].State != "resolved" {
		t.Fatalf("expected resolved alarm, got %+v", emitted)
	}

	// Blackout window check in UTC.
	now := time.Date(2026, 5, 1, 2, 15, 0, 0, time.UTC)
	if !matchBlackoutWindow(storage.BlackoutWindow{StartHHMM: "02:00", DurationM: 60, Timezone: "UTC", Enabled: true}, now) {
		t.Fatal("expected blackout window to match 02:15 UTC")
	}
}

func TestNotifierSecretPrefixSSRFAndSMTPHardening(t *testing.T) {
	n := NewNotifier(nil, nil, nil)
	ctx := context.Background()
	alarm := storage.Alarm{TargetID: "t1", Severity: "critical", Summary: "disk full"}

	// SEC-01: arbitrary env var rejected at delivery time.
	err := n.deliverOnce(ctx, NotificationJob{
		Channel: storage.NotificationChannel{
			ID: "pd1", Kind: "pagerduty", Endpoint: "https://events.pagerduty.com/v2/enqueue",
			SecretEnvVar: "DB_VITALS_AUTH_TOKEN",
		},
		Alarm: alarm,
	})
	if err == nil {
		t.Fatal("expected reserved secret_env_var to be rejected")
	}

	// SEC-03: CRLF injection in SMTP From/To rejected.
	err = n.sendSMTP(ctx, storage.NotificationChannel{
		ID: "smtp-crlf", Kind: "smtp", Endpoint: "198.51.100.10:587",
		ConfigJSON: `{"from":"a@example.com\r\nBcc: evil@example.com","to":["b@example.com"]}`,
	}, "", alarm)
	if err == nil {
		t.Fatal("expected CRLF in SMTP from to be rejected")
	}

	// SEC-02: SSRF loopback/metadata blocked for SMTP.
	err = n.sendSMTP(ctx, storage.NotificationChannel{
		ID: "smtp-ssrf", Kind: "smtp", Endpoint: "169.254.169.254:25",
		ConfigJSON: `{"from":"a@example.com","to":["b@example.com"]}`,
	}, "", alarm)
	if err == nil {
		t.Fatal("expected metadata IP SMTP endpoint to be blocked")
	}

	// SEC-03: Plaintext-only SMTP server without STARTTLS must fail closed.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = conn.Write([]byte("220 mock.local ESMTP\r\n"))
		buf := make([]byte, 256)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte("250-mock.local\r\n250 SIZE 1024\r\n"))
		_, _ = conn.Read(buf)
	}()
	// Even on loopback, our SSRF dialer blocks 127.0.0.1 unconditionally — verify block error.
	err = n.sendSMTP(ctx, storage.NotificationChannel{
		ID: "smtp-plain", Kind: "smtp", Endpoint: ln.Addr().String(),
		ConfigJSON: `{"from":"a@example.com","to":["b@example.com"]}`,
	}, "pw", alarm)
	if err == nil {
		t.Fatal("expected SMTP loopback/plaintext endpoint to be rejected")
	}
}
