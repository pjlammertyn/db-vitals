package collectors

import (
	"context"
	"strings"
	"testing"

	"db-vitals/server/internal/storage"
)

func TestEnforcePGReadOnlyDSNOverridesTLS(t *testing.T) {
	got, err := enforcePGReadOnlyDSN("postgres://reader:pw@db.example:5432/app?sslmode=disable&default_transaction_read_only=off", "verify-full")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(got, "sslmode=verify-full") || strings.Contains(got, "sslmode=disable") {
		t.Fatalf("expected sslmode overridden to verify-full, got %s", got)
	}
	if !strings.Contains(got, "default_transaction_read_only=on") || strings.Contains(got, "default_transaction_read_only=off") {
		t.Fatalf("expected default_transaction_read_only=on, got %s", got)
	}

	// Keyword/value DSN overrides sslmode=disable and default_transaction_read_only=off.
	kv, err := enforcePGReadOnlyDSN("host=db.example port=5432 user=reader dbname=app sslmode=disable default_transaction_read_only=off", "verify-full")
	if err != nil {
		t.Fatalf("unexpected error on kv DSN: %v", err)
	}
	if !strings.Contains(kv, "sslmode=verify-full") || strings.Contains(kv, "sslmode=disable") {
		t.Fatalf("expected kv sslmode overridden, got %s", kv)
	}
	if !strings.Contains(kv, "default_transaction_read_only=on") || strings.Contains(kv, "default_transaction_read_only=off") {
		t.Fatalf("expected kv read_only overridden, got %s", kv)
	}

	// Invalid URL fails closed.
	if _, err := enforcePGReadOnlyDSN("postgres://[::1", "verify-full"); err == nil {
		t.Fatal("expected invalid URL DSN to fail closed")
	}
}

func TestEnforceMSSQLReadOnlyDSNOverridesTLSAndIntent(t *testing.T) {
	u, err := enforceMSSQLReadOnlyDSN("sqlserver://reader:pw@sql.example:1433?ApplicationIntent=ReadWrite&encrypt=disable&TrustServerCertificate=true", "verify-full")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{"ApplicationIntent=ReadOnly", "encrypt=true", "TrustServerCertificate=false"} {
		if !strings.Contains(u, want) {
			t.Errorf("expected %q in %s", want, u)
		}
	}
	if strings.Contains(u, "ReadWrite") || strings.Contains(u, "encrypt=disable") || strings.Contains(u, "TrustServerCertificate=true") {
		t.Fatalf("insecure DSN settings survived: %s", u)
	}

	kv, err := enforceMSSQLReadOnlyDSN("server=sql.example;user id=reader;ApplicationIntent=ReadWrite;encrypt=false;TrustServerCertificate=true", "verify-full")
	if err != nil {
		t.Fatalf("unexpected error on kv DSN: %v", err)
	}
	for _, want := range []string{"ApplicationIntent=ReadOnly", "encrypt=true", "TrustServerCertificate=false"} {
		if !strings.Contains(kv, want) {
			t.Errorf("expected %q in %s", want, kv)
		}
	}
	if strings.Contains(kv, "ReadWrite") || strings.Contains(kv, "encrypt=false") || strings.Contains(kv, "TrustServerCertificate=true") {
		t.Fatalf("insecure kv DSN settings survived: %s", kv)
	}

	// Explicit trust-cert-unsafe still keeps encrypt=true and ReadOnly.
	unsafe, err := enforceMSSQLReadOnlyDSN("server=sql.example;ApplicationIntent=ReadWrite", "trust-cert-unsafe")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(unsafe, "ApplicationIntent=ReadOnly") || !strings.Contains(unsafe, "encrypt=true") || !strings.Contains(unsafe, "TrustServerCertificate=true") {
		t.Fatalf("unexpected trust-cert-unsafe DSN: %s", unsafe)
	}
}

func TestHostTelemetrySSRFBlocked(t *testing.T) {
	ctx := context.Background()
	for _, ep := range []string{"https://127.0.0.1:5986/wsman", "https://169.254.169.254/latest/meta-data/"} {
		_, err := CollectHostTelemetry(ctx, storage.Target{
			HostTelemetryKind: "windows_winrm",
			HostEndpoint:      ep,
		}, nil)
		if err == nil {
			t.Errorf("expected SSRF host telemetry endpoint %q to be blocked", ep)
		}
	}

	_, err := CollectHostTelemetry(ctx, storage.Target{
		HostTelemetryKind:  "linux_ssh",
		HostEndpoint:       "127.0.0.1:22",
		HostCredEnvVar:     "DB_VITALS_AUTH_TOKEN",
		HostKeyFingerprint: "SHA256:dummy",
	}, nil)
	if err == nil {
		t.Fatal("expected reserved host_cred_env_var to be rejected for linux_ssh")
	}
}

func TestEnforceDSNAppNameTagging(t *testing.T) {
	pgURL, err := enforcePGReadOnlyDSN("postgres://reader:pw@db.example:5432/app?application_name=custom", "verify-full")
	if err != nil {
		t.Fatalf("pg url: %v", err)
	}
	if !strings.Contains(pgURL, "application_name=db-vitals") || strings.Contains(pgURL, "application_name=custom") {
		t.Fatalf("expected PG URL application_name=db-vitals, got %s", pgURL)
	}

	pgKV, err := enforcePGReadOnlyDSN("host=db.example port=5432 user=reader dbname=app application_name=custom", "verify-full")
	if err != nil {
		t.Fatalf("pg kv: %v", err)
	}
	if !strings.Contains(pgKV, "application_name=db-vitals") || strings.Contains(pgKV, "application_name=custom") {
		t.Fatalf("expected PG KV application_name=db-vitals, got %s", pgKV)
	}

	msURL, err := enforceMSSQLReadOnlyDSN("sqlserver://reader:pw@sql.example:1433?app+name=custom", "verify-full")
	if err != nil {
		t.Fatalf("mssql url: %v", err)
	}
	if !strings.Contains(msURL, "app+name=db-vitals") || strings.Contains(msURL, "custom") {
		t.Fatalf("expected MSSQL URL app+name=db-vitals, got %s", msURL)
	}

	msKV, err := enforceMSSQLReadOnlyDSN("server=sql.example;user id=reader;application name=custom", "verify-full")
	if err != nil {
		t.Fatalf("mssql kv: %v", err)
	}
	if !strings.Contains(msKV, "app name=db-vitals") || strings.Contains(msKV, "custom") {
		t.Fatalf("expected MSSQL KV app name=db-vitals, got %s", msKV)
	}

	msUnsafe, err := enforceMSSQLReadOnlyDSN("server=sql.example;ApplicationIntent=ReadWrite", "trust-cert-unsafe")
	if err != nil {
		t.Fatalf("mssql unsafe: %v", err)
	}
	if !strings.Contains(msUnsafe, "app name=db-vitals") {
		t.Fatalf("expected MSSQL trust-cert-unsafe app name=db-vitals, got %s", msUnsafe)
	}
}
