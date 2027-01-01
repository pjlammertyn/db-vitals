package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func secureTempDir(t *testing.T) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestFailClosedValidation(t *testing.T) {
	dataDir := secureTempDir(t)

	// Default loopback passes with redaction on.
	cfg, err := Parse([]string{"--data-dir", dataDir})
	if err != nil {
		t.Fatalf("expected loopback config to pass, got: %v", err)
	}
	if !cfg.RedactLiterals {
		t.Fatal("expected RedactLiterals to default to true")
	}

	// Non-loopback without --allow-remote fails.
	if _, err := Parse([]string{"--data-dir", dataDir, "--addr", "0.0.0.0:8080"}); err == nil {
		t.Fatal("expected non-loopback without --allow-remote to fail")
	}

	// --allow-remote without TLS/auth/origin fails.
	if _, err := Parse([]string{"--data-dir", dataDir, "--addr", "0.0.0.0:8080", "--allow-remote"}); err == nil {
		t.Fatal("expected --allow-remote without TLS/auth/origin to fail")
	}

	// Short auth token fails.
	if _, err := Parse([]string{"--data-dir", dataDir, "--auth-token", "short"}); err == nil {
		t.Fatal("expected short auth token to fail")
	}

	// Wildcard origin fails.
	if _, err := Parse([]string{"--data-dir", dataDir, "--allowed-origin", "*"}); err == nil {
		t.Fatal("expected wildcard allowed-origin to fail")
	}

	// Non-loopback MCP addr fails.
	if _, err := Parse([]string{"--data-dir", dataDir, "--mcp-enabled", "--mcp-addr", "0.0.0.0:8081"}); err == nil {
		t.Fatal("expected non-loopback --mcp-addr to fail")
	}

	// Explicit --redact-literals=false without --unsafe-allow-raw-literals fails.
	if _, err := Parse([]string{"--data-dir", dataDir, "--redact-literals=false"}); err == nil {
		t.Fatal("expected --redact-literals=false without unsafe flag to fail")
	}

	// Explicit --unsafe-allow-raw-literals disables redaction.
	cfg, err = Parse([]string{"--data-dir", dataDir, "--unsafe-allow-raw-literals"})
	if err != nil {
		t.Fatalf("expected --unsafe-allow-raw-literals to succeed, got: %v", err)
	}
	if cfg.RedactLiterals {
		t.Fatal("expected RedactLiterals=false when --unsafe-allow-raw-literals set")
	}

	// Insecure data dir fails on Unix (Windows uses NTFS DACLs instead of POSIX mode bits).
	if runtime.GOOS != "windows" {
		badDir := filepath.Join(t.TempDir(), "world")
		if err := os.MkdirAll(badDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(badDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := Parse([]string{"--data-dir", badDir}); err == nil {
			t.Fatal("expected insecure data dir perms to fail")
		}
	}

	// Valid --data-key-env base64 32 bytes works.
	rawKey := []byte("0123456789abcdef0123456789abcdef")
	t.Setenv("TEST_DBV_KEY", base64.StdEncoding.EncodeToString(rawKey))
	cfg, err = Parse([]string{"--data-dir", dataDir, "--data-key-env", "TEST_DBV_KEY"})
	if err != nil {
		t.Fatalf("expected valid base64 data key to pass, got: %v", err)
	}
	if len(cfg.DataKey) != 32 {
		t.Fatalf("expected 32-byte key, got %d", len(cfg.DataKey))
	}

	// Invalid --data-key-env fails.
	t.Setenv("TEST_DBV_KEY", "not-32-bytes")
	if _, err := Parse([]string{"--data-dir", dataDir, "--data-key-env", "TEST_DBV_KEY"}); err == nil {
		t.Fatal("expected invalid data key to fail")
	}

	// Secret file resolution works.
	secFile := filepath.Join(t.TempDir(), "token.txt")
	longTok := strings.Repeat("a", 40)
	if err := os.WriteFile(secFile, []byte(longTok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DB_VITALS_AUTH_TOKEN", "")
	t.Setenv("DB_VITALS_AUTH_TOKEN_FILE", secFile)
	cfg, err = Parse([]string{"--data-dir", dataDir})
	if err != nil {
		t.Fatalf("expected *_FILE token to work, got: %v", err)
	}
	if cfg.AuthToken != longTok {
		t.Fatalf("token mismatch")
	}
	if cfg.AuthTokenFromFlag {
		t.Fatal("expected AuthTokenFromFlag=false when loaded from *_FILE")
	}

	// Passing --auth-token sets AuthTokenFromFlag.
	cfg, err = Parse([]string{"--data-dir", dataDir, "--auth-token", longTok})
	if err != nil {
		t.Fatalf("expected --auth-token flag parse to pass: %v", err)
	}
	if !cfg.AuthTokenFromFlag {
		t.Fatal("expected AuthTokenFromFlag=true when passed via CLI flag")
	}

	// Secret file with loose permissions fails on Unix (Windows uses NTFS DACLs).
	if runtime.GOOS != "windows" {
		worldFile := filepath.Join(t.TempDir(), "world.txt")
		if err := os.WriteFile(worldFile, []byte(longTok), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(worldFile, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Setenv("DB_VITALS_TARGET_BAD_PERM_FILE", worldFile)
		if _, err := ResolveSecret("DB_VITALS_TARGET_BAD_PERM"); err == nil {
			t.Fatal("expected 0644 secret file to be rejected")
		}
	}

	// Symlink secret file fails.
	linkFile := filepath.Join(t.TempDir(), "link.txt")
	if err := os.Symlink(secFile, linkFile); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DB_VITALS_TARGET_SYMLINK_FILE", linkFile)
	if _, err := ResolveSecret("DB_VITALS_TARGET_SYMLINK"); err == nil {
		t.Fatal("expected symlink secret file to be rejected")
	}

	// ResolveSecretWithPrefix rejects wrong prefix and reserved names.
	if _, err := ResolveSecretWithPrefix("DB_VITALS_AUTH_TOKEN", "DB_VITALS_NOTIFY_"); err == nil {
		t.Fatal("expected reserved env var to be rejected by ResolveSecretWithPrefix")
	}
}

func TestLoadBootstrapConfigTOMLAndJSON(t *testing.T) {
	dir := t.TempDir()

	// 1. Valid TOML with groups, multiple targets, schedules, and comments mentioning secret words.
	tomlPath := filepath.Join(dir, "targets.toml")
	tomlContent := `# Never put password or dsn or secret or auth_token here.
[[groups]]
id = "prod"
name = "Production"
description = "Primary databases"

[[targets]]
id = "prod-pg-01"
group_id = "prod"
name = "Prod PostgreSQL"
engine = "postgres"
platform = "onprem"
dsn_env_var = "DB_VITALS_TARGET_PG_DSN"
tls_mode = "verify-full"
host_telemetry_kind = "none"
poll_interval_s = 5
enabled = true

[[targets]]
id = "prod-mssql-01"
group_id = "prod"
name = "Prod SQL Server"
engine = "mssql"
dsn_env_var = "DB_VITALS_TARGET_MSSQL_DSN"
tls_mode = "require"
poll_interval_s = 10
enabled = false

[[schedules]]
target_id = "prod-pg-01"
collector_name = "index_stats"
enabled = true
interval_s = 3600
`
	if err := os.WriteFile(tomlPath, []byte(tomlContent), 0o600); err != nil {
		t.Fatal(err)
	}
	bc, err := LoadBootstrapConfig(tomlPath)
	if err != nil {
		t.Fatalf("expected valid TOML bootstrap config to pass, got: %v", err)
	}
	if len(bc.Groups) != 1 || bc.Groups[0].ID != "prod" {
		t.Fatalf("unexpected groups: %+v", bc.Groups)
	}
	if len(bc.Targets) != 2 || bc.Targets[0].ID != "prod-pg-01" || bc.Targets[1].ID != "prod-mssql-01" {
		t.Fatalf("unexpected targets: %+v", bc.Targets)
	}
	if bc.Targets[1].Enabled == nil || *bc.Targets[1].Enabled {
		t.Fatalf("expected prod-mssql-01 enabled=false")
	}
	if len(bc.Schedules) != 1 || bc.Schedules[0].CollectorName != "index_stats" {
		t.Fatalf("unexpected schedules: %+v", bc.Schedules)
	}

	// 2. Repo dev/targets.toml loads cleanly and defines both load simulator databases.
	devTOML := filepath.Join("..", "..", "..", "dev", "targets.toml")
	devBC, err := LoadBootstrapConfig(devTOML)
	if err != nil {
		t.Fatalf("expected dev/targets.toml to load cleanly, got: %v", err)
	}
	if len(devBC.Groups) != 1 || devBC.Groups[0].ID != "dev-sim" {
		t.Fatalf("expected group dev-sim in dev/targets.toml, got: %+v", devBC.Groups)
	}
	if len(devBC.Targets) != 2 {
		t.Fatalf("expected 2 targets in dev/targets.toml, got %d", len(devBC.Targets))
	}
	pg, mssql := devBC.Targets[0], devBC.Targets[1]
	if pg.ID != "local-pagila" || pg.Engine != "postgres" || pg.DSNEnvVar != "DB_VITALS_TARGET_PG_DSN" || pg.TLSMode != "require" {
		t.Fatalf("unexpected local-pagila target: %+v", pg)
	}
	if mssql.ID != "local-northwind" || mssql.Engine != "mssql" || mssql.DSNEnvVar != "DB_VITALS_TARGET_MSSQL_DSN" || mssql.TLSMode != "trust-cert-unsafe" {
		t.Fatalf("unexpected local-northwind target: %+v", mssql)
	}

	// 3. Reject TOML containing forbidden secret keys.
	for _, key := range []string{"password", "dsn", "secret", "auth_token", "private_key"} {
		badPath := filepath.Join(dir, "bad-"+key+".toml")
		bad := "[[targets]]\nid = \"t1\"\nname = \"T1\"\nengine = \"postgres\"\ndsn_env_var = \"DB_VITALS_TARGET_PG_DSN\"\n" + key + " = \"nope\"\n"
		if err := os.WriteFile(badPath, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadBootstrapConfig(badPath); err == nil || !strings.Contains(err.Error(), "plaintext secrets") {
			t.Fatalf("expected forbidden key %q to fail with plaintext secrets error, got: %v", key, err)
		}
	}

	// 4. Reject TOML with unknown fields.
	unknownPath := filepath.Join(dir, "unknown.toml")
	unknown := "[[targets]]\nid = \"t1\"\nname = \"T1\"\nengine = \"postgres\"\ndsn_env_var = \"DB_VITALS_TARGET_PG_DSN\"\nunknown_field = true\n"
	if err := os.WriteFile(unknownPath, []byte(unknown), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBootstrapConfig(unknownPath); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("expected unknown TOML field to fail, got: %v", err)
	}

	// 5. Reject TOML with invalid dsn_env_var prefix.
	badPrefixPath := filepath.Join(dir, "bad-prefix.toml")
	badPrefix := "[[targets]]\nid = \"t1\"\nname = \"T1\"\nengine = \"postgres\"\ndsn_env_var = \"PG_DSN\"\n"
	if err := os.WriteFile(badPrefixPath, []byte(badPrefix), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBootstrapConfig(badPrefixPath); err == nil || !strings.Contains(err.Error(), "dsn_env_var") {
		t.Fatalf("expected invalid dsn_env_var prefix to fail, got: %v", err)
	}

	// 6. Legacy JSON bootstrap config continues to work and rejects forbidden keys / unknown fields.
	jsonPath := filepath.Join(dir, "targets.json")
	jsonOK := `{"groups":[{"id":"g1","name":"Group 1"}],"targets":[{"id":"t1","group_id":"g1","name":"T1","engine":"postgres","dsn_env_var":"DB_VITALS_TARGET_PG_DSN","enabled":true}]}`
	if err := os.WriteFile(jsonPath, []byte(jsonOK), 0o600); err != nil {
		t.Fatal(err)
	}
	if jbc, err := LoadBootstrapConfig(jsonPath); err != nil || len(jbc.Targets) != 1 {
		t.Fatalf("expected valid JSON bootstrap config to pass, got bc=%+v err=%v", jbc, err)
	}

	badJSONSecret := filepath.Join(dir, "bad-secret.json")
	if err := os.WriteFile(badJSONSecret, []byte(`{"targets":[{"id":"t1","name":"T1","engine":"postgres","dsn_env_var":"DB_VITALS_TARGET_PG_DSN","password":"x"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBootstrapConfig(badJSONSecret); err == nil {
		t.Fatal("expected JSON with forbidden secret key to fail")
	}

	badJSONUnknown := filepath.Join(dir, "bad-unknown.json")
	if err := os.WriteFile(badJSONUnknown, []byte(`{"targets":[{"id":"t1","name":"T1","engine":"postgres","dsn_env_var":"DB_VITALS_TARGET_PG_DSN","bogus":1}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBootstrapConfig(badJSONUnknown); err == nil {
		t.Fatal("expected JSON with unknown field to fail")
	}
}
