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
