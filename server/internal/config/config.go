package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"db-vitals/server/internal/security"
)

const Version = "1.0.0"

// Config holds all validated runtime settings for db-vitals-server.
type Config struct {
	Addr                   string
	AllowedOrigin          string
	DataDir                string
	AuditLog               string
	DataKeyEnv             string
	ConfigFile             string
	RetentionDays          int
	AllowRemote            bool
	AuthToken              string `json:"-"`
	TLSCert                string
	TLSKey                 string
	MTLSCA                 string
	RateLimitRPS           int
	MaxBodyBytes           int64
	MaxSSEClients          int
	WebhookAllowlist       []string
	RedactLiterals         bool
	UnsafeAllowRawLiterals bool
	MCPEnabled             bool
	MCPAddr                string
	MCPStdio               bool
	LogLevel               string

	// Derived / resolved secret material (never serialized or logged).
	DataKey           []byte `json:"-"`
	AuthMode          string
	AuthTokenFromFlag bool
	BootstrapConfig   *BootstrapConfig
	ExplicitNoRedact  bool
	ExplicitRedact    bool
}

// BootstrapConfig holds non-secret startup definitions from --config-file.
type BootstrapConfig struct {
	Groups    []BootstrapGroup    `json:"groups"`
	Targets   []BootstrapTarget   `json:"targets"`
	Schedules []BootstrapSchedule `json:"schedules"`
}

type BootstrapGroup struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

type BootstrapTarget struct {
	ID                 string `json:"id"`
	GroupID            string `json:"group_id"`
	Name               string `json:"name"`
	Engine             string `json:"engine"`
	Platform           string `json:"platform"`
	DSNEnvVar          string `json:"dsn_env_var"`
	TLSMode            string `json:"tls_mode"`
	HostTelemetryKind  string `json:"host_telemetry_kind"`
	HostEndpoint       string `json:"host_endpoint"`
	HostCredEnvVar     string `json:"host_cred_env_var"`
	HostKeyFingerprint string `json:"host_key_fingerprint"`
	PollIntervalS      int    `json:"poll_interval_s"`
	Enabled            *bool  `json:"enabled"`
}

type BootstrapSchedule struct {
	TargetID      string  `json:"target_id"`
	CollectorName string  `json:"collector_name"`
	Enabled       *bool   `json:"enabled"`
	IntervalS     int     `json:"interval_s"`
	RunAtHHMM     *string `json:"run_at_hhmm"`
	SpreadMaxM    int     `json:"spread_max_m"`
	TimeoutMs     int     `json:"timeout_ms"`
}

// Parse parses CLI flags and environment variables into a Config and validates it.
func Parse(args []string) (*Config, error) {
	fs := flag.NewFlagSet("db-vitals-server", flag.ContinueOnError)
	cfg := &Config{}
	var webhookAllowlist string

	fs.StringVar(&cfg.Addr, "addr", "127.0.0.1:8080", "Bind address")
	fs.StringVar(&cfg.AllowedOrigin, "allowed-origin", "", "Exact frontend origin allowed for CORS (never '*')")
	fs.StringVar(&cfg.DataDir, "data-dir", "./data", "Directory for SQLite DB & Parquet files (enforced 0700)")
	fs.StringVar(&cfg.AuditLog, "audit-log", "", "Append-only JSONL security audit log path (default <data-dir>/audit.jsonl)")
	fs.StringVar(&cfg.DataKeyEnv, "data-key-env", "", "Optional env var holding 32-byte key for AES-256-GCM at-rest encryption")
	fs.StringVar(&cfg.ConfigFile, "config-file", "", "Optional YAML/JSON bootstrap file for targets, groups, and schedules (no secrets)")
	fs.IntVar(&cfg.RetentionDays, "retention-days", 90, "Days to retain Parquet history & rollups")
	fs.BoolVar(&cfg.AllowRemote, "allow-remote", false, "Allow non-loopback bind (requires TLS + auth/mTLS + exact --allowed-origin)")
	fs.StringVar(&cfg.AuthToken, "auth-token", "", "Bearer token >= 32 bytes (prefer DB_VITALS_AUTH_TOKEN or DB_VITALS_AUTH_TOKEN_FILE)")
	fs.StringVar(&cfg.TLSCert, "tls-cert", "", "Path to TLS server certificate PEM")
	fs.StringVar(&cfg.TLSKey, "tls-key", "", "Path to TLS server private key PEM")
	fs.StringVar(&cfg.MTLSCA, "mtls-ca", "", "Path to CA PEM for mutual TLS client certificate verification")
	fs.IntVar(&cfg.RateLimitRPS, "rate-limit-rps", 20, "Per-IP API rate limit requests/sec")
	fs.Int64Var(&cfg.MaxBodyBytes, "max-body-bytes", 1048576, "Maximum HTTP request body size in bytes")
	fs.IntVar(&cfg.MaxSSEClients, "max-sse-clients", 50, "Maximum concurrent SSE client streams")
	fs.StringVar(&webhookAllowlist, "webhook-allowlist", "", "Comma-separated CIDRs/hosts permitted for internal RFC1918 webhooks")
	fs.BoolVar(&cfg.RedactLiterals, "redact-literals", true, "Strip string/numeric/param literals across SQL, plans, repro, deadlocks & MCP")
	fs.BoolVar(&cfg.UnsafeAllowRawLiterals, "unsafe-allow-raw-literals", false, "Explicit opt-out to disable literal redaction")
	fs.BoolVar(&cfg.MCPEnabled, "mcp-enabled", false, "Enable built-in read-only MCP server over loopback HTTP/SSE")
	fs.StringVar(&cfg.MCPAddr, "mcp-addr", "127.0.0.1:8081", "Loopback bind address for MCP HTTP/SSE")
	fs.BoolVar(&cfg.MCPStdio, "mcp-stdio", false, "Run built-in read-only MCP server over stdio")
	fs.StringVar(&cfg.LogLevel, "log-level", "info", "Log level: debug|info|warn|error")

	if err := fs.Parse(args); err != nil {
		return nil, err
	}

	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "redact-literals":
			if cfg.RedactLiterals {
				cfg.ExplicitRedact = true
			} else {
				cfg.ExplicitNoRedact = true
			}
		case "auth-token":
			if cfg.AuthToken != "" {
				cfg.AuthTokenFromFlag = true
			}
		}
	})

	if webhookAllowlist != "" {
		for _, item := range strings.Split(webhookAllowlist, ",") {
			if t := strings.TrimSpace(item); t != "" {
				cfg.WebhookAllowlist = append(cfg.WebhookAllowlist, t)
			}
		}
	}

	if cfg.AuthToken == "" {
		tok, err := ResolveSecret("DB_VITALS_AUTH_TOKEN")
		if err != nil {
			return nil, err
		}
		cfg.AuthToken = tok
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Validate enforces all fail-closed startup invariants from docs/configuration.md §3.
func (c *Config) Validate() error {
	if c.ExplicitNoRedact && !c.UnsafeAllowRawLiterals {
		return errors.New("disabling --redact-literals requires explicit --unsafe-allow-raw-literals")
	}
	if c.ExplicitRedact && c.UnsafeAllowRawLiterals {
		return errors.New("conflicting flags: --redact-literals=true and --unsafe-allow-raw-literals cannot both be set")
	}
	if c.UnsafeAllowRawLiterals {
		c.RedactLiterals = false
	}

	if c.RetentionDays < 1 || c.RetentionDays > 3650 {
		return fmt.Errorf("invalid --retention-days %d: must be between 1 and 3650", c.RetentionDays)
	}
	if c.RateLimitRPS < 1 {
		return fmt.Errorf("invalid --rate-limit-rps %d: must be >= 1", c.RateLimitRPS)
	}
	if c.MaxBodyBytes < 1024 {
		return fmt.Errorf("invalid --max-body-bytes %d: must be >= 1024", c.MaxBodyBytes)
	}
	if c.MaxSSEClients < 1 {
		return fmt.Errorf("invalid --max-sse-clients %d: must be >= 1", c.MaxSSEClients)
	}

	switch strings.ToLower(c.LogLevel) {
	case "debug", "info", "warn", "error":
		c.LogLevel = strings.ToLower(c.LogLevel)
	default:
		return fmt.Errorf("invalid --log-level %q: must be debug|info|warn|error", c.LogLevel)
	}

	if c.AuthToken != "" && len(c.AuthToken) < 32 {
		return fmt.Errorf("auth token must be at least 32 bytes (got %d)", len(c.AuthToken))
	}

	if (c.TLSCert != "") != (c.TLSKey != "") {
		return errors.New("--tls-cert and --tls-key must both be provided together")
	}

	if !c.MCPStdio {
		loopback, err := IsLoopbackAddr(c.Addr)
		if err != nil {
			return fmt.Errorf("invalid --addr %q: %w", c.Addr, err)
		}
		if !loopback && !c.AllowRemote {
			return fmt.Errorf("refusing non-loopback --addr %q without --allow-remote", c.Addr)
		}
		if c.AllowRemote {
			if c.TLSCert == "" || c.TLSKey == "" {
				return errors.New("--allow-remote requires HTTPS (--tls-cert and --tls-key)")
			}
			if c.AuthToken == "" && c.MTLSCA == "" {
				return errors.New("--allow-remote requires authentication (--auth-token/DB_VITALS_AUTH_TOKEN or --mtls-ca)")
			}
			if c.AllowedOrigin == "" {
				return errors.New("--allow-remote requires an exact --allowed-origin")
			}
		}
	}

	if c.AllowedOrigin != "" {
		if err := ValidateExactOrigin(c.AllowedOrigin); err != nil {
			return fmt.Errorf("invalid --allowed-origin %q: %w", c.AllowedOrigin, err)
		}
	}

	if c.MCPEnabled {
		if c.MCPStdio {
			return errors.New("--mcp-enabled and --mcp-stdio are mutually exclusive")
		}
		loopback, err := IsLoopbackAddr(c.MCPAddr)
		if err != nil {
			return fmt.Errorf("invalid --mcp-addr %q: %w", c.MCPAddr, err)
		}
		if !loopback {
			return fmt.Errorf("refusing non-loopback --mcp-addr %q: MCP HTTP/SSE must bind to loopback", c.MCPAddr)
		}
	}

	// Derive auth mode label.
	switch {
	case c.AuthToken != "" && c.MTLSCA != "":
		c.AuthMode = "token+mtls"
	case c.MTLSCA != "":
		c.AuthMode = "mtls"
	case c.AuthToken != "":
		c.AuthMode = "token"
	default:
		c.AuthMode = "loopback"
	}

	// Validate/prepare data directory (fail closed if existing dir has group/world bits).
	if c.DataDir == "" {
		return errors.New("--data-dir must not be empty")
	}
	absDataDir, err := filepath.Abs(c.DataDir)
	if err != nil {
		return fmt.Errorf("resolve --data-dir: %w", err)
	}
	c.DataDir = absDataDir
	if info, err := os.Stat(c.DataDir); err == nil {
		if !info.IsDir() {
			return fmt.Errorf("--data-dir %q exists and is not a directory", c.DataDir)
		}
		if info.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("--data-dir %q has insecure permissions %04o; expected 0700 (no group/world access)", c.DataDir, info.Mode().Perm())
		}
	} else if os.IsNotExist(err) {
		if err := os.MkdirAll(c.DataDir, 0o700); err != nil {
			return fmt.Errorf("create --data-dir: %w", err)
		}
		if err := os.Chmod(c.DataDir, 0o700); err != nil { // #nosec G302 -- directory requires 0700 traverse bit per spec 06 §4
			return fmt.Errorf("chmod --data-dir: %w", err)
		}
	} else {
		return fmt.Errorf("stat --data-dir: %w", err)
	}

	if c.AuditLog == "" {
		c.AuditLog = filepath.Join(c.DataDir, "audit.jsonl")
	} else {
		absAudit, err := filepath.Abs(c.AuditLog)
		if err != nil {
			return fmt.Errorf("resolve --audit-log: %w", err)
		}
		c.AuditLog = absAudit
	}

	// Resolve optional AES-256-GCM encryption key.
	if c.DataKeyEnv != "" {
		rawKey, err := ResolveSecret(c.DataKeyEnv)
		if err != nil {
			return fmt.Errorf("resolve --data-key-env %q: %w", c.DataKeyEnv, err)
		}
		key, err := DecodeDataKey(rawKey)
		if err != nil {
			return fmt.Errorf("invalid encryption key in %q: %w", c.DataKeyEnv, err)
		}
		c.DataKey = key
	}

	if c.ConfigFile != "" {
		bc, err := LoadBootstrapConfig(c.ConfigFile)
		if err != nil {
			return fmt.Errorf("load --config-file %q: %w", c.ConfigFile, err)
		}
		c.BootstrapConfig = bc
	}

	return nil
}

// ResolveSecretWithPrefix validates envName against requiredPrefix before resolving it.
func ResolveSecretWithPrefix(envName, requiredPrefix string) (string, error) {
	if envName == "" {
		return "", nil
	}
	if err := security.ValidateSecretEnvVar(envName, requiredPrefix); err != nil {
		return "", err
	}
	return ResolveSecret(envName)
}

// ResolveSecret loads a secret from envName or <envName>_FILE. Missing vars return "".
// Secret files must be regular files (no symlinks) with no group/world permissions (0600 or stricter).
func ResolveSecret(envName string) (string, error) {
	if envName == "" {
		return "", nil
	}
	if v, ok := os.LookupEnv(envName); ok && v != "" {
		return v, nil
	}
	fileEnv := envName + "_FILE"
	if path, ok := os.LookupEnv(fileEnv); ok && path != "" {
		cleanPath := filepath.Clean(path)
		info, err := os.Lstat(cleanPath)
		if err != nil {
			return "", fmt.Errorf("stat %s (%s): %w", fileEnv, cleanPath, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("refusing symlink secret file %s (%s)", fileEnv, cleanPath)
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("secret file %s (%s) must be a regular file", fileEnv, cleanPath)
		}
		if info.Mode().Perm()&0o077 != 0 {
			return "", fmt.Errorf("secret file %s (%s) has insecure permissions %04o; expected 0600 or stricter", fileEnv, cleanPath, info.Mode().Perm())
		}
		b, err := os.ReadFile(cleanPath) // #nosec G304 -- operator-provided secret file path checked for symlink/type/mode
		if err != nil {
			return "", fmt.Errorf("read %s (%s): %w", fileEnv, cleanPath, err)
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	}
	return "", nil
}

// DecodeDataKey parses a 32-byte key from raw bytes or standard/URL/raw base64.
func DecodeDataKey(raw string) ([]byte, error) {
	if raw == "" {
		return nil, errors.New("key is empty")
	}
	if len(raw) == 32 {
		return []byte(raw), nil
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if decoded, err := enc.DecodeString(strings.TrimSpace(raw)); err == nil && len(decoded) == 32 {
			return decoded, nil
		}
	}
	return nil, errors.New("must be exactly 32 raw bytes or base64 encoding 32 bytes")
}

// IsLoopbackAddr reports whether host:port binds strictly to a loopback IP or localhost.
func IsLoopbackAddr(addr string) (bool, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return false, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return false, fmt.Errorf("invalid port %q", portStr)
	}
	if strings.EqualFold(host, "localhost") {
		return true, nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false, nil
	}
	return ip.IsLoopback(), nil
}

// ValidateExactOrigin verifies origin is a valid http(s)://host[:port] origin and never "*".
func ValidateExactOrigin(origin string) error {
	if origin == "*" || strings.Contains(origin, "*") {
		return errors.New("wildcard origins are prohibited")
	}
	u, err := url.Parse(origin)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("scheme must be http or https")
	}
	if u.Host == "" {
		return errors.New("missing host")
	}
	if u.Path != "" && u.Path != "/" {
		return errors.New("origin must not contain a path")
	}
	if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return errors.New("origin must not contain userinfo, query, or fragment")
	}
	return nil
}

// LoadBootstrapConfig reads a JSON bootstrap configuration file and rejects embedded secret keys.
func LoadBootstrapConfig(path string) (*BootstrapConfig, error) {
	cleanPath := filepath.Clean(path)
	data, err := os.ReadFile(cleanPath) // #nosec G304 -- operator-provided bootstrap config file
	if err != nil {
		return nil, err
	}
	lower := strings.ToLower(string(data))
	for _, forbidden := range []string{`"password"`, `"dsn":`, `"secret":`, `"auth_token"`} {
		if strings.Contains(lower, forbidden) {
			return nil, fmt.Errorf("bootstrap config must not contain plaintext secrets (%s)", forbidden)
		}
	}
	var bc BootstrapConfig
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&bc); err != nil {
		return nil, fmt.Errorf("decode bootstrap JSON config: %w", err)
	}
	return &bc, nil
}
