package security

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRedactSQL(t *testing.T) {
	in := "SELECT * FROM users WHERE email = 'alice@example.com' AND name = N'O''Brien' AND id = 42 AND score = 3.14e-2 AND bin = 0xDEADBEEF AND gid = 123e4567-e89b-12d3-a456-426614174000 AND body = $$secret text$$"
	out := RedactSQL(in)
	for _, forbidden := range []string{"alice@example.com", "O''Brien", "42", "3.14e-2", "DEADBEEF", "123e4567-e89b-12d3-a456-426614174000", "secret text"} {
		if strings.Contains(out, forbidden) {
			t.Errorf("redacted SQL still contains %q: %s", forbidden, out)
		}
	}
}

func TestCipherRoundTrip(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	c, err := NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := c.Encrypt("t1|sql|h1", "SELECT 1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, "enc:v1:") {
		t.Fatalf("unexpected prefix: %s", enc)
	}
	dec, err := c.Decrypt("t1|sql|h1", enc)
	if err != nil || dec != "SELECT 1" {
		t.Fatalf("decrypt mismatch: %q %v", dec, err)
	}
	if _, err := c.Decrypt("t1|sql|other", enc); err == nil {
		t.Fatal("expected AAD mismatch to fail")
	}
}

func TestSSRFBlocking(t *testing.T) {
	allow := ParseSSRFAllowlist([]string{"10.20.0.0/16"})
	cases := []struct {
		ip      string
		blocked bool
	}{
		{"127.0.0.1", true},
		{"::1", true},
		{"169.254.169.254", true},
		{"10.1.2.3", true},
		{"10.20.3.4", false},
		{"192.168.1.5", true},
		{"8.8.8.8", false},
	}
	for _, tc := range cases {
		err := ValidateWebhookIP("hook.example", net.ParseIP(tc.ip), allow)
		if tc.blocked && err == nil {
			t.Errorf("expected %s to be blocked", tc.ip)
		}
		if !tc.blocked && err != nil {
			t.Errorf("expected %s to be allowed, got: %v", tc.ip, err)
		}
	}
	if _, err := ValidateWebhookURL("http://example.com/hook"); err == nil {
		t.Fatal("expected http:// webhook to be rejected")
	}
}

func TestSSETicketSingleUse(t *testing.T) {
	store := NewSSETicketStore(500 * time.Millisecond)
	tk, _, err := store.Issue("token", "prod-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := store.Consume(tk, "prod-2"); ok {
		t.Fatal("expected wrong target to reject ticket")
	}
	// Rejected wrong-target ticket is consumed (fail-closed single use).
	tk2, _, err := store.Issue("token", "prod-1")
	if err != nil {
		t.Fatal(err)
	}
	if actor, ok := store.Consume(tk2, "prod-1"); !ok || actor != "token" {
		t.Fatal("expected valid ticket consume to succeed")
	}
	if _, ok := store.Consume(tk2, "prod-1"); ok {
		t.Fatal("expected second consume of ticket to fail")
	}
}

func TestLogRedaction(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(NewRedactingHandler(slog.NewTextHandler(&buf, nil)))
	logger.Info("connecting postgres://admin:supersecret@db/app?ticket=abc123", slog.String("password", "hunter2"), slog.String("auth", "Bearer tok_xyz"))
	out := buf.String()
	for _, secret := range []string{"supersecret", "abc123", "hunter2", "tok_xyz"} {
		if strings.Contains(out, secret) {
			t.Errorf("log output leaked %q: %s", secret, out)
		}
	}
}

func TestSafeRootSymlinkEscape(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("topsecret"), 0o600); err != nil {
		t.Fatal(err)
	}
	sr, err := OpenSafeRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sr.Close() }()

	if _, err := sr.ReadFile("../secret.txt", 1024); err == nil {
		t.Fatal("expected traversal path to fail")
	}
	if err := os.Symlink(outside, filepath.Join(base, "link.parquet")); err != nil {
		t.Fatal(err)
	}
	if _, err := sr.ReadFile("link.parquet", 1024); err == nil {
		t.Fatal("expected symlink escape to be rejected")
	}
}

func TestSanitizeCSVCell(t *testing.T) {
	cases := map[string]string{
		"=SUM(A1:A2)":  "'=SUM(A1:A2)",
		" =SUM(A1:A2)": "' =SUM(A1:A2)",
		"\t+cmd":       "'\t+cmd",
		"\r@foo":       "'\r@foo",
		"\n-1+1":       "'\n-1+1",
		"  @evil":      "'  @evil",
		"normal":       "normal",
	}
	for in, want := range cases {
		if got := SanitizeCSVCell(in); got != want {
			t.Errorf("SanitizeCSVCell(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidateSecretEnvVar(t *testing.T) {
	if err := ValidateSecretEnvVar("DB_VITALS_TARGET_PG_DSN", EnvPrefixTargetDSN); err != nil {
		t.Fatalf("expected valid target DSN env var: %v", err)
	}
	if err := ValidateSecretEnvVar("DB_VITALS_NOTIFY_SLACK_SECRET", EnvPrefixNotifySecret); err != nil {
		t.Fatalf("expected valid notify env var: %v", err)
	}
	if err := ValidateSecretEnvVar("DB_VITALS_HOST_SSH_KEY", EnvPrefixHostCred); err != nil {
		t.Fatalf("expected valid host cred env var: %v", err)
	}
	for _, bad := range []struct {
		name, prefix string
	}{
		{"DB_VITALS_AUTH_TOKEN", EnvPrefixNotifySecret},
		{"DB_VITALS_DATA_KEY", EnvPrefixNotifySecret},
		{"DB_VITALS_TARGET_PG_DSN_FILE", EnvPrefixTargetDSN},
		{"DB_VITALS_TARGET_", EnvPrefixTargetDSN},
		{"PG_DSN", EnvPrefixTargetDSN},
		{"db_vitals_target_pg", EnvPrefixTargetDSN},
		{"", EnvPrefixTargetDSN},
	} {
		if err := ValidateSecretEnvVar(bad.name, bad.prefix); err == nil {
			t.Errorf("expected ValidateSecretEnvVar(%q, %q) to fail", bad.name, bad.prefix)
		}
	}
}

func TestChunkedNonJSONMutationBlocked(t *testing.T) {
	mw := HTTPMiddlewareConfig{AuthToken: strings.Repeat("a", 32)}
	h := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/targets", strings.NewReader(`{"id":"x"}`))
	req.ContentLength = -1 // simulate Transfer-Encoding: chunked
	req.Header.Set("Authorization", "Bearer "+mw.AuthToken)
	req.Header.Set("Content-Type", "text/plain")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for chunked non-JSON POST, got %d", rec.Code)
	}
}

func TestDualAuthTokenAndMTLSRequiresBoth(t *testing.T) {
	tok := strings.Repeat("z", 32)
	mw := HTTPMiddlewareConfig{
		AuthToken:  tok,
		MTLSActive: true,
		TLSActive:  true,
		Limiter:    NewRateLimiter(100),
	}
	h := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Actor", ActorFromRequest(r))
		w.WriteHeader(http.StatusOK)
	}))
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: "ops-client"}}
	tlsState := &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}}

	// Cert without token -> 401
	req1 := httptest.NewRequest(http.MethodGet, "/api/v1/targets", nil)
	req1.TLS = tlsState
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for mTLS cert without bearer token, got %d", rec1.Code)
	}

	// Token without cert -> 401
	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/targets", nil)
	req2.Header.Set("Authorization", "Bearer "+tok)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bearer token without mTLS cert, got %d", rec2.Code)
	}

	// Both cert and token -> 200
	req3 := httptest.NewRequest(http.MethodGet, "/api/v1/targets", nil)
	req3.TLS = tlsState
	req3.Header.Set("Authorization", "Bearer "+tok)
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK || rec3.Header().Get("X-Actor") != "token+mtls:ops-client" {
		t.Fatalf("expected 200 with combined actor, got %d actor=%q", rec3.Code, rec3.Header().Get("X-Actor"))
	}
}

func TestRateLimiterFailsBounded(t *testing.T) {
	rl := NewRateLimiter(20)
	for i := 0; i < maxRateLimiterEntries+250; i++ {
		rl.RecordAuthFailure(fmt.Sprintf("198.51.100.%d", i))
	}
	rl.mu.Lock()
	n := len(rl.fails)
	rl.mu.Unlock()
	if n > maxRateLimiterEntries {
		t.Fatalf("expected fails map bounded to %d, got %d", maxRateLimiterEntries, n)
	}
}

func TestRedactSQLCommentsAndPlanLiterals(t *testing.T) {
	sqlIn := "SELECT id /* user=alice@example.com */ FROM users -- ssn=123-45-6789\nWHERE x = 'secret'"
	sqlOut := RedactSQL(sqlIn)
	for _, leak := range []string{"alice@example.com", "123-45-6789", "secret"} {
		if strings.Contains(sqlOut, leak) {
			t.Errorf("RedactSQL leaked %q: %s", leak, sqlOut)
		}
	}

	xmlIn := `<ShowPlanXML><StmtSimple StatementText="SELECT * FROM users WHERE email = &apos;bob@example.com&apos;"><ScalarOperator ScalarString="'secret-val'" ConstValue="42" ParameterCompiledValue="'p1'"/></StmtSimple></ShowPlanXML>`
	xmlOut := RedactPlanPayload(xmlIn)
	for _, leak := range []string{"bob@example.com", "secret-val", "42", "'p1'"} {
		if strings.Contains(xmlOut, leak) {
			t.Errorf("RedactPlanPayload (XML) leaked %q: %s", leak, xmlOut)
		}
	}

	pgJSON := `[{"Plan":{"Node Type":"Seq Scan","Filter":"(email = 'carol@example.com'::text)","Index Cond":"(id = 999)"}}]`
	pgOut := RedactPlanPayload(pgJSON)
	for _, leak := range []string{"carol@example.com", "999"} {
		if strings.Contains(pgOut, leak) {
			t.Errorf("RedactPlanPayload (PG JSON) leaked %q: %s", leak, pgOut)
		}
	}
}

func TestSSRFBlocksCGNATAndAlibabaMetadata(t *testing.T) {
	allow := ParseSSRFAllowlist([]string{"100.64.5.0/24", "100.100.100.200/32"})
	if err := ValidateWebhookIP("cgnat.example", net.ParseIP("100.64.0.1"), allow); err == nil {
		t.Fatal("expected un-allowlisted CGNAT 100.64.0.1 to be blocked")
	}
	if err := ValidateWebhookIP("cgnat-ok.example", net.ParseIP("100.64.5.10"), allow); err != nil {
		t.Fatalf("expected allowlisted CGNAT IP to pass: %v", err)
	}
	if err := ValidateWebhookIP("meta.example", net.ParseIP("100.100.100.200"), allow); err == nil {
		t.Fatal("expected metadata IP 100.100.100.200 to always be blocked")
	}
}

func TestScrubLogPEMAndDecryptStrict(t *testing.T) {
	pem := "err: -----BEGIN OPENSSH PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecretdata\n-----END OPENSSH PRIVATE KEY----- end"
	scrubbed := ScrubLogString(pem)
	if strings.Contains(scrubbed, "secretdata") || !strings.Contains(scrubbed, "[REDACTED_PEM_KEY]") {
		t.Fatalf("PEM key not scrubbed: %s", scrubbed)
	}

	c, err := NewCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.DecryptStrict("aad", "plaintext-value"); err == nil {
		t.Fatal("expected DecryptStrict to reject unencrypted plaintext when cipher enabled")
	}
	enc, err := c.Encrypt("aad", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if dec, err := c.DecryptStrict("aad", enc); err != nil || dec != "secret" {
		t.Fatalf("DecryptStrict roundtrip failed: %q %v", dec, err)
	}
}

func TestSafeRootWriteFileAtomicRandomized(t *testing.T) {
	sr, err := OpenSafeRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sr.Close() }()
	// Pre-create legacy fixed .tmp path and ensure WriteFileAtomic does not touch it.
	if err := os.WriteFile(filepath.Join(sr.Base(), "data.bin.tmp"), []byte("legacy"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := sr.WriteFileAtomic("data.bin", []byte("fresh")); err != nil {
		t.Fatal(err)
	}
	got, err := sr.ReadFile("data.bin", 64)
	if err != nil || string(got) != "fresh" {
		t.Fatalf("unexpected data.bin content: %q %v", got, err)
	}
}
