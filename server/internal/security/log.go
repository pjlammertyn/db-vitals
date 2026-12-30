package security

import (
	"context"
	"log/slog"
	"regexp"
	"strings"
)

var (
	secretKeyNames = map[string]bool{
		"password": true, "passwd": true, "pwd": true, "secret": true,
		"token": true, "auth_token": true, "authorization": true,
		"cookie": true, "set-cookie": true, "dsn": true, "ticket": true,
		"routing_key": true, "data_key": true, "smtp_password": true,
		"webhook_secret": true,
	}
	dsnCredRE  = regexp.MustCompile(`(?i)(password|pwd|secret|token|routing_key)=([^;\s&]+)`)
	urlCredRE  = regexp.MustCompile(`(postgres(?:ql)?|sqlserver|mssql|https?)://([^:\s/]+):([^@\s]+)@`)
	bearerRE   = regexp.MustCompile(`(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]+`)
	ticketRE   = regexp.MustCompile(`(?i)(ticket=)[A-Za-z0-9._~+/=-]+`)
	pemBlockRE = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
)

// RedactingHandler wraps any slog.Handler and scrubs credentials, headers, tickets, and DSNs.
type RedactingHandler struct {
	inner slog.Handler
}

// NewRedactingHandler wraps inner with automatic secret redaction.
func NewRedactingHandler(inner slog.Handler) slog.Handler {
	return &RedactingHandler{inner: inner}
}

func (h *RedactingHandler) Enabled(ctx context.Context, lvl slog.Level) bool {
	return h.inner.Enabled(ctx, lvl)
}

func (h *RedactingHandler) Handle(ctx context.Context, r slog.Record) error {
	clean := slog.NewRecord(r.Time, r.Level, ScrubLogString(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		clean.AddAttrs(scrubAttr(a))
		return true
	})
	return h.inner.Handle(ctx, clean)
}

func (h *RedactingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	scrubbed := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		scrubbed[i] = scrubAttr(a)
	}
	return &RedactingHandler{inner: h.inner.WithAttrs(scrubbed)}
}

func (h *RedactingHandler) WithGroup(name string) slog.Handler {
	return &RedactingHandler{inner: h.inner.WithGroup(name)}
}

func scrubAttr(a slog.Attr) slog.Attr {
	if secretKeyNames[strings.ToLower(a.Key)] {
		return slog.String(a.Key, "[REDACTED]")
	}
	if a.Value.Kind() == slog.KindString {
		return slog.String(a.Key, ScrubLogString(a.Value.String()))
	}
	if a.Value.Kind() == slog.KindGroup {
		g := a.Value.Group()
		ng := make([]slog.Attr, len(g))
		for i, sub := range g {
			ng[i] = scrubAttr(sub)
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(ng...)}
	}
	return a
}

// ScrubLogString masks embedded credentials, bearer tokens, PEM keys, and SSE tickets in free text.
func ScrubLogString(s string) string {
	s = pemBlockRE.ReplaceAllString(s, "[REDACTED_PEM_KEY]")
	s = urlCredRE.ReplaceAllString(s, "${1}://${2}:[REDACTED]@")
	s = dsnCredRE.ReplaceAllString(s, "${1}=[REDACTED]")
	s = bearerRE.ReplaceAllString(s, "${1}[REDACTED]")
	s = ticketRE.ReplaceAllString(s, "${1}[REDACTED]")
	return s
}
