package alerting

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"db-vitals/server/internal/config"
	"db-vitals/server/internal/security"
	"db-vitals/server/internal/storage"
)

var severityRank = map[string]int{
	"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5,
}

type NotificationJob struct {
	Channel storage.NotificationChannel
	Alarm   storage.Alarm
	IsTest  bool
}

// Notifier dispatches alerts asynchronously through a bounded retry queue using an SSRF-safe HTTP client.
type Notifier struct {
	store      *storage.Store
	allowlist  []string
	httpClient *http.Client
	queue      chan NotificationJob
	logger     *slog.Logger
}

func NewNotifier(store *storage.Store, webhookAllowlist []string, logger *slog.Logger) *Notifier {
	if logger == nil {
		logger = slog.Default()
	}
	return &Notifier{
		store:      store,
		allowlist:  webhookAllowlist,
		httpClient: security.NewSSRFSafeHTTPClient(webhookAllowlist),
		queue:      make(chan NotificationJob, 256),
		logger:     logger,
	}
}

func (n *Notifier) Start(ctx context.Context) {
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case job := <-n.queue:
				n.deliverWithRetry(ctx, job)
			}
		}
	}()
}

func (n *Notifier) EnqueueAlarm(ctx context.Context, alarm storage.Alarm) {
	channels, err := n.store.ListNotificationChannels(ctx)
	if err != nil {
		return
	}
	for _, ch := range channels {
		if !ch.Enabled {
			continue
		}
		if severityRank[alarm.Severity] < severityRank[ch.MinSeverity] {
			continue
		}
		select {
		case n.queue <- NotificationJob{Channel: ch, Alarm: alarm}:
		default:
			n.logger.Warn("notification queue full, dropping alert", slog.String("channel", ch.ID))
		}
	}
}

func (n *Notifier) SendTest(ctx context.Context, ch storage.NotificationChannel) error {
	synthetic := storage.Alarm{
		ID:          0,
		TargetID:    "test-target",
		AlarmKey:    "synthetic:test",
		Category:    "collector",
		Severity:    "info",
		State:       "active",
		FirstSeenMs: time.Now().UnixMilli(),
		LastSeenMs:  time.Now().UnixMilli(),
		Summary:     "Synthetic test notification from db-vitals",
	}
	return n.deliverOnce(ctx, NotificationJob{Channel: ch, Alarm: synthetic, IsTest: true})
}

func (n *Notifier) deliverWithRetry(ctx context.Context, job NotificationJob) {
	delays := []time.Duration{2 * time.Second, 5 * time.Second, 15 * time.Second}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if err := n.deliverOnce(ctx, job); err == nil {
			return
		} else {
			lastErr = err
		}
		timer := time.NewTimer(delays[attempt])
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
	n.logger.Warn("notification delivery failed after retries",
		slog.String("channel", job.Channel.ID),
		slog.String("error", security.ScrubLogString(lastErr.Error())))
}

func (n *Notifier) deliverOnce(ctx context.Context, job NotificationJob) error {
	var secret string
	var err error
	if job.Channel.SecretEnvVar != "" {
		secret, err = config.ResolveSecretWithPrefix(job.Channel.SecretEnvVar, security.EnvPrefixNotifySecret)
		if err != nil {
			return err
		}
	}
	if job.Channel.Kind == "smtp" {
		return n.sendSMTP(ctx, job.Channel, secret, job.Alarm)
	}
	if _, err := security.ValidateWebhookURL(job.Channel.Endpoint); err != nil {
		return err
	}

	var payload any
	switch job.Channel.Kind {
	case "slack":
		payload = map[string]any{"text": fmt.Sprintf("[%s] %s — %s", strings.ToUpper(job.Alarm.Severity), job.Alarm.TargetID, job.Alarm.Summary)}
	case "teams":
		payload = map[string]any{
			"type": "message",
			"attachments": []map[string]any{{
				"contentType": "application/vnd.microsoft.card.adaptive",
				"content": map[string]any{
					"type": "AdaptiveCard", "version": "1.4",
					"body": []map[string]any{{"type": "TextBlock", "text": fmt.Sprintf("[%s] %s: %s", strings.ToUpper(job.Alarm.Severity), job.Alarm.TargetID, job.Alarm.Summary)}},
				},
			}},
		}
	case "pagerduty":
		action := "trigger"
		if job.Alarm.State == "resolved" {
			action = "resolve"
		}
		payload = map[string]any{
			"routing_key":  secret,
			"event_action": action,
			"dedup_key":    fmt.Sprintf("db-vitals:%s:%s", job.Alarm.TargetID, job.Alarm.AlarmKey),
			"payload": map[string]any{
				"summary":  job.Alarm.Summary,
				"severity": mapPDSeverity(job.Alarm.Severity),
				"source":   job.Alarm.TargetID,
			},
		}
	default: // generic HMAC-signed webhook
		payload = map[string]any{
			"source":    "db-vitals",
			"is_test":   job.IsTest,
			"alarm":     job.Alarm,
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		}
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, job.Channel.Endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if job.Channel.Kind == "webhook" && secret != "" {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		req.Header.Set("X-DBVitals-Timestamp", ts)
		req.Header.Set("X-DBVitals-Signature", security.SignWebhookPayload(secret, ts, body))
	}

	resp, err := n.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = security.ReadBoundedBody(resp.Body, security.MaxWebhookResponseBytes)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func mapPDSeverity(sev string) string {
	switch sev {
	case "critical":
		return "critical"
	case "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "info"
	}
}

func sanitizeSMTPHeader(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 {
			return ' '
		}
		return r
	}, s)
}

func containsCRLF(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

func (n *Notifier) sendSMTP(ctx context.Context, ch storage.NotificationChannel, password string, alarm storage.Alarm) error {
	var cfg struct {
		From     string   `json:"from"`
		To       []string `json:"to"`
		Username string   `json:"username"`
	}
	if err := json.Unmarshal([]byte(ch.ConfigJSON), &cfg); err != nil {
		return fmt.Errorf("smtp channel %q invalid config_json: %w", ch.ID, err)
	}
	if cfg.From == "" || len(cfg.To) == 0 {
		return fmt.Errorf("smtp channel %q missing from/to in config_json", ch.ID)
	}
	if containsCRLF(cfg.From) || containsCRLF(cfg.Username) {
		return fmt.Errorf("smtp channel %q contains invalid control characters in header config", ch.ID)
	}
	fromAddr, err := mail.ParseAddress(cfg.From)
	if err != nil {
		return fmt.Errorf("smtp channel %q invalid from address: %w", ch.ID, err)
	}
	toAddrs := make([]string, 0, len(cfg.To))
	for _, raw := range cfg.To {
		if containsCRLF(raw) {
			return fmt.Errorf("smtp channel %q contains invalid control characters in recipient", ch.ID)
		}
		addr, err := mail.ParseAddress(raw)
		if err != nil {
			return fmt.Errorf("smtp channel %q invalid recipient address: %w", ch.ID, err)
		}
		toAddrs = append(toAddrs, addr.Address)
	}

	host, port, err := security.ValidateHostPort(ch.Endpoint)
	if err != nil {
		return fmt.Errorf("smtp channel %q invalid endpoint: %w", ch.ID, err)
	}

	subj := fmt.Sprintf("[db-vitals %s] %s",
		sanitizeSMTPHeader(strings.ToUpper(alarm.Severity)),
		sanitizeSMTPHeader(alarm.TargetID))
	bodyText := sanitizeSMTPHeader(alarm.Summary)
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\n\r\n%s\r\n",
		fromAddr.Address, strings.Join(toAddrs, ", "), subj, bodyText)

	dialAddr := net.JoinHostPort(host, port)
	dial := security.NewSSRFSafeDialContext(n.allowlist, 10*time.Second)
	conn, err := dial(ctx, "tcp", dialAddr)
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	tlsCfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	var c *smtp.Client
	if port == "465" {
		tlsConn := tls.Client(conn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return fmt.Errorf("SMTP TLS handshake failed: %w", err)
		}
		c, err = smtp.NewClient(tlsConn, host)
		if err != nil {
			_ = tlsConn.Close()
			return err
		}
	} else {
		c, err = smtp.NewClient(conn, host)
		if err != nil {
			_ = conn.Close()
			return err
		}
		ok, _ := c.Extension("STARTTLS")
		if !ok {
			_ = c.Close()
			return fmt.Errorf("SMTP server %q does not support required STARTTLS", host)
		}
		if err := c.StartTLS(tlsCfg); err != nil {
			_ = c.Close()
			return fmt.Errorf("SMTP STARTTLS failed: %w", err)
		}
	}
	defer func() { _ = c.Close() }()

	if cfg.Username != "" && password != "" {
		if err := c.Auth(smtp.PlainAuth("", cfg.Username, password, host)); err != nil {
			return err
		}
	}
	if err := c.Mail(fromAddr.Address); err != nil {
		return err
	}
	for _, rcpt := range toAddrs {
		if err := c.Rcpt(rcpt); err != nil {
			return err
		}
	}
	wc, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := wc.Write([]byte(msg)); err != nil {
		_ = wc.Close()
		return err
	}
	return wc.Close()
}
