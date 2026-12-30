package security

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const MaxWebhookResponseBytes = 64 * 1024

var (
	metadataPrefixes = []netip.Prefix{
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("100.100.100.200/32"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("fd00:ec2::254/128"),
	}
	privatePrefixes = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("fc00::/7"),
	}
)

// SSRFAllowlist checks whether a resolved IP or hostname is explicitly permitted for internal RFC1918 webhooks.
type SSRFAllowlist struct {
	prefixes []netip.Prefix
	hosts    map[string]bool
}

func ParseSSRFAllowlist(items []string) SSRFAllowlist {
	a := SSRFAllowlist{hosts: make(map[string]bool)}
	for _, raw := range items {
		item := strings.TrimSpace(strings.ToLower(raw))
		if item == "" {
			continue
		}
		if p, err := netip.ParsePrefix(item); err == nil {
			a.prefixes = append(a.prefixes, p)
			continue
		}
		if addr, err := netip.ParseAddr(item); err == nil {
			a.prefixes = append(a.prefixes, netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()))
			continue
		}
		a.hosts[item] = true
	}
	return a
}

func (a SSRFAllowlist) Allows(host string, addr netip.Addr) bool {
	if a.hosts[strings.ToLower(strings.TrimSpace(host))] {
		return true
	}
	u := addr.Unmap()
	for _, p := range a.prefixes {
		if p.Contains(u) {
			return true
		}
	}
	return false
}

// ValidateWebhookIP enforces SSRF blocking: never loopback, unspecified, or link-local/metadata;
// RFC1918 private addresses are allowed only when explicitly matched by allowlist.
func ValidateWebhookIP(host string, ip net.IP, allowlist SSRFAllowlist) error {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return errors.New("invalid IP address")
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
		return fmt.Errorf("outbound webhook target IP %s is blocked (loopback/unspecified/multicast)", addr)
	}
	for _, p := range metadataPrefixes {
		if p.Contains(addr) {
			return fmt.Errorf("outbound webhook target IP %s is blocked (link-local/metadata)", addr)
		}
	}
	for _, p := range privatePrefixes {
		if p.Contains(addr) {
			if !allowlist.Allows(host, addr) {
				return fmt.Errorf("outbound webhook target IP %s is blocked (RFC1918 not in --webhook-allowlist)", addr)
			}
			return nil
		}
	}
	return nil
}

// ValidateWebhookURL ensures webhook URLs are strictly HTTPS with a non-empty host and no userinfo.
func ValidateWebhookURL(rawURL string) (*url.URL, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("webhook URL must use https:// (got %q)", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, errors.New("webhook URL missing hostname")
	}
	if u.User != nil {
		return nil, errors.New("webhook URL must not contain embedded credentials")
	}
	return u, nil
}

// ValidateHostPort validates a host:port endpoint with no whitespace or control characters.
func ValidateHostPort(endpoint string) (host, port string, err error) {
	if endpoint == "" {
		return "", "", errors.New("endpoint is required")
	}
	for i := 0; i < len(endpoint); i++ {
		if endpoint[i] <= 0x20 || endpoint[i] == 0x7f {
			return "", "", fmt.Errorf("endpoint %q contains invalid whitespace or control characters", endpoint)
		}
	}
	host, port, err = net.SplitHostPort(endpoint)
	if err != nil {
		return "", "", fmt.Errorf("invalid host:port %q: %w", endpoint, err)
	}
	if host == "" {
		return "", "", fmt.Errorf("endpoint %q missing host", endpoint)
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return "", "", fmt.Errorf("endpoint %q has invalid port %q", endpoint, port)
	}
	return host, port, nil
}

// NewSSRFSafeDialContext returns a DialContext that resolves DNS once, checks every resolved IP
// against SSRF blocklists and the optional RFC1918/CGNAT allowlist, and dials the validated IP directly.
func NewSSRFSafeDialContext(allowlistItems []string, timeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	allowlist := ParseSSRFAllowlist(allowlistItems)
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 15 * time.Second}
	resolver := net.DefaultResolver

	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		var ips []net.IP
		if parsed := net.ParseIP(host); parsed != nil {
			ips = []net.IP{parsed}
		} else {
			ipAddrs, err := resolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			for _, ia := range ipAddrs {
				ips = append(ips, ia.IP)
			}
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses resolved for %q", host)
		}
		for _, ip := range ips {
			if err := ValidateWebhookIP(host, ip, allowlist); err != nil {
				return nil, err
			}
		}
		// Dial the validated IP directly to defeat DNS rebinding.
		var lastErr error
		for _, ip := range ips {
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}

// NewSSRFSafeHTTPClient returns an HTTPS-only HTTP client with DNS-rebinding-safe dialing,
// strict TLS 1.2+ verification, disabled redirects, and a 10-second timeout.
func NewSSRFSafeHTTPClient(allowlistItems []string) *http.Client {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			CipherSuites: []uint16{
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			},
		},
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 5 * time.Second,
		MaxIdleConns:        16,
		IdleConnTimeout:     30 * time.Second,
		DialContext:         NewSSRFSafeDialContext(allowlistItems, 5*time.Second),
	}

	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: tr,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("outbound webhook redirects are disabled")
		},
	}
}

// ReadBoundedBody reads at most max bytes from r.
func ReadBoundedBody(r io.Reader, max int64) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, max))
}

// SignWebhookPayload returns sha256=<hex> HMAC-SHA256 over "<timestamp>.<body>".
func SignWebhookPayload(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}
