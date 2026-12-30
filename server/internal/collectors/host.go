package collectors

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"db-vitals/server/internal/config"
	"db-vitals/server/internal/security"
	"db-vitals/server/internal/storage"
)

// Fixed, constant non-shell read paths for linux_ssh (zero interpolation, zero arbitrary exec).
const (
	fixedProcStatCmd      = "/usr/bin/head -n 1 /proc/stat"
	fixedProcMeminfoCmd   = "/usr/bin/head -n 5 /proc/meminfo"
	fixedProcDiskstatsCmd = "/usr/bin/head -n 20 /proc/diskstats"
	fixedProcNetDevCmd    = "/usr/bin/head -n 10 /proc/net/dev"
)

// CollectHostTelemetry executes strictly opt-in, agentless host/hypervisor polling.
func CollectHostTelemetry(ctx context.Context, target storage.Target, allowlist []string) (*storage.HostTelemetryRow, error) {
	switch target.HostTelemetryKind {
	case "", "none":
		return nil, nil
	case "linux_ssh":
		return collectLinuxSSH(ctx, target, allowlist)
	case "windows_winrm", "vmware", "hyperv":
		return collectHTTPSHostTelemetry(ctx, target, allowlist)
	default:
		return nil, fmt.Errorf("unsupported host_telemetry_kind %q", target.HostTelemetryKind)
	}
}

func collectLinuxSSH(ctx context.Context, target storage.Target, allowlist []string) (*storage.HostTelemetryRow, error) {
	if target.HostKeyFingerprint == "" {
		return nil, errors.New("linux_ssh requires pinned host_key_fingerprint")
	}
	if target.HostEndpoint == "" {
		return nil, errors.New("linux_ssh requires host_endpoint")
	}
	privKeyPEM, err := config.ResolveSecretWithPrefix(target.HostCredEnvVar, security.EnvPrefixHostCred)
	if err != nil || privKeyPEM == "" {
		return nil, errors.New("linux_ssh private key env var missing, invalid, or unreadable")
	}
	signer, err := ssh.ParsePrivateKey([]byte(privKeyPEM))
	if err != nil {
		return nil, fmt.Errorf("parse SSH private key: %w", err)
	}
	expectedFP := strings.TrimSpace(target.HostKeyFingerprint)
	user := "dbvitals"
	addr := target.HostEndpoint
	if at := strings.IndexByte(addr, '@'); at > 0 {
		user = addr[:at]
		addr = addr[at+1:]
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(strings.Trim(addr, "[]"), "22")
	}
	if _, _, err := security.ValidateHostPort(addr); err != nil {
		return nil, fmt.Errorf("invalid linux_ssh host_endpoint: %w", err)
	}

	cfg := &ssh.ClientConfig{
		User:    user,
		Auth:    []ssh.AuthMethod{ssh.PublicKeys(signer)},
		Timeout: 5 * time.Second,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			gotFP := ssh.FingerprintSHA256(key)
			if subtle.ConstantTimeCompare([]byte(gotFP), []byte(expectedFP)) != 1 {
				return fmt.Errorf("SSH host key fingerprint mismatch: got %s", gotFP)
			}
			return nil
		},
	}

	dial := security.NewSSRFSafeDialContext(allowlist, 5*time.Second)
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	client := ssh.NewClient(c, chans, reqs)
	defer func() { _ = client.Close() }()

	memOut, err := runFixedSSHCmd(client, fixedProcMeminfoCmd)
	if err != nil {
		return nil, err
	}
	totalMB, availMB, swapUsedMB := parseProcMeminfo(memOut)
	_, _ = runFixedSSHCmd(client, fixedProcStatCmd)
	_, _ = runFixedSSHCmd(client, fixedProcDiskstatsCmd)
	_, _ = runFixedSSHCmd(client, fixedProcNetDevCmd)

	return &storage.HostTelemetryRow{
		TsMs:           time.Now().UnixMilli(),
		HostMemTotalMB: totalMB,
		HostMemAvailMB: availMB,
		SwapUsedMB:     swapUsedMB,
	}, nil
}

func runFixedSSHCmd(client *ssh.Client, fixedCmd string) (string, error) {
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer func() { _ = sess.Close() }()
	out, err := sess.Output(fixedCmd)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func parseProcMeminfo(s string) (totalMB, availMB, swapUsedMB float64) {
	var swapTotal, swapFree float64
	for _, line := range strings.Split(s, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		val, err := strconv.ParseFloat(fields[1], 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			totalMB = val / 1024.0
		case "MemAvailable:":
			availMB = val / 1024.0
		case "SwapTotal:":
			swapTotal = val / 1024.0
		case "SwapFree:":
			swapFree = val / 1024.0
		}
	}
	if swapTotal >= swapFree {
		swapUsedMB = swapTotal - swapFree
	}
	return totalMB, availMB, swapUsedMB
}

func collectHTTPSHostTelemetry(ctx context.Context, target storage.Target, allowlist []string) (*storage.HostTelemetryRow, error) {
	u, err := security.ValidateWebhookURL(target.HostEndpoint)
	if err != nil {
		return nil, fmt.Errorf("%s requires a valid https:// host_endpoint with strict TLS: %w", target.HostTelemetryKind, err)
	}
	var token string
	if target.HostCredEnvVar != "" {
		token, err = config.ResolveSecretWithPrefix(target.HostCredEnvVar, security.EnvPrefixHostCred)
		if err != nil {
			return nil, err
		}
	}

	client := security.NewSSRFSafeHTTPClient(allowlist)
	client.Timeout = 5 * time.Second

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("host telemetry HTTP %d", resp.StatusCode)
	}
	body, err := security.ReadBoundedBody(resp.Body, 64*1024)
	if err != nil {
		return nil, err
	}
	row := &storage.HostTelemetryRow{TsMs: time.Now().UnixMilli()}
	_ = json.Unmarshal(body, row)
	return row, nil
}
