package blocker_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"proxy-guard/internal/blocker"
	"proxy-guard/internal/collector/clashapi"
	"proxy-guard/internal/config"
	"proxy-guard/internal/store"
)

type recordingRunner struct {
	mu            sync.Mutex
	calls         [][]string
	ufwStatus     string
	failConntrack bool
}

func (r *recordingRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, append([]string{name}, args...))
	if name == "ufw" && len(args) == 1 && args[0] == "status" {
		return []byte(r.ufwStatus), nil, nil
	}
	if name == "conntrack" && r.failConntrack {
		return nil, []byte("conntrack temporary busy"), errors.New("exit status 1")
	}
	return nil, nil, nil
}

func testIPBlockerConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg, err := config.Parse([]byte(`
ssh_port: 8086
proxy_ports:
  - port: 443
    proto: tcp
  - port: 8443
    proto: udp
timezone: Asia/Shanghai
billing:
  mode: in_plus_out
  reset_day: 1
singbox:
  main_config: /etc/sing-box/config.json
  conf_dir: /etc/sing-box/conf
  guard_config_output: /etc/sing-box/conf/00-pg-guard.json
  version_pin: "1.11.4"
clash_api:
  external_controller: 127.0.0.1:9090
relays:
  - name: 中转A
    ips: ["10.0.0.1"]
    exclusive: false
  - name: 中转B
    ips: ["5.6.7.8", "2001:db8::1"]
    exclusive: true
users:
  - name: u1
`))
	if err != nil {
		t.Fatalf("parse cfg: %v", err)
	}
	return cfg
}

func TestSSH8086HardProtectionAssertions(t *testing.T) {
	cfg := testIPBlockerConfig(t)
	ib := blocker.NewIPBlocker(nil, nil, &recordingRunner{}, cfg)

	cases := []struct {
		name  string
		ip    string
		port  int
		proto config.Proto
	}{
		{"port-less rule (port 0)", "5.6.7.8", 0, config.ProtoTCP},
		{"ssh_port 8086 forbidden", "5.6.7.8", 8086, config.ProtoTCP},
		{"non-whitelisted port 9000", "5.6.7.8", 9000, config.ProtoTCP},
		{"wrong proto for 443 (udp not whitelisted)", "5.6.7.8", 443, config.ProtoUDP},
		{"invalid proto icmp", "5.6.7.8", 443, config.Proto("icmp")},
		{"invalid IP", "not-an-ip", 443, config.ProtoTCP},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ib.BuildUFWDenyArgs(tc.ip, tc.port, tc.proto); err == nil {
				t.Fatalf("expected BuildUFWDenyArgs to reject %+v", tc)
			}
			if _, err := ib.BuildUFWDeleteArgs(tc.ip, tc.port, tc.proto); err == nil {
				t.Fatalf("expected BuildUFWDeleteArgs to reject %+v", tc)
			}
		})
	}

	// Allowed proxy port must generate explicit port rule with pg-ipblock comment.
	args, err := ib.BuildUFWDenyArgs("2001:db8::1", 8443, config.ProtoUDP)
	if err != nil {
		t.Fatalf("expected valid UDP 8443 IPv6 rule, got err: %v", err)
	}
	joined := strings.Join(args, " ")
	if joined != "insert 1 deny proto udp from 2001:db8::1 to any port 8443 comment pg-ipblock" {
		t.Fatalf("unexpected ufw deny args: %q", joined)
	}
}

func TestExclusiveIPBlockConntrackDisconnectUnblockAndReconcile(t *testing.T) {
	cfg := testIPBlockerConfig(t)
	st, err := store.Open(filepath.Join(t.TempDir(), "pg.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	var deletedConns []string
	clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			_ = json.NewEncoder(w).Encode(clashapi.ConnectionsResponse{
				Connections: []clashapi.Connection{
					{ID: "hy2-relayb", Metadata: clashapi.ConnectionMetadata{SourceIP: "2001:db8::1", Type: "hysteria2/hy2-in"}},
					{ID: "vless-relaya", Metadata: clashapi.ConnectionMetadata{SourceIP: "10.0.0.1", Type: "vless/vless-in"}},
				},
			})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/connections/"):
			deletedConns = append(deletedConns, strings.TrimPrefix(r.URL.Path, "/connections/"))
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer clashSrv.Close()

	runner := &recordingRunner{}
	clashCli := clashapi.NewClient(strings.TrimPrefix(clashSrv.URL, "http://"), "", nil)
	ib := blocker.NewIPBlocker(st, clashCli, runner, cfg)
	now := time.Date(2026, 11, 27, 17, 0, 0, 0, time.UTC)

	// 1. Reject blocking non-exclusive shared Relay A IP
	if _, err := ib.BlockIP(context.Background(), "10.0.0.1", "test", "admin:1", nil, now); err == nil {
		t.Fatalf("expected non-exclusive Relay A IP block to be rejected")
	}

	// 2. Block exclusive IPv6 Relay B -> ufw insert 1 + conntrack -D (tcp 443 & udp 8443) + DELETE hy2-relayb only
	exp := now.Add(1 * time.Hour)
	if _, err := ib.BlockIP(context.Background(), "2001:db8::1", "scan", "admin:1", &exp, now); err != nil {
		t.Fatalf("BlockIP exclusive IPv6 failed: %v", err)
	}

	wantCmds := []string{
		"ufw insert 1 deny proto tcp from 2001:db8::1 to any port 443 comment pg-ipblock",
		"conntrack -D -s 2001:db8::1 -p tcp --dport 443",
		"ufw insert 1 deny proto udp from 2001:db8::1 to any port 8443 comment pg-ipblock",
		"conntrack -D -s 2001:db8::1 -p udp --dport 8443",
	}
	if len(runner.calls) != len(wantCmds) {
		t.Fatalf("expected %d commands, got %d: %+v", len(wantCmds), len(runner.calls), runner.calls)
	}
	for i, want := range wantCmds {
		if got := strings.Join(runner.calls[i], " "); got != want {
			t.Fatalf("cmd[%d]: want %q, got %q", i, want, got)
		}
	}
	if !slices.Equal(deletedConns, []string{"hy2-relayb"}) {
		t.Fatalf("expected only hy2-relayb deleted, got %v", deletedConns)
	}

	// 3. ReconcileIPs: ufw is missing 8443/udp for active 2001:db8::1, has an orphan pg-ipblock for 5.6.7.8,
	// AND has an admin SSH 8086 rule + manual DENY rule without pg-ipblock comment (must NOT be touched!).
	runner.calls = nil
	runner.ufwStatus = fmt.Sprintf(`Status: active

To                         Action      From
--                         ------      ----
8086/tcp                   ALLOW       1.2.3.4                    # admin ssh
443/tcp (v6)               DENY        2001:db8::1                # pg-ipblock
443/tcp                    DENY        5.6.7.8                    # pg-ipblock
443/tcp                    DENY        9.9.9.9                    # manual block
`)
	if err := ib.ReconcileIPs(context.Background(), now.Add(5*time.Minute)); err != nil {
		t.Fatalf("ReconcileIPs failed: %v", err)
	}
	var reconciledCmds []string
	for _, c := range runner.calls {
		reconciledCmds = append(reconciledCmds, strings.Join(c, " "))
	}
	if !slices.Contains(reconciledCmds, "ufw insert 1 deny proto udp from 2001:db8::1 to any port 8443 comment pg-ipblock") {
		t.Fatalf("expected reconcile to restore missing 8443/udp rule, got: %v", reconciledCmds)
	}
	if !slices.Contains(reconciledCmds, "ufw delete deny proto tcp from 5.6.7.8 to any port 443") {
		t.Fatalf("expected reconcile to remove orphan pg-ipblock rule by full semantics, got: %v", reconciledCmds)
	}
	for _, cmd := range reconciledCmds {
		if strings.Contains(cmd, "8086") || strings.Contains(cmd, "9.9.9.9") {
			t.Fatalf("reconcile must never touch SSH 8086 or unmanaged rules, got: %s", cmd)
		}
	}

	// 4. UnblockIP uses full rule semantics (never rule numbers) after matching ufw status.
	runner.calls = nil
	runner.ufwStatus = `
443/tcp (v6)               DENY        2001:db8::1                # pg-ipblock
8443/udp (v6)              DENY        2001:db8::1                # pg-ipblock
`
	if err := ib.UnblockIP(context.Background(), "2001:db8::1", "admin:1", store.BanStateRevoked, now.Add(10*time.Minute)); err != nil {
		t.Fatalf("UnblockIP failed: %v", err)
	}
	var unblockCmds []string
	for _, c := range runner.calls {
		unblockCmds = append(unblockCmds, strings.Join(c, " "))
	}
	if !slices.Contains(unblockCmds, "ufw delete deny proto tcp from 2001:db8::1 to any port 443") ||
		!slices.Contains(unblockCmds, "ufw delete deny proto udp from 2001:db8::1 to any port 8443") {
		t.Fatalf("expected full-semantic ufw delete commands, got: %v", unblockCmds)
	}
}

func TestIPBlockerRevokesBanWhenRelayBecomesSharedAndRetriesDisconnect(t *testing.T) {
	cfg, err := config.Parse([]byte(`
ssh_port: 8086
proxy_ports:
  - port: 443
    proto: tcp
timezone: Asia/Shanghai
billing: { mode: in_plus_out, reset_day: 1 }
singbox:
  main_config: /etc/sing-box/config.json
  conf_dir: /etc/sing-box/conf
  guard_config_output: /etc/sing-box/conf/00-pg-guard.json
  version_pin: "1.11.4"
clash_api: { external_controller: "127.0.0.1:9090" }
relays:
  - name: relay-b
    ips: ["2001:db8::1"]
    exclusive: true
users: [{ name: u1 }]
`))
	if err != nil {
		t.Fatalf("parse cfg: %v", err)
	}

	st, err := store.Open(filepath.Join(t.TempDir(), "pg.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	var (
		mu         sync.Mutex
		failFetch  = true
		deletedIDs []string
	)
	clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodGet && r.URL.Path == "/connections" {
			if failFetch {
				http.Error(w, "clash unavailable", http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode(clashapi.ConnectionsResponse{
				Connections: []clashapi.Connection{
					{ID: "c-ip-1", Metadata: clashapi.ConnectionMetadata{SourceIP: "2001:db8::1"}},
				},
			})
			return
		}
		if r.Method == http.MethodDelete && r.URL.Path == "/connections/c-ip-1" {
			deletedIDs = append(deletedIDs, "c-ip-1")
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer clashSrv.Close()

	runner := &recordingRunner{}
	clashCli := clashapi.NewClient(strings.TrimPrefix(clashSrv.URL, "http://"), "", nil)
	ib := blocker.NewIPBlocker(st, clashCli, runner, cfg)
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)

	// 1. BlockIP applies ufw+conntrack, but Clash /connections fails -> returns PartialDisconnectError!
	_, err = ib.BlockIP(context.Background(), "2001:db8::1", "scan", "admin:1", nil, now)
	var partial *blocker.PartialDisconnectError
	if !errors.As(err, &partial) {
		t.Fatalf("expected PartialDisconnectError when Clash /connections fails, got: %v", err)
	}

	// 2. ReconcileIPs retries pending Clash disconnect once Clash recovers.
	mu.Lock()
	failFetch = false
	mu.Unlock()
	runner.ufwStatus = "443/tcp (v6)               DENY        2001:db8::1                # pg-ipblock\n"
	if err := ib.ReconcileIPs(context.Background(), now.Add(5*time.Minute)); err != nil {
		t.Fatalf("expected ReconcileIPs retry to succeed, got: %v", err)
	}
	mu.Lock()
	if !slices.Equal(deletedIDs, []string{"c-ip-1"}) {
		t.Fatalf("expected ReconcileIPs to retry deleting c-ip-1, got: %v", deletedIDs)
	}
	mu.Unlock()

	// 3. Config changes relay-b from exclusive=true to exclusive=false -> ReconcileIPs revokes active ban,
	// deletes UFW rule, and notifies admin!
	cfg.Relays[0].Exclusive = false
	ibShared := blocker.NewIPBlocker(st, clashCli, runner, cfg)
	var notices []string
	ibShared.SetOnNotice(func(msg string) { notices = append(notices, msg) })
	runner.calls = nil
	runner.ufwStatus = "443/tcp (v6)               DENY        2001:db8::1                # pg-ipblock\n"
	if err := ibShared.ReconcileIPs(context.Background(), now.Add(10*time.Minute)); err != nil {
		t.Fatalf("ReconcileIPs after relay became shared failed: %v", err)
	}
	active, _ := st.ListActiveBans(context.Background(), store.BanKindIP)
	if len(active) != 0 {
		t.Fatalf("expected non-exclusive IP ban revoked in DB, got active=%+v", active)
	}
	if len(notices) != 1 || !strings.Contains(notices[0], "2001:db8::1") {
		t.Fatalf("expected admin notice on non-exclusive IP ban revocation, got: %+v", notices)
	}
	foundDelete := false
	for _, c := range runner.calls {
		if strings.Join(c, " ") == "ufw delete deny proto tcp from 2001:db8::1 to any port 443" {
			foundDelete = true
		}
	}
	if !foundDelete {
		t.Fatalf("expected UFW rule deleted when relay became shared, calls=%+v", runner.calls)
	}
}

func TestIPBlockerRetriesConntrackFlushOnReconcileAfterFailure(t *testing.T) {
	cfg := testIPBlockerConfig(t)
	st, err := store.Open(filepath.Join(t.TempDir(), "pg.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	runner := &recordingRunner{failConntrack: true}
	ib := blocker.NewIPBlocker(st, nil, runner, cfg)
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)

	// 1. UFW rules succeed, conntrack fails -> returns PartialDisconnectError and marks pending retry.
	_, err = ib.BlockIP(context.Background(), "2001:db8::1", "scan", "admin:1", nil, now)
	var partial *blocker.PartialDisconnectError
	if !errors.As(err, &partial) {
		t.Fatalf("expected PartialDisconnectError on conntrack failure, got: %v", err)
	}

	// 2. UFW rules are already present, conntrack recovers -> ReconcileIPs MUST retry conntrack -D!
	runner.calls = nil
	runner.failConntrack = false
	runner.ufwStatus = "443/tcp (v6)               DENY        2001:db8::1                # pg-ipblock\n8443/udp (v6)              DENY        2001:db8::1                # pg-ipblock\n"
	if err := ib.ReconcileIPs(context.Background(), now.Add(5*time.Minute)); err != nil {
		t.Fatalf("expected ReconcileIPs conntrack retry to succeed, got: %v", err)
	}
	retriedConntrack := false
	for _, c := range runner.calls {
		if len(c) > 0 && c[0] == "conntrack" {
			retriedConntrack = true
		}
	}
	if !retriedConntrack {
		t.Fatalf("expected ReconcileIPs to retry conntrack -D, got calls: %+v", runner.calls)
	}
}
