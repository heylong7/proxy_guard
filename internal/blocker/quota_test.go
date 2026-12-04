package blocker_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proxy-guard/internal/blocker"
	"proxy-guard/internal/collector/clashapi"
	"proxy-guard/internal/config"
	"proxy-guard/internal/identity"
	"proxy-guard/internal/store"
)

func TestMonthlyQuotasTiersAutoBanAndResetRollover(t *testing.T) {
	srv := newFakeClashControlServer()
	defer srv.close()

	cfg, err := config.Parse([]byte(`
wan_interface: eth0
ssh_port: 8086
proxy_ports:
  - port: 443
    proto: tcp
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
  external_controller: "` + srv.addr() + `"
quotas:
  - scope: total
    target: "*"
    monthly_bytes: 1000
    on_full: notify
  - scope: inbound
    target: vless-in
    monthly_bytes: 1000
    on_full: notify
  - scope: user
    target: u1
    monthly_bytes: 1000
    on_full: auto_ban
users:
  - name: u1
  - name: u2
`))
	if err != nil {
		t.Fatalf("parse cfg: %v", err)
	}

	st, err := store.Open(filepath.Join(t.TempDir(), "pg.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	clashCli := clashapi.NewClient(srv.addr(), "", nil)
	ub := blocker.NewUserBlocker(st, clashCli, cfg.Users)
	qm := blocker.NewQuotaManager(cfg, st, ub)
	ctx := context.Background()
	if err := qm.SyncFromConfig(ctx); err != nil {
		t.Fatalf("sync quotas: %v", err)
	}

	loc := cfg.Location()
	now := time.Date(2026, 11, 20, 14, 0, 0, 0, loc)

	// 1. Push u1 to 860 bytes (cross-protocol vless 500 + hy2 360) and NIC total to 900 bytes -> 85% tier fires once
	_ = st.RecordNICUsage(ctx, "2026-11-20T13:00", "eth0", 400, 500)
	_ = st.FlushTrafficHourly(ctx, map[store.TrafficBucketKey]store.TrafficDelta{
		{Hour: "2026-11-20T13", Attribution: identity.Attribution{Source: "中转A", InboundTag: "vless-in", Protocol: "vless", User: "u1"}}: {Up: 200, Down: 300},
		{Hour: "2026-11-20T13", Attribution: identity.Attribution{Source: "中转A", InboundTag: "hy2-in", Protocol: "hysteria2", User: "u1"}}:  {Up: 160, Down: 200},
	})

	a1, err := qm.Evaluate(ctx, now)
	if err != nil {
		t.Fatalf("evaluate 85%%: %v", err)
	}
	if len(a1) != 2 { // total 90% (>=85) + user u1 86% (>=85)
		t.Fatalf("expected 2 alerts at 85%% tier, got %d: %+v", len(a1), a1)
	}
	// Re-evaluating at same level must NOT duplicate
	aDup, _ := qm.Evaluate(ctx, now.Add(5*time.Minute))
	if len(aDup) != 0 {
		t.Fatalf("expected 0 duplicate alerts for already-notified 85%% tier, got %+v", aDup)
	}

	// 2. Push u1 past 100% (add +200 -> 1060) -> fires 95% + 100% and auto-bans u1 until Dec 1 00:00 Asia/Shanghai
	_ = st.FlushTrafficHourly(ctx, map[store.TrafficBucketKey]store.TrafficDelta{
		{Hour: "2026-11-20T14", Attribution: identity.Attribution{Source: "中转A", InboundTag: "vless-in", Protocol: "vless", User: "u1"}}: {Up: 100, Down: 100},
	})
	a2, err := qm.Evaluate(ctx, now.Add(10*time.Minute))
	if err != nil {
		t.Fatalf("evaluate 100%%: %v", err)
	}
	if len(a2) != 2 { // 95% + 100% for u1
		t.Fatalf("expected 95%% and 100%% alerts for u1, got %d: %+v", len(a2), a2)
	}

	srv.mu.Lock()
	if srv.selectors["sel-u1"] != "pg-deny" {
		t.Fatalf("expected auto_ban to switch sel-u1 to pg-deny, got %q", srv.selectors["sel-u1"])
	}
	srv.mu.Unlock()

	bans, _ := st.ListActiveBans(ctx, store.BanKindUser)
	wantReset := time.Date(2026, 12, 1, 0, 0, 0, 0, loc)
	if len(bans) != 1 || bans[0].ExpiresAt == nil || !bans[0].ExpiresAt.Equal(wantReset) {
		t.Fatalf("expected auto_ban expires_at=%s, got %+v", wantReset, bans)
	}

	// 3. Reconciling at Dec 1 00:00 Asia/Shanghai automatically unbans u1
	if err := ub.ReconcileUsers(ctx, wantReset); err != nil {
		t.Fatalf("reconcile at reset day: %v", err)
	}
	srv.mu.Lock()
	if srv.selectors["sel-u1"] != "direct" {
		t.Fatalf("expected sel-u1 automatically restored at reset day, got %q", srv.selectors["sel-u1"])
	}
	srv.mu.Unlock()

	// 4. Verify RenderLimits & FormatUserExtra
	limitsText, err := qm.RenderLimits(ctx, now.Add(10*time.Minute))
	if err != nil || !strings.Contains(limitsText, "u1") || !strings.Contains(limitsText, "auto_ban") {
		t.Fatalf("unexpected RenderLimits: %q (err=%v)", limitsText, err)
	}
	if extra := qm.FormatUserExtra(ctx, now.Add(10*time.Minute), "u1"); !strings.Contains(extra, "106.0%") {
		t.Fatalf("unexpected FormatUserExtra: %q", extra)
	}

	// 5. Simulate process restart within the SAME billing cycle: a brand-new QuotaManager
	// backed by the same SQLite store MUST NOT re-send 85%/95%/100% alerts or re-ban u1.
	qmRestarted := blocker.NewQuotaManager(cfg, st, ub)
	aRestart, err := qmRestarted.Evaluate(ctx, now.Add(20*time.Minute))
	if err != nil {
		t.Fatalf("restarted quota evaluate failed: %v", err)
	}
	if len(aRestart) != 0 {
		t.Fatalf("expected 0 duplicate quota alerts after restart in same cycle, got %d: %+v", len(aRestart), aRestart)
	}
}
