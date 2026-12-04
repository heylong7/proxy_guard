package app_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"proxy-guard/internal/app"
	"proxy-guard/internal/config"
	"proxy-guard/internal/identity"
	"proxy-guard/internal/store"
)

type fakeCommandRunner struct{}

func (fakeCommandRunner) Run(_ context.Context, _ string, _ ...string) ([]byte, []byte, error) {
	return nil, nil, nil
}

type fakeClashSnapshot struct {
	DownloadTotal int64                 `json:"downloadTotal"`
	UploadTotal   int64                 `json:"uploadTotal"`
	Connections   []fakeClashConnection `json:"connections"`
}

type fakeClashConnection struct {
	ID       string            `json:"id"`
	Upload   int64             `json:"upload"`
	Download int64             `json:"download"`
	Chains   []string          `json:"chains"`
	Metadata fakeClashMetadata `json:"metadata"`
}

type fakeClashMetadata struct {
	SourceIP string `json:"sourceIP"`
	Type     string `json:"type"`
}

type fakeClashServer struct {
	mu           sync.Mutex
	secret       string
	snapshot     fakeClashSnapshot
	statusCode   int
	authFailures atomic.Int32
	reqDone      chan struct{}
	server       *httptest.Server
}

func newFakeClashServer(secret string) *fakeClashServer {
	s := &fakeClashServer{
		secret:     secret,
		statusCode: http.StatusOK,
		reqDone:    make(chan struct{}, 32),
	}
	s.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+s.secret {
			s.authFailures.Add(1)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/connections" {
			http.NotFound(w, r)
			return
		}
		defer func() {
			select {
			case s.reqDone <- struct{}{}:
			default:
			}
		}()
		s.mu.Lock()
		code := s.statusCode
		snap := s.snapshot
		s.mu.Unlock()

		if code != http.StatusOK {
			http.Error(w, "unavailable", code)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(snap)
	}))
	return s
}

func (s *fakeClashServer) waitRequest(t *testing.T) {
	t.Helper()
	select {
	case <-s.reqDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for Clash API request")
	}
}

func (s *fakeClashServer) setSnapshot(snap fakeClashSnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.statusCode = http.StatusOK
	s.snapshot = snap
}

func (s *fakeClashServer) setStatus(code int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.statusCode = code
}

func (s *fakeClashServer) addr() string {
	return strings.TrimPrefix(s.server.URL, "http://")
}

func (s *fakeClashServer) close() {
	s.server.Close()
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func makeRuntimeConfig(t *testing.T, dataDir, controller, secret string) *config.Config {
	t.Helper()
	yamlStr := `
data_dir: ` + `"` + filepath.ToSlash(dataDir) + `"` + `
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
  external_controller: "` + controller + `"
  secret: "` + secret + `"
  poll_interval: 2s
relays:
  - name: 中转A
    ips: ["10.0.0.1"]
    exclusive: false
  - name: 中转B
    ips: ["2001:db8::1"]
    exclusive: true
users:
  - name: u1
  - name: u2
`
	cfg, err := config.Parse([]byte(yamlStr))
	if err != nil {
		t.Fatalf("parse test config: %v", err)
	}
	return cfg
}

func TestRuntimeTripleAccountingReconcileRestartAndGracefulFlush(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"
	clashSrv := newFakeClashServer(secret)
	defer clashSrv.close()

	dataDir := t.TempDir()
	cfg := makeRuntimeConfig(t, dataDir, clashSrv.addr(), secret)

	// Baseline snapshot before polling deltas
	clashSrv.setSnapshot(fakeClashSnapshot{
		UploadTotal:   10000,
		DownloadTotal: 20000,
		Connections: []fakeClashConnection{
			{
				ID:       "c-u1",
				Upload:   500,
				Download: 1000,
				Chains:   []string{"direct", "sel-u1"},
				Metadata: fakeClashMetadata{SourceIP: "10.0.0.1", Type: "vless/vless-in"},
			},
		},
	})

	loc := cfg.Location()
	clk := &fakeClock{now: time.Date(2026, 11, 27, 16, 15, 0, 0, loc)}
	pollCh := make(chan time.Time)
	flushCh := make(chan time.Time)
	watchdogCh := make(chan time.Time)

	var (
		mu             sync.Mutex
		startupReasons []store.ExitReason
		restarts       int
		watchdogMsgs   []string
	)

	rt, err := app.NewRuntime(cfg, app.Options{
		Now:           clk.Now,
		Runner:        fakeCommandRunner{},
		DisableLogTail: true,
		PollTicks:     pollCh,
		FlushTicks:    flushCh,
		WatchdogTicks: watchdogCh,
		SDNotify: func(state string) error {
			mu.Lock()
			watchdogMsgs = append(watchdogMsgs, state)
			mu.Unlock()
			return nil
		},
		OnStartup: func(reason store.ExitReason) {
			mu.Lock()
			startupReasons = append(startupReasons, reason)
			mu.Unlock()
		},
		OnSingBoxRestart: func() {
			mu.Lock()
			restarts++
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("new runtime: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- rt.Run(ctx)
	}()

	// Wait for initial baseline poll to complete.
	clashSrv.waitRequest(t)

	// Poll 2: u1 (+1000/+5000), u2 (+2000/+8000), RelayB unattributed (+300/+700),
	// raw IP unattributed (+100/+200), PLUS short-lived unattributed global delta (+400/+900).
	// Total attributed: up=3400, down=13900. Global delta: up=3800, down=14800.
	clk.Advance(2 * time.Second)
	clashSrv.setSnapshot(fakeClashSnapshot{
		UploadTotal:   13800,
		DownloadTotal: 34800,
		Connections: []fakeClashConnection{
			{
				ID:       "c-u1",
				Upload:   1500,
				Download: 6000,
				Chains:   []string{"direct", "sel-u1"},
				Metadata: fakeClashMetadata{SourceIP: "10.0.0.1", Type: "vless/vless-in"},
			},
			{
				ID:       "c-u2",
				Upload:   2000,
				Download: 8000,
				Chains:   []string{"direct", "sel-u2"},
				Metadata: fakeClashMetadata{SourceIP: "10.0.0.1", Type: "hysteria2/hy2-in"},
			},
			{
				ID:       "c-rb",
				Upload:   300,
				Download: 700,
				Chains:   []string{"direct"},
				Metadata: fakeClashMetadata{SourceIP: "2001:db8::1", Type: "vless/vless-in"},
			},
			{
				ID:       "c-raw",
				Upload:   100,
				Download: 200,
				Chains:   []string{"direct"},
				Metadata: fakeClashMetadata{SourceIP: "198.51.100.9", Type: "trojan/trojan-in"},
			},
		},
	})
	pollCh <- clk.Now()
	clashSrv.waitRequest(t)
	watchdogCh <- clk.Now()
	flushCh <- clk.Now()

	// Poll 3: simulate sing-box restart (global counters drop to 150 / 250).
	clk.Advance(2 * time.Second)
	clashSrv.setSnapshot(fakeClashSnapshot{
		UploadTotal:   150,
		DownloadTotal: 250,
		Connections: []fakeClashConnection{
			{
				ID:       "c-u1-after",
				Upload:   150,
				Download: 250,
				Chains:   []string{"direct", "sel-u1"},
				Metadata: fakeClashMetadata{SourceIP: "10.0.0.1", Type: "vless/vless-in"},
			},
		},
	})
	pollCh <- clk.Now()
	clashSrv.waitRequest(t)
	// Synchronize with loop having finished applying Poll 3 before canceling.
	watchdogCh <- clk.Now()

	// Graceful shutdown (SIGTERM equivalent) MUST flush the post-restart +150/+250 without losing it.
	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("runtime exited with error: %v", err)
	}

	if clashSrv.authFailures.Load() != 0 {
		t.Fatalf("expected 0 Clash API auth failures, got %d", clashSrv.authFailures.Load())
	}

	mu.Lock()
	if len(startupReasons) != 1 || startupReasons[0] != store.ExitReasonFirstStart {
		t.Fatalf("expected first_start reason, got %+v", startupReasons)
	}
	if restarts != 1 {
		t.Fatalf("expected 1 sing-box restart event, got %d", restarts)
	}
	if len(watchdogMsgs) < 2 || watchdogMsgs[0] != "READY=1" || watchdogMsgs[1] != "WATCHDOG=1" {
		t.Fatalf("expected READY=1 and WATCHDOG=1 notifications, got %+v", watchdogMsgs)
	}
	mu.Unlock()

	// Re-open SQLite directly to verify WAL mode, all 8 core tables, and exact persisted accounting.
	st, err := store.Open(filepath.Join(dataDir, "proxy-guard.db"))
	if err != nil {
		t.Fatalf("re-open store: %v", err)
	}
	defer st.Close()

	mode, err := st.JournalMode(context.Background())
	if err != nil || !strings.EqualFold(mode, "wal") {
		t.Fatalf("expected WAL journal_mode, got %q (err=%v)", mode, err)
	}

	requiredTables := []string{
		"traffic_hourly", "traffic_monthly", "nic_usage",
		"bans", "alerts", "pending_actions", "audit", "quotas",
	}
	for _, tbl := range requiredTables {
		exists, err := st.TableExists(context.Background(), tbl)
		if err != nil || !exists {
			t.Fatalf("expected table %q to exist (exists=%v err=%v)", tbl, exists, err)
		}
	}

	rows, err := st.QueryTrafficHourly(context.Background())
	if err != nil {
		t.Fatalf("query traffic_hourly: %v", err)
	}
	got := make(map[store.TrafficBucketKey]store.TrafficDelta, len(rows))
	for _, r := range rows {
		got[r.Key] = r.Delta
	}

	hour := "2026-11-27T16"
	want := map[store.TrafficBucketKey]store.TrafficDelta{
		{Hour: hour, Attribution: identity.Attribution{Source: "中转A", InboundTag: "vless-in", Protocol: "vless", User: "u1"}}:                          {Up: 1150, Down: 5250},
		{Hour: hour, Attribution: identity.Attribution{Source: "中转A", InboundTag: "hy2-in", Protocol: "hysteria2", User: "u2"}}:                        {Up: 2000, Down: 8000},
		{Hour: hour, Attribution: identity.Attribution{Source: "中转B", InboundTag: "vless-in", Protocol: "vless", User: identity.UnattributedUser}}:     {Up: 300, Down: 700},
		{Hour: hour, Attribution: identity.Attribution{Source: "198.51.100.9", InboundTag: "trojan-in", Protocol: "trojan", User: identity.UnattributedUser}}: {Up: 100, Down: 200},
		{Hour: hour, Attribution: identity.Attribution{Source: "*", InboundTag: "*", Protocol: "*", User: identity.UnaccountedUser}}:                   {Up: 400, Down: 900},
	}

	if len(got) != len(want) {
		t.Fatalf("expected %d hourly rows, got %d: %+v", len(want), len(got), got)
	}
	for k, w := range want {
		if got[k] != w {
			t.Fatalf("bucket %+v: want %+v, got %+v", k, w, got[k])
		}
	}

	// Next startup after clean shutdown must report ExitReasonNormal.
	lastReason, err := st.RecordStartupAndGetLastExit(context.Background(), clk.Now())
	if err != nil || lastReason != store.ExitReasonNormal {
		t.Fatalf("expected normal exit reason after graceful shutdown, got %q (err=%v)", lastReason, err)
	}
	// Starting again WITHOUT graceful shutdown simulates an abnormal crash.
	crashReason, err := st.RecordStartupAndGetLastExit(context.Background(), clk.Now())
	if err != nil || crashReason != store.ExitReasonAbnormal {
		t.Fatalf("expected abnormal exit reason after ungraceful crash, got %q (err=%v)", crashReason, err)
	}
}

func TestRuntimeAlertsWhenClashAPIUnreachableFor30Seconds(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"
	clashSrv := newFakeClashServer(secret)
	defer clashSrv.close()
	clashSrv.setStatus(http.StatusBadGateway)

	dataDir := t.TempDir()
	cfg := makeRuntimeConfig(t, dataDir, clashSrv.addr(), secret)

	clk := &fakeClock{now: time.Date(2026, 11, 27, 16, 0, 0, 0, cfg.Location())}
	pollCh := make(chan time.Time)
	watchdogCh := make(chan time.Time)

	var (
		mu     sync.Mutex
		alerts []string
	)
	rt, err := app.NewRuntime(cfg, app.Options{
		Now:           clk.Now,
		Runner:        fakeCommandRunner{},
		DisableLogTail: true,
		PollTicks:     pollCh,
		WatchdogTicks: watchdogCh,
		OnDataSourceAlert: func(msg string) {
			mu.Lock()
			alerts = append(alerts, msg)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("new runtime: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- rt.Run(ctx)
	}()

	clashSrv.waitRequest(t)

	// +15s: still below 30s threshold -> no alert yet
	clk.Advance(15 * time.Second)
	pollCh <- clk.Now()
	clashSrv.waitRequest(t)

	// +30s total: reaches 30s outage -> alert fires ONCE
	clk.Advance(15 * time.Second)
	pollCh <- clk.Now()
	clashSrv.waitRequest(t)

	// +45s total: still down -> must NOT fire duplicate alert during same outage
	clk.Advance(15 * time.Second)
	pollCh <- clk.Now()
	clashSrv.waitRequest(t)

	// Recover, then fail again for 30s -> fires a second alert for the new outage
	clashSrv.setSnapshot(fakeClashSnapshot{UploadTotal: 10, DownloadTotal: 20})
	clk.Advance(2 * time.Second)
	pollCh <- clk.Now()
	clashSrv.waitRequest(t)

	clashSrv.setStatus(http.StatusInternalServerError)
	clk.Advance(2 * time.Second)
	pollCh <- clk.Now()
	clashSrv.waitRequest(t)
	clk.Advance(30 * time.Second)
	pollCh <- clk.Now()
	clashSrv.waitRequest(t)
	watchdogCh <- clk.Now()

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("runtime error: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(alerts) != 2 {
		t.Fatalf("expected exactly 2 outage alerts (one per outage), got %d: %+v", len(alerts), alerts)
	}
	if !strings.Contains(alerts[0], "Clash API") {
		t.Fatalf("expected Clash API outage message, got %q", alerts[0])
	}

	// Verify outage alerts were also persisted to SQLite (so /alerts shows them in production).
	st, err := store.Open(filepath.Join(dataDir, app.DBFileName))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()
	dbAlerts, err := st.QueryAlerts(context.Background(), 10)
	if err != nil {
		t.Fatalf("list alerts: %v", err)
	}
	outageCount := 0
	for _, a := range dbAlerts {
		if a.Rule == "clash_api_outage" {
			outageCount++
		}
	}
	if outageCount != 2 {
		t.Fatalf("expected 2 persisted clash_api_outage alerts in SQLite, got %d (%+v)", outageCount, dbAlerts)
	}
}

func TestRuntimeTelegramStallDoesNotBlockWatchdogOrFlush(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"
	clashSrv := newFakeClashServer(secret)
	defer clashSrv.close()
	clashSrv.setStatus(http.StatusBadGateway)

	// Telegram server that stalls /sendMessage until test finishes.
	tgRelease := make(chan struct{})
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/sendMessage") {
			select {
			case <-tgRelease:
			case <-r.Context().Done():
			}
			w.WriteHeader(http.StatusGatewayTimeout)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": []any{}})
	}))
	defer func() {
		close(tgRelease)
		tgSrv.Close()
	}()

	dataDir := t.TempDir()
	cfg := makeRuntimeConfig(t, dataDir, clashSrv.addr(), secret)
	cfg.Telegram.BotToken = "123456:TESTTOKEN"
	cfg.Telegram.AdminIDs = []int64{10001}

	clk := &fakeClock{now: time.Date(2026, 11, 27, 16, 0, 0, 0, cfg.Location())}
	pollCh := make(chan time.Time)
	flushCh := make(chan time.Time)
	watchdogCh := make(chan time.Time)
	watchdogDone := make(chan string, 4)

	rt, err := app.NewRuntime(cfg, app.Options{
		Now:             clk.Now,
		Runner:          fakeCommandRunner{},
		DisableLogTail:  true,
		TelegramAPIBase: tgSrv.URL,
		PollTicks:       pollCh,
		FlushTicks:      flushCh,
		WatchdogTicks:   watchdogCh,
		SDNotify: func(state string) error {
			watchdogDone <- state
			return nil
		},
	})
	if err != nil {
		t.Fatalf("new runtime: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- rt.Run(ctx)
	}()

	// READY=1 must arrive immediately without waiting on stalled Telegram NotifyStartup.
	select {
	case st := <-watchdogDone:
		if st != "READY=1" {
			t.Fatalf("expected READY=1, got %q", st)
		}
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatalf("startup blocked by stalled Telegram API")
	}

	clashSrv.waitRequest(t)
	clk.Advance(35 * time.Second)
	pollCh <- clk.Now()
	clashSrv.waitRequest(t)

	// Watchdog tick and flush tick must process immediately despite stalled Telegram.
	watchdogCh <- clk.Now()
	select {
	case st := <-watchdogDone:
		if st != "WATCHDOG=1" {
			t.Fatalf("expected WATCHDOG=1, got %q", st)
		}
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatalf("watchdog blocked by stalled Telegram API")
	}

	flushCh <- clk.Now()
	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("runtime error: %v", err)
	}
}

func TestRenderStatusAndTrafficReports(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"
	clashSrv := newFakeClashServer(secret)
	defer clashSrv.close()

	dataDir := t.TempDir()
	cfg := makeRuntimeConfig(t, dataDir, clashSrv.addr(), secret)
	clk := &fakeClock{now: time.Date(2026, 11, 27, 16, 30, 0, 0, cfg.Location())}

	rt, err := app.NewRuntime(cfg, app.Options{Now: clk.Now, Runner: fakeCommandRunner{}, DisableBot: true, DisableLogTail: true})
	if err != nil {
		t.Fatalf("new runtime: %v", err)
	}
	defer rt.Store().Close()

	ctx := context.Background()
	_ = rt.Store().RecordNICUsage(ctx, "2026-11-27T16:00", cfg.WANInterface, 1024*1024, 2*1024*1024)
	_ = rt.Store().FlushTrafficHourly(ctx, map[store.TrafficBucketKey]store.TrafficDelta{
		{Hour: "2026-11-27T16", Attribution: identity.Attribution{Source: "中转A", InboundTag: "vless-in", Protocol: "vless", User: "u1"}}: {Up: 512, Down: 1024},
		{Hour: "2026-11-27T16", Attribution: identity.Attribution{Source: "*", InboundTag: "*", Protocol: "*", User: identity.UnaccountedUser}}: {Up: 100, Down: 200},
	})

	statusOut, err := rt.RenderStatus(ctx)
	if err != nil || !strings.Contains(statusOut, "CPU") || !strings.Contains(statusOut, "运行时长") {
		t.Fatalf("unexpected RenderStatus: %q (err=%v)", statusOut, err)
	}
	trafficOut, err := rt.RenderTraffic(ctx)
	if err != nil || !strings.Contains(trafficOut, "网卡水位") || !strings.Contains(trafficOut, "中转A") || !strings.Contains(trafficOut, "未归因量") {
		t.Fatalf("unexpected RenderTraffic: %q (err=%v)", trafficOut, err)
	}
}

func TestRuntimeCrossBillingCycleRollupIncludesPreviousCycleLateFlush(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"
	clashSrv := newFakeClashServer(secret)
	defer clashSrv.close()

	dataDir := t.TempDir()
	cfg := makeRuntimeConfig(t, dataDir, clashSrv.addr(), secret)
	loc := cfg.Location()
	// Reset day is 1 -> 2026-11-30T23 belongs to cycle 2026-11; at 2026-12-01T00:05 we are in cycle 2026-12.
	clk := &fakeClock{now: time.Date(2026, 12, 1, 0, 5, 0, 0, loc)}
	reconcileCh := make(chan time.Time)
	watchdogCh := make(chan time.Time)
	watchdogDone := make(chan string, 4)

	rt, err := app.NewRuntime(cfg, app.Options{
		Now:            clk.Now,
		Runner:         fakeCommandRunner{},
		DisableBot:     true,
		DisableLogTail: true,
		ReconcileTicks: reconcileCh,
		WatchdogTicks:  watchdogCh,
		SDNotify: func(state string) error {
			watchdogDone <- state
			return nil
		},
	})
	if err != nil {
		t.Fatalf("new runtime: %v", err)
	}

	// Pre-populate late-flushed 42 bytes in previous cycle's final hour (2026-11-30T23).
	_ = rt.Store().FlushTrafficHourly(context.Background(), map[store.TrafficBucketKey]store.TrafficDelta{
		{Hour: "2026-11-30T23", Attribution: identity.Attribution{Source: "中转A", InboundTag: "vless-in", Protocol: "vless", User: "u1"}}: {Up: 20, Down: 22},
	})

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- rt.Run(ctx) }()

	clashSrv.waitRequest(t)
	reconcileCh <- clk.Now()
	watchdogCh <- clk.Now()
	// Wait for READY=1 + WATCHDOG=1 so reconcileCh has definitely finished running maintainStorage.
	for i := 0; i < 2; i++ {
		select {
		case <-watchdogDone:
		case <-time.After(2 * time.Second):
			cancel()
			t.Fatalf("timed out waiting for reconcile/watchdog")
		}
	}
	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("runtime error: %v", err)
	}

	st, err := store.Open(filepath.Join(dataDir, app.DBFileName))
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer st.Close()
	prevMonthly, err := st.QueryTrafficMonthly(context.Background(), "2026-11")
	if err != nil {
		t.Fatalf("query previous monthly cycle: %v", err)
	}
	if len(prevMonthly) != 1 || prevMonthly[0].Delta.Up != 20 || prevMonthly[0].Delta.Down != 22 {
		t.Fatalf("expected previous cycle 2026-11 monthly rollup to capture late-flushed 42 bytes, got: %+v", prevMonthly)
	}
}
