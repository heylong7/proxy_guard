package llm_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"proxy-guard/internal/blocker"
	"proxy-guard/internal/bot"
	"proxy-guard/internal/collector/clashapi"
	"proxy-guard/internal/collector/hostmetrics"
	"proxy-guard/internal/config"
	"proxy-guard/internal/detector"
	"proxy-guard/internal/identity"
	"proxy-guard/internal/llm"
	"proxy-guard/internal/logquery"
	"proxy-guard/internal/store"
)

type stubHostProvider struct{}

func (stubHostProvider) ReadHostStats(context.Context) (hostmetrics.HostStats, error) {
	return hostmetrics.HostStats{CPUPercent: 12.5, MemUsedPercent: 40.0, DiskUsedPercent: 30.0, Load1: 0.42}, nil
}

func (stubHostProvider) ReadNICCounter(context.Context, string) (hostmetrics.NICCounter, error) {
	return hostmetrics.NICCounter{}, nil
}

func makeLLMCfg(t *testing.T, clashURL, llmURL, logFile string, allowDomains bool) *config.Config {
	t.Helper()
	allowStr := "true"
	if !allowDomains {
		allowStr = "false"
	}
	cfg, err := config.Parse([]byte(`
ssh_port: 8086
wan_interface: eth0
proxy_ports: [{ port: 443, proto: tcp }]
timezone: Asia/Shanghai
billing: { mode: in_plus_out, reset_day: 1 }
singbox:
  main_config: /etc/sing-box/config.json
  conf_dir: /etc/sing-box/conf
  guard_config_output: /etc/sing-box/conf/00-pg-guard.json
  version_pin: "1.11.4"
  log_source: file
  log_file: ` + `"` + strings.ReplaceAll(logFile, `\`, `\\`) + `"` + `
clash_api: { external_controller: "` + strings.TrimPrefix(clashURL, "http://") + `" }
llm:
  base_url: "` + llmURL + `"
  api_key: "sk-test"
  model: "gpt-4o-mini"
  allow_domains: ` + allowStr + `
relays:
  - name: 中转A
    ips: ["10.0.0.1"]
    exclusive: false
users: [{ name: u1 }]
`))
	if err != nil {
		t.Fatalf("parse cfg: %v", err)
	}
	return cfg
}

func TestLLMFieldWhitelistRedactionAndProposalStateMachine(t *testing.T) {
	var clashMu sync.Mutex
	selectors := map[string]string{"sel-u1": "direct"}
	clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clashMu.Lock()
		defer clashMu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			_ = json.NewEncoder(w).Encode(clashapi.ConnectionsResponse{})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/proxies/"):
			tag := strings.TrimPrefix(r.URL.Path, "/proxies/")
			_ = json.NewEncoder(w).Encode(map[string]any{"now": selectors[tag]})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/proxies/"):
			tag := strings.TrimPrefix(r.URL.Path, "/proxies/")
			var body struct{ Name string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			selectors[tag] = body.Name
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer clashSrv.Close()

	var (
		llmCalls    atomic.Int32
		llmMu       sync.Mutex
		llmPayloads []string
	)
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ := io.ReadAll(r.Body)
		llmMu.Lock()
		llmPayloads = append(llmPayloads, string(rawBody))
		llmMu.Unlock()

		n := llmCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{
							{"id": "t1", "type": "function", "function": map[string]any{"name": "query_ops_records", "arguments": `{"kind":"alerts"}`}},
							{"id": "t2", "type": "function", "function": map[string]any{"name": "query_traffic", "arguments": `{"from":"2026-11-27T00","to":"2026-11-27T23"}`}},
						},
					},
				}},
			})
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{
							{"id": "t3", "type": "function", "function": map[string]any{
								"name":      "propose_action",
								"arguments": `{"action":"ban_user","target":"u1","duration_minutes":60,"reason":"high domain burst"}`,
							}},
						},
					},
				}},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"message": map[string]any{"role": "assistant", "content": "建议停用 u1 60 分钟，请点击确认执行。"},
				}},
			})
		}
	}))
	defer llmSrv.Close()

	logFile := filepath.Join(t.TempDir(), "access.log")
	cfg := makeLLMCfg(t, clashSrv.URL, llmSrv.URL, logFile, false)

	st, err := store.Open(filepath.Join(t.TempDir(), "pg.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	now := time.Date(2026, 11, 27, 18, 0, 0, 0, cfg.Location())

	_ = st.FlushTrafficHourly(ctx, map[store.TrafficBucketKey]store.TrafficDelta{
		{Hour: "2026-11-27T18", Attribution: identity.Attribution{Source: "198.51.100.99", InboundTag: "vless-in", Protocol: "vless", User: "u1"}}: {Up: 100, Down: 200},
		{Hour: "2026-11-27T18", Attribution: identity.Attribution{Source: "中转A", InboundTag: "vless-in", Protocol: "vless", User: "u1"}}:          {Up: 500, Down: 600},
	})
	_ = st.InsertAlert(ctx, detector.Alert{
		Rule:        detector.RuleSingleDomainRate,
		Time:        now,
		Attribution: identity.Attribution{Source: "2001:db8::99", InboundTag: "vless-in", Protocol: "vless", User: "u1"},
		Snapshot:    detector.AlertSnapshot{Count: 250, Domain: "secret-domain.example.com"},
	}.ToStoreRecord())

	curTime := now
	resolver := identity.NewRelayResolver(cfg.Relays)
	clashCli := clashapi.NewClient(cfg.ClashAPI.ExternalController, "", nil)
	col := clashapi.NewCollector(clashCli, resolver, cfg.Location(), nil, nil)
	det := detector.NewEngine(cfg.Thresholds, cfg.Location())
	ub := blocker.NewUserBlocker(st, clashCli, cfg.Users)
	qm := blocker.NewQuotaManager(cfg, st, ub)
	tm := blocker.NewTCManager(cfg, st, nil)
	scanner := logquery.NewScanner(cfg, resolver, nil)

	asst := llm.NewAssistant(llm.Deps{
		Config:      cfg,
		Store:       st,
		HostProv:    stubHostProvider{},
		Detector:    det,
		Collector:   col,
		LogScanner:  scanner,
		Resolver:    resolver,
		UserBlocker: ub,
		QuotaMgr:    qm,
		TCMgr:       tm,
		Now:         func() time.Time { return curTime },
	})

	reply, markup, err := asst.HandleQuery(ctx, 10001, "分析一下 u1 异常并给出建议")
	if err != nil {
		t.Fatalf("HandleQuery failed: %v", err)
	}
	if markup == nil || len(markup.InlineKeyboard[0]) != 2 || !strings.HasPrefix(markup.InlineKeyboard[0][0].CallbackData, "prop_ok:") {
		t.Fatalf("expected proposal card with confirm/cancel buttons, got reply=%q markup=%+v", reply, markup)
	}

	clashMu.Lock()
	if selectors["sel-u1"] != "direct" {
		t.Fatalf("LLM must never execute ban before admin confirmation")
	}
	clashMu.Unlock()

	llmMu.Lock()
	allSent := strings.Join(llmPayloads, "\n")
	llmMu.Unlock()
	if strings.Contains(allSent, "198.51.100.99") || strings.Contains(allSent, "2001:db8::99") {
		t.Fatalf("raw IP leaked to LLM payload: %s", allSent)
	}
	if strings.Contains(allSent, "secret-domain.example.com") {
		t.Fatalf("domain leaked to LLM while allow_domains=false: %s", allSent)
	}
	if !strings.Contains(allSent, "中转A") || !strings.Contains(allSent, "<untrusted_data>") || !strings.Contains(allSent, "billing_cycle") {
		t.Fatalf("expected relay label, billing_cycle summary, and untrusted_data wrapping in LLM payload: %s", allSent)
	}
	// Verify complete propose_action schema includes quota/threshold/tc fields and excludes whitelist_domain.
	if !strings.Contains(allSent, `"monthly_bytes"`) || !strings.Contains(allSent, `"download_mbps"`) || !strings.Contains(allSent, `"threshold_name"`) {
		t.Fatalf("expected completed propose_action schema fields in tool definitions")
	}
	if strings.Contains(allSent, `"whitelist_domain"`) {
		t.Fatalf("whitelist_domain must NOT be exposed in propose_action")
	}

	callsBeforeConfirm := llmCalls.Load()
	nonce := strings.TrimPrefix(markup.InlineKeyboard[0][0].CallbackData, "prop_ok:")
	confirmMsg, err := asst.HandleProposalCallback(ctx, 10001, true, nonce)
	if err != nil {
		t.Fatalf("confirm proposal failed: %v", err)
	}
	if !strings.Contains(confirmMsg, "u1") {
		t.Fatalf("unexpected confirm message: %q", confirmMsg)
	}
	if llmCalls.Load() != callsBeforeConfirm {
		t.Fatalf("confirming proposal must NOT re-invoke LLM")
	}
	clashMu.Lock()
	if selectors["sel-u1"] != "pg-deny" {
		t.Fatalf("expected sel-u1 banned after proposal confirmation, got %q", selectors["sel-u1"])
	}
	clashMu.Unlock()

	if _, err := asst.HandleProposalCallback(ctx, 10001, true, nonce); err == nil {
		t.Fatalf("replayed nonce must be rejected")
	}

	audits, _ := st.QueryAudits(ctx, 10)
	foundLLMAudit := false
	for _, au := range audits {
		if au.Actor == "llm-proposal" && strings.Contains(au.ParamsJSON, "10001") {
			foundLLMAudit = true
		}
	}
	if !foundLLMAudit {
		t.Fatalf("expected audit row with actor=llm-proposal and admin 10001, got: %+v", audits)
	}

	// Expired nonce (> 5m)
	_ = st.InsertPendingAction(ctx, store.PendingActionRecord{
		Nonce:       "expired-nonce",
		PayloadJSON: `{"action":"unban_user","target":"u1"}`,
		CreatedAt:   now,
		ExpiresAt:   now.Add(5 * time.Minute),
		State:       "pending",
	})
	curTime = now.Add(6 * time.Minute)
	if _, err := asst.HandleProposalCallback(ctx, 10001, true, "expired-nonce"); err == nil {
		t.Fatalf("expired proposal nonce must be rejected")
	}

	// Enable allow_domains=true -> domain now passes through while raw IP stays redacted
	cfg.LLM.AllowDomains = true
	llmCalls.Store(0)
	llmMu.Lock()
	llmPayloads = nil
	llmMu.Unlock()
	_, _, err = asst.HandleQuery(ctx, 10001, "再看一次告警")
	if err != nil {
		t.Fatalf("HandleQuery allow_domains=true failed: %v", err)
	}
	llmMu.Lock()
	sentAllow := strings.Join(llmPayloads, "\n")
	llmMu.Unlock()
	if !strings.Contains(sentAllow, "secret-domain.example.com") {
		t.Fatalf("expected domain included when allow_domains=true")
	}
	if strings.Contains(sentAllow, "2001:db8::99") {
		t.Fatalf("raw IP must STILL be redacted even when allow_domains=true")
	}
}

func TestLLMDiagnosticMultiStepSessionMemoryAndReplyContext(t *testing.T) {
	clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"uploadTotal": 100,
			"downloadTotal": 9000000,
			"connections": [{
				"id": "live-1",
				"upload": 100,
				"download": 8000000,
				"chains": ["direct", "sel-u1"],
				"metadata": {
					"network": "tcp",
					"type": "vless/vless-in",
					"sourceIP": "10.0.0.1",
					"host": "rr1---sn-live.googlevideo.com",
					"destinationIP": "142.250.1.1",
					"destinationPort": "443"
				}
			}]
		}`))
	}))
	defer clashSrv.Close()

	var (
		turnCalls atomic.Int32
		mu        sync.Mutex
		requests  []map[string]any
	)
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		requests = append(requests, body)
		mu.Unlock()

		n := turnCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			// Step 1: narrow window via query_nic_usage + query_conn_sites + get_live_connections
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{
							{"id": "c1", "type": "function", "function": map[string]any{"name": "query_nic_usage", "arguments": `{"from":"2026-12-03T10:00","to":"2026-12-03T10:30"}`}},
							{"id": "c2", "type": "function", "function": map[string]any{"name": "query_conn_sites", "arguments": `{"from":"2026-12-03T10:15:00+08:00","to":"2026-12-03T10:30:00+08:00","user":"u1"}`}},
							{"id": "c3", "type": "function", "function": map[string]any{"name": "get_live_connections", "arguments": `{"user":"u1"}`}},
						},
					},
				}},
			})
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"message": map[string]any{"role": "assistant", "content": "u1 在 10:20 突增期间主要连接了 googlevideo.com:443，当前仍有活跃下载连接。"},
				}},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"message": map[string]any{"role": "assistant", "content": "跟进回答完成。"},
				}},
			})
		}
	}))
	defer llmSrv.Close()

	logFile := filepath.Join(t.TempDir(), "access.log")
	_ = os.WriteFile(logFile, []byte(strings.Join([]string{
		"+0800 2026-12-03 10:20:00 INFO [9001 0ms] inbound/vless[vless-in]: [u1] inbound connection from 10.0.0.1:41001",
		"+0800 2026-12-03 10:20:00 INFO [9001 1ms] inbound/vless[vless-in]: [u1] inbound connection to rr5---sn-abc.googlevideo.com:443",
	}, "\n")+"\n"), 0o600)

	cfg := makeLLMCfg(t, clashSrv.URL, llmSrv.URL, logFile, true)
	st, err := store.Open(filepath.Join(t.TempDir(), "pg.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	now := time.Date(2026, 12, 3, 10, 30, 0, 0, cfg.Location())
	_ = st.RecordNICUsage(ctx, "2026-12-03T10:20", "eth0", 500000000, 480000000)

	curTime := now
	resolver := identity.NewRelayResolver(cfg.Relays)
	clashCli := clashapi.NewClient(cfg.ClashAPI.ExternalController, "", nil)
	col := clashapi.NewCollector(clashCli, resolver, cfg.Location(), nil, nil)
	det := detector.NewEngine(cfg.Thresholds, cfg.Location())
	ub := blocker.NewUserBlocker(st, clashCli, cfg.Users)
	qm := blocker.NewQuotaManager(cfg, st, ub)
	tm := blocker.NewTCManager(cfg, st, nil)
	scanner := logquery.NewScanner(cfg, resolver, nil)

	asst := llm.NewAssistant(llm.Deps{
		Config:      cfg,
		Store:       st,
		HostProv:    stubHostProvider{},
		Detector:    det,
		Collector:   col,
		LogScanner:  scanner,
		Resolver:    resolver,
		UserBlocker: ub,
		QuotaMgr:    qm,
		TCMgr:       tm,
		Now:         func() time.Time { return curTime },
	})

	// Turn 1 with ReplyInfo from an alert
	replyCtx := &bot.ReplyInfo{
		MessageTime: now.Add(-5 * time.Minute),
		Text:        "[中转A | vless-in | u1] 近 15 分钟流量 18.50 GB",
	}
	ans1, _, err := asst.HandleQueryWithReply(ctx, 10001, "查查连了什么站点", replyCtx)
	if err != nil || !strings.Contains(ans1, "googlevideo.com") {
		t.Fatalf("turn 1 failed: err=%v ans=%q", err, ans1)
	}

	// Verify Turn 1 tool outputs carried NIC peak, site aggregation, and live connection!
	mu.Lock()
	req2Raw, _ := json.Marshal(requests[1])
	mu.Unlock()
	if !strings.Contains(string(req2Raw), "rr5---sn-abc.googlevideo.com") || !strings.Contains(string(req2Raw), "rr1---sn-live.googlevideo.com") || !strings.Contains(string(req2Raw), "2026-12-03T10:20") {
		t.Fatalf("expected tool results for NIC, conn sites, and live connections in round 2 payload: %s", string(req2Raw))
	}
	if !strings.Contains(string(req2Raw), "近 15 分钟流量 18.50 GB") {
		t.Fatalf("expected ReplyContext text injected into turn 1 prompt")
	}

	// Turn 2 (5 minutes later) -> should carry Turn 1 Q&A text WITHOUT bulky tool JSONs!
	curTime = now.Add(5 * time.Minute)
	_, _, err = asst.HandleQuery(ctx, 10001, "还有其他站吗？")
	if err != nil {
		t.Fatalf("turn 2 failed: %v", err)
	}
	mu.Lock()
	req3Raw, _ := json.Marshal(requests[2])
	mu.Unlock()
	if !strings.Contains(string(req3Raw), "主要连接了 googlevideo.com:443") {
		t.Fatalf("expected previous assistant summary in multi-turn memory: %s", string(req3Raw))
	}
	if strings.Contains(string(req3Raw), "<untrusted_data>") {
		t.Fatalf("previous raw tool outputs must NOT be re-sent in subsequent turns: %s", string(req3Raw))
	}

	// Turn 3 (> 20 minutes idle) -> session memory must expire!
	curTime = curTime.Add(21 * time.Minute)
	_, _, err = asst.HandleQuery(ctx, 10001, "现在状态如何？")
	if err != nil {
		t.Fatalf("turn 3 failed: %v", err)
	}
	mu.Lock()
	req4Raw, _ := json.Marshal(requests[3])
	mu.Unlock()
	if strings.Contains(string(req4Raw), "主要连接了 googlevideo.com:443") {
		t.Fatalf("expected session memory to expire after 20m idle: %s", string(req4Raw))
	}

	// ClearSession must wipe memory immediately
	_, _, _ = asst.HandleQuery(ctx, 10001, "记住这条")
	asst.ClearSession(10001)
	_, _, _ = asst.HandleQuery(ctx, 10001, "刚才我说了什么？")
	mu.Lock()
	lastReqRaw, _ := json.Marshal(requests[len(requests)-1])
	mu.Unlock()
	if strings.Contains(string(lastReqRaw), "记住这条") {
		t.Fatalf("ClearSession must clear admin session history")
	}
}

type noopRunner struct{}

func (noopRunner) Run(context.Context, string, ...string) ([]byte, []byte, error) {
	return nil, nil, nil
}

func TestLLMAllFiveProposalActionsConfirmedEndToEnd(t *testing.T) {
	var clashMu sync.Mutex
	selectors := map[string]string{"sel-u1": "direct"}
	clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clashMu.Lock()
		defer clashMu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			_ = json.NewEncoder(w).Encode(clashapi.ConnectionsResponse{})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/proxies/"):
			tag := strings.TrimPrefix(r.URL.Path, "/proxies/")
			_ = json.NewEncoder(w).Encode(map[string]any{"now": selectors[tag]})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/proxies/"):
			tag := strings.TrimPrefix(r.URL.Path, "/proxies/")
			var body struct{ Name string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			selectors[tag] = body.Name
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer clashSrv.Close()

	proposals := []string{
		`{"action":"ban_user","target":"u1","duration_minutes":30,"reason":"test ban"}`,
		`{"action":"unban_user","target":"u1","reason":"test unban"}`,
		`{"action":"set_threshold","target":"traffic_15m_warn_gb","threshold_name":"traffic_15m_warn_gb","threshold_value":25,"reason":"raise warn"}`,
		`{"action":"set_quota","target":"u1","scope":"user","monthly_bytes":107374182400,"on_full":"notify","reason":"100GB cap"}`,
		`{"action":"set_tc_limit","target":"10.0.0.1","download_mbps":50,"upload_mbps":20,"reason":"limit relay"}`,
	}
	var step atomic.Int32
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(step.Add(1))
		w.Header().Set("Content-Type", "application/json")
		if n%2 == 1 {
			idx := (n - 1) / 2
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id": "p", "type": "function",
							"function": map[string]any{"name": "propose_action", "arguments": proposals[idx]},
						}},
					},
				}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"message": map[string]any{"role": "assistant", "content": "已生成提案，请确认。"},
			}},
		})
	}))
	defer llmSrv.Close()

	cfg := makeLLMCfg(t, clashSrv.URL, llmSrv.URL, filepath.Join(t.TempDir(), "access.log"), true)
	st, err := store.Open(filepath.Join(t.TempDir(), "pg.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, cfg.Location())
	clashCli := clashapi.NewClient(cfg.ClashAPI.ExternalController, "", nil)
	det := detector.NewEngine(cfg.Thresholds, cfg.Location())
	ub := blocker.NewUserBlocker(st, clashCli, cfg.Users)
	qm := blocker.NewQuotaManager(cfg, st, ub)
	tm := blocker.NewTCManager(cfg, st, noopRunner{})

	asst := llm.NewAssistant(llm.Deps{
		Config:      cfg,
		Store:       st,
		HostProv:    stubHostProvider{},
		Detector:    det,
		UserBlocker: ub,
		QuotaMgr:    qm,
		TCMgr:       tm,
		Now:         func() time.Time { return now },
	})

	ctx := context.Background()
	for i := range proposals {
		_, kb, err := asst.HandleQuery(ctx, 10001, "执行提案")
		if err != nil || kb == nil {
			t.Fatalf("proposal %d failed: err=%v kb=%+v", i, err, kb)
		}
		nonce := strings.TrimPrefix(kb.InlineKeyboard[0][0].CallbackData, "prop_ok:")
		if _, err := asst.HandleProposalCallback(ctx, 10001, true, nonce); err != nil {
			t.Fatalf("confirm proposal %d (%s) failed: %v", i, proposals[i], err)
		}
	}

	quotas, _ := st.ListQuotas(ctx)
	if len(quotas) != 1 || quotas[0].MonthlyBytes != 107374182400 {
		t.Fatalf("expected persisted quota from set_quota proposal, got: %+v", quotas)
	}
	tcLimits, _ := st.ListTCLimits(ctx)
	if len(tcLimits) != 1 || tcLimits[0].DownloadMbps != 50 || tcLimits[0].UploadMbps != 20 {
		t.Fatalf("expected persisted tc limit from set_tc_limit proposal, got: %+v", tcLimits)
	}
}

func TestLLMReasoningEffortAutoFallbackAndExplicitConfig(t *testing.T) {
	var seenEfforts []string
	var mu sync.Mutex

	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		effort, _ := body["reasoning_effort"].(string)
		mu.Lock()
		seenEfforts = append(seenEfforts, effort)
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		if effort != "none" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"message":"Function tools with reasoning_effort are not supported for gpt-6-luna in /v1/chat/completions. To use function tools, use /v1/responses or set reasoning_effort to 'none'.","type":"invalid_request_error","param":"reasoning_effort"}}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"message": map[string]any{"role": "assistant", "content": "ok"},
			}},
		})
	}))
	defer llmSrv.Close()

	cfg := makeLLMCfg(t, "http://127.0.0.1:9090", llmSrv.URL, filepath.Join(t.TempDir(), "access.log"), true)
	cfg.LLM.Model = "gpt-6-luna"

	st, err := store.Open(filepath.Join(t.TempDir(), "pg.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	asst := llm.NewAssistant(llm.Deps{
		Config:   cfg,
		Store:    st,
		HostProv: stubHostProvider{},
	})

	// 1. First query without explicit reasoning_effort hits 400 once, then retries with "none" and succeeds.
	reply, _, err := asst.HandleQuery(context.Background(), 10001, "hi")
	if err != nil || reply != "ok" {
		t.Fatalf("expected auto-fallback to succeed, got reply=%q err=%v", reply, err)
	}
	// 2. Second query should reuse cached reasoning_effort="none" without another 400.
	reply, _, err = asst.HandleQuery(context.Background(), 10001, "second")
	if err != nil || reply != "ok" {
		t.Fatalf("expected second query to succeed, got reply=%q err=%v", reply, err)
	}

	mu.Lock()
	got := append([]string(nil), seenEfforts...)
	mu.Unlock()
	if len(got) != 3 || got[0] != "" || got[1] != "none" || got[2] != "none" {
		t.Fatalf("expected reasoning_effort sequence [\"\", \"none\", \"none\"], got %+v", got)
	}

	// 3. Explicit config reasoning_effort="none" sends "none" immediately.
	cfg.LLM.ReasoningEffort = "none"
	asst2 := llm.NewAssistant(llm.Deps{
		Config:   cfg,
		Store:    st,
		HostProv: stubHostProvider{},
	})
	mu.Lock()
	seenEfforts = nil
	mu.Unlock()
	reply, _, err = asst2.HandleQuery(context.Background(), 10001, "explicit")
	if err != nil || reply != "ok" {
		t.Fatalf("expected explicit reasoning_effort=none to succeed, got reply=%q err=%v", reply, err)
	}
	mu.Lock()
	gotExplicit := append([]string(nil), seenEfforts...)
	mu.Unlock()
	if len(gotExplicit) != 1 || gotExplicit[0] != "none" {
		t.Fatalf("expected single request with reasoning_effort=none, got %+v", gotExplicit)
	}
}

func TestLLMNon2xxIncludesUpstreamErrorMessage(t *testing.T) {
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"message":"invalid model xyz"}}`))
	}))
	defer llmSrv.Close()

	cfg := makeLLMCfg(t, "http://127.0.0.1:9090", llmSrv.URL, filepath.Join(t.TempDir(), "access.log"), true)
	st, err := store.Open(filepath.Join(t.TempDir(), "pg.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	asst := llm.NewAssistant(llm.Deps{
		Config:   cfg,
		Store:    st,
		HostProv: stubHostProvider{},
	})
	_, _, err = asst.HandleQuery(context.Background(), 10001, "hi")
	if err == nil || !strings.Contains(err.Error(), "HTTP 400") || !strings.Contains(err.Error(), "invalid model xyz") {
		t.Fatalf("expected upstream error detail in returned error, got: %v", err)
	}
}

func TestLLMReplyRedactsQuotedIPsAndRejectsInvalidQuotaProposal(t *testing.T) {
	var seenBodies []string
	var callNum atomic.Int32
	var mu sync.Mutex

	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		seenBodies = append(seenBodies, string(raw))
		mu.Unlock()

		n := callNum.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			// Reply 1: respond normally so turn 1 is saved into session history.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": "已核查"}}},
			})
		case 2:
			// Turn 2: attempt an invalid set_quota proposal missing monthly_bytes!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id":   "bad-q",
							"type": "function",
							"function": map[string]any{
								"name":      "propose_action",
								"arguments": `{"action":"set_quota","scope":"user","target":"u1","on_full":"auto_ban"}`,
							},
						}},
					},
				}},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": "配额参数缺失，未生成提案。"}}},
			})
		}
	}))
	defer llmSrv.Close()

	cfg := makeLLMCfg(t, "http://127.0.0.1:9090", llmSrv.URL, filepath.Join(t.TempDir(), "access.log"), false)
	st, err := store.Open(filepath.Join(t.TempDir(), "pg.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	asst := llm.NewAssistant(llm.Deps{
		Config:   cfg,
		Store:    st,
		HostProv: stubHostProvider{},
	})

	// Turn 1: Admin replies to an SSH login alert containing raw source IP 203.0.113.99 and relay IP 10.0.0.1 + domain.
	_, _, err = asst.HandleQueryWithReply(context.Background(), 10001, "查一下", &bot.ReplyInfo{
		MessageTime: time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC),
		Text:        "落地机 SSH(8086) 成功登录：admin，来源 203.0.113.99；中转 10.0.0.1；域名 secret.example.com",
	})
	if err != nil {
		t.Fatalf("turn 1 failed: %v", err)
	}

	// Turn 2: Follow-up query must ALSO not receive raw IP in history, AND invalid set_quota proposal must be rejected with no card!
	_, kb, err := asst.HandleQuery(context.Background(), 10001, "把 u1 配额设一下")
	if err != nil {
		t.Fatalf("turn 2 failed: %v", err)
	}
	if kb != nil {
		t.Fatalf("invalid set_quota proposal (monthly_bytes=0) must NOT generate a confirmation card")
	}

	mu.Lock()
	allPayloads := strings.Join(seenBodies, "\n")
	mu.Unlock()
	for _, forbidden := range []string{"203.0.113.99", "10.0.0.1", "secret.example.com"} {
		if strings.Contains(allPayloads, forbidden) {
			t.Fatalf("quoted reply leaked %q to LLM or session history:\n%s", forbidden, allPayloads)
		}
	}
	if !strings.Contains(allPayloads, "monthly_bytes") {
		t.Fatalf("expected tool error mentioning monthly_bytes validation failure, got:\n%s", allPayloads)
	}
}

func TestLLMAuditQueryDoesNotLeakRawIPsInErrorResult(t *testing.T) {
	var seenBodies []string
	var callNum atomic.Int32
	var mu sync.Mutex

	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		seenBodies = append(seenBodies, string(raw))
		mu.Unlock()

		n := callNum.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id":   "aud-1",
							"type": "function",
							"function": map[string]any{
								"name":      "query_ops_records",
								"arguments": `{"kind":"audit"}`,
							},
						}},
					},
				}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": "已查审计"}}},
		})
	}))
	defer llmSrv.Close()

	cfg := makeLLMCfg(t, "http://127.0.0.1:9090", llmSrv.URL, filepath.Join(t.TempDir(), "access.log"), true)
	st, err := store.Open(filepath.Join(t.TempDir(), "pg.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	_ = st.InsertAudit(context.Background(), store.AuditRecord{
		TS:         now,
		Actor:      "admin:10001",
		Action:     "block_ip",
		ParamsJSON: `{"ip":"203.0.113.77"}`,
		Result:     "partial: new connections blocked for 203.0.113.77, but disconnect failed",
	})

	asst := llm.NewAssistant(llm.Deps{
		Config:   cfg,
		Store:    st,
		HostProv: stubHostProvider{},
		Now:      func() time.Time { return now },
	})
	if _, _, err := asst.HandleQuery(context.Background(), 10001, "查一下审计日志"); err != nil {
		t.Fatalf("HandleQuery failed: %v", err)
	}

	mu.Lock()
	joined := strings.Join(seenBodies, "\n")
	mu.Unlock()
	if strings.Contains(joined, "203.0.113.77") {
		t.Fatalf("audit query leaked raw IP in result text to LLM:\n%s", joined)
	}
	if !strings.Contains(joined, `\"result\":\"partial\"`) && !strings.Contains(joined, `"result":"partial"`) {
		t.Fatalf("expected sanitized coarse result status \"partial\", got:\n%s", joined)
	}
}
