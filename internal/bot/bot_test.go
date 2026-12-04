package bot_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"proxy-guard/internal/blocker"
	"proxy-guard/internal/bot"
	"proxy-guard/internal/collector/clashapi"
	"proxy-guard/internal/collector/sshlog"
	"proxy-guard/internal/config"
	"proxy-guard/internal/detector"
	"proxy-guard/internal/identity"
	"proxy-guard/internal/store"
)

type sentTGMessage struct {
	ChatID      int64                     `json:"chat_id"`
	MessageID   int64                     `json:"message_id,omitempty"`
	Text        string                    `json:"text"`
	ReplyMarkup *bot.InlineKeyboardMarkup `json:"reply_markup,omitempty"`
	IsEdit      bool                      `json:"-"`
}

type fakeTGServer struct {
	mu       sync.Mutex
	nextID   int64
	messages []sentTGMessage
	edits    []sentTGMessage
	notify   chan struct{}
	server   *httptest.Server
}

func newFakeTGServer() *fakeTGServer {
	s := &fakeTGServer{notify: make(chan struct{}, 64)}
	s.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/sendMessage"):
			var msg sentTGMessage
			_ = json.NewDecoder(r.Body).Decode(&msg)
			s.mu.Lock()
			s.nextID++
			msg.MessageID = s.nextID
			s.messages = append(s.messages, msg)
			s.mu.Unlock()
			select {
			case s.notify <- struct{}{}:
			default:
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":     true,
				"result": map[string]any{"message_id": msg.MessageID},
			})
		case strings.HasSuffix(r.URL.Path, "/editMessageText"):
			var msg sentTGMessage
			_ = json.NewDecoder(r.Body).Decode(&msg)
			msg.IsEdit = true
			s.mu.Lock()
			s.edits = append(s.edits, msg)
			s.mu.Unlock()
			select {
			case s.notify <- struct{}{}:
			default:
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		case strings.HasSuffix(r.URL.Path, "/sendChatAction"):
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		case strings.HasSuffix(r.URL.Path, "/answerCallbackQuery"):
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": []any{}})
		}
	}))
	return s
}

func (s *fakeTGServer) waitEdits(t *testing.T, want int) []sentTGMessage {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		s.mu.Lock()
		if len(s.edits) >= want {
			out := append([]sentTGMessage(nil), s.edits...)
			s.mu.Unlock()
			return out
		}
		s.mu.Unlock()
		select {
		case <-s.notify:
		case <-deadline:
			s.mu.Lock()
			got := len(s.edits)
			s.mu.Unlock()
			t.Fatalf("timed out waiting for %d edits (got %d)", want, got)
		}
	}
}

func (s *fakeTGServer) waitMessages(t *testing.T, want int) []sentTGMessage {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		s.mu.Lock()
		if len(s.messages) >= want {
			out := append([]sentTGMessage(nil), s.messages...)
			s.mu.Unlock()
			return out
		}
		s.mu.Unlock()
		select {
		case <-s.notify:
		case <-deadline:
			s.mu.Lock()
			got := len(s.messages)
			s.mu.Unlock()
			t.Fatalf("timed out waiting for %d messages (got %d)", want, got)
		}
	}
}

func (s *fakeTGServer) last() sentTGMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.messages[len(s.messages)-1]
}

func (s *fakeTGServer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.messages)
}

func (s *fakeTGServer) close() { s.server.Close() }

type fakeRunner struct {
	mu    sync.Mutex
	calls []string
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	if name == "ufw" && len(args) == 1 && args[0] == "status" {
		return []byte("443/tcp (v6) DENY 2001:db8::1 # pg-ipblock\n"), nil, nil
	}
	return nil, nil, nil
}

func TestBotAdminAuthAlertButtonsCommandsAndSSHMonitor(t *testing.T) {
	tgSrv := newFakeTGServer()
	defer tgSrv.close()

	selectors := map[string]string{"sel-u1": "direct", "sel-u2": "direct"}
	var clashMu sync.Mutex
	clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clashMu.Lock()
		defer clashMu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			_ = json.NewEncoder(w).Encode(clashapi.ConnectionsResponse{
				Connections: []clashapi.Connection{
					{ID: "c1", Chains: []string{"direct", "sel-u1"}, Metadata: clashapi.ConnectionMetadata{SourceIP: "10.0.0.1", Type: "vless/vless-in"}},
				},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/proxies/"):
			tag := strings.TrimPrefix(r.URL.Path, "/proxies/")
			_ = json.NewEncoder(w).Encode(map[string]any{"now": selectors[tag]})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/proxies/"):
			tag := strings.TrimPrefix(r.URL.Path, "/proxies/")
			var body struct{ Name string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			selectors[tag] = body.Name
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer clashSrv.Close()

	cfg, err := config.Parse([]byte(`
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
  external_controller: "` + strings.TrimPrefix(clashSrv.URL, "http://") + `"
telegram:
  bot_token: "test-token"
  admin_ids: [10001]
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
`))
	if err != nil {
		t.Fatalf("parse cfg: %v", err)
	}

	st, err := store.Open(filepath.Join(t.TempDir(), "pg.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 11, 27, 17, 0, 0, 0, cfg.Location())
	resolver := identity.NewRelayResolver(cfg.Relays)
	clashCli := clashapi.NewClient(cfg.ClashAPI.ExternalController, "", nil)
	det := detector.NewEngine(cfg.Thresholds, cfg.Location())
	ub := blocker.NewUserBlocker(st, clashCli, cfg.Users)
	runner := &fakeRunner{}
	ib := blocker.NewIPBlocker(st, clashCli, runner, cfg)

	b := bot.New(cfg, st, resolver, clashCli, det, ub, ib, bot.Options{
		APIBaseURL: tgSrv.server.URL,
		Now:        func() time.Time { return now },
	})

	ctx := context.Background()

	// 1. Non-admin message & callback MUST be silently dropped (0 messages sent, 0 state changes).
	b.HandleUpdate(ctx, bot.Update{Message: &bot.Message{From: &bot.User{ID: 99999}, Chat: &bot.Chat{ID: 99999}, Text: "/bans"}})
	b.HandleUpdate(ctx, bot.Update{CallbackQuery: &bot.CallbackQuery{ID: "cb-bad", From: &bot.User{ID: 99999}, Data: "ban_u:u1:60"}})
	if tgSrv.count() != 0 {
		t.Fatalf("non-admin must receive zero replies, got %d", tgSrv.count())
	}

	// 2. Startup notification
	b.NotifyStartup(ctx, store.ExitReasonAbnormal)
	if !strings.Contains(tgSrv.last().Text, "异常重启") {
		t.Fatalf("expected startup notification with 异常重启, got: %q", tgSrv.last().Text)
	}

	// 3. Alert keyboard matrix:
	// 3a. Shared Relay A unattributed -> ZERO buttons
	sharedAlert := detector.Alert{
		Rule:        detector.RulePrivateScan,
		Attribution: identity.Attribution{Source: "中转A", InboundTag: "vless-in", User: identity.UnattributedUser},
		Message:     "[中转A | vless-in | 未细分用户] scan",
	}
	b.PushAlert(ctx, sharedAlert)
	if tgSrv.last().ReplyMarkup != nil {
		t.Fatalf("shared relay unattributed alert must have NO buttons, got: %+v", tgSrv.last().ReplyMarkup)
	}

	// 3b. Exclusive Relay B unattributed -> ONLY IP block button
	exclAlert := detector.Alert{
		Rule:        detector.RulePrivateScan,
		Attribution: identity.Attribution{Source: "中转B", InboundTag: "vless-in", User: identity.UnattributedUser},
		Message:     "[中转B | vless-in | 未细分用户] scan",
	}
	b.PushAlert(ctx, exclAlert)
	exclBtns := tgSrv.last().ReplyMarkup
	if exclBtns == nil || len(exclBtns.InlineKeyboard[0]) != 1 || !strings.HasPrefix(exclBtns.InlineKeyboard[0][0].CallbackData, "ban_ip:中转B:") {
		t.Fatalf("exclusive relay unattributed alert must show ONLY IP block button, got: %+v", exclBtns)
	}

	// 3c. SSH 8086 success & 5m failure alerts -> ZERO buttons
	sshMon := sshlog.NewMonitor(8086)
	sshOK, ok := sshMon.HandleLine("Accepted publickey for ubuntu from 1.2.3.4 port 50000 ssh2", now)
	if !ok {
		t.Fatalf("expected SSH success alert")
	}
	b.PushAlert(ctx, sshOK)
	if tgSrv.last().ReplyMarkup != nil || !strings.Contains(tgSrv.last().Text, "8086") {
		t.Fatalf("SSH alert must have NO buttons and mention 8086, got: %+v", tgSrv.last())
	}
	sshMon.HandleLine("Failed password for root from 8.8.8.8 port 40000 ssh2", now)
	sshMon.HandleLine("Invalid user admin from 8.8.8.8 port 40001 ssh2", now.Add(1*time.Minute))
	sshFail, ok := sshMon.FlushFailures(now.Add(5 * time.Minute))
	if !ok || sshFail.Snapshot.Count != 2 {
		t.Fatalf("expected 5m aggregated SSH failure alert count=2, got ok=%v alert=%+v", ok, sshFail)
	}
	b.PushAlert(ctx, sshFail)
	if tgSrv.last().ReplyMarkup != nil {
		t.Fatalf("SSH failure alert must have NO buttons")
	}

	// 4. Admin clicks ban_u:u1:60 -> bans u1, /bans lists u1 with unban button, clicking unban restores u1
	b.HandleUpdate(ctx, bot.Update{CallbackQuery: &bot.CallbackQuery{
		ID: "cb1", From: &bot.User{ID: 10001}, Message: &bot.Message{Chat: &bot.Chat{ID: 10001}}, Data: "ban_u:u1:60",
	}})
	clashMu.Lock()
	if selectors["sel-u1"] != "pg-deny" {
		t.Fatalf("expected sel-u1 switched to pg-deny, got %q", selectors["sel-u1"])
	}
	clashMu.Unlock()

	b.HandleUpdate(ctx, bot.Update{Message: &bot.Message{From: &bot.User{ID: 10001}, Chat: &bot.Chat{ID: 10001}, Text: "/bans"}})
	bansMsg := tgSrv.last()
	if !strings.Contains(bansMsg.Text, "u1") || bansMsg.ReplyMarkup == nil || bansMsg.ReplyMarkup.InlineKeyboard[0][0].CallbackData != "unban_u:u1" {
		t.Fatalf("unexpected /bans response: %+v", bansMsg)
	}

	b.HandleUpdate(ctx, bot.Update{CallbackQuery: &bot.CallbackQuery{
		ID: "cb2", From: &bot.User{ID: 10001}, Message: &bot.Message{Chat: &bot.Chat{ID: 10001}}, Data: "unban_u:u1",
	}})
	clashMu.Lock()
	if selectors["sel-u1"] != "direct" {
		t.Fatalf("expected sel-u1 restored to direct after unban button, got %q", selectors["sel-u1"])
	}
	clashMu.Unlock()

	// 5. Admin clicks ban_ip:中转B:60 -> ufw + conntrack, then unban_ip:2001:db8::1
	b.HandleUpdate(ctx, bot.Update{CallbackQuery: &bot.CallbackQuery{
		ID: "cb3", From: &bot.User{ID: 10001}, Message: &bot.Message{Chat: &bot.Chat{ID: 10001}}, Data: "ban_ip:中转B:60",
	}})
	b.HandleUpdate(ctx, bot.Update{CallbackQuery: &bot.CallbackQuery{
		ID: "cb4", From: &bot.User{ID: 10001}, Message: &bot.Message{Chat: &bot.Chat{ID: 10001}}, Data: "unban_ip:2001:db8::1",
	}})

	// 6. Verify /users and /alerts
	_ = st.FlushTrafficHourly(ctx, map[store.TrafficBucketKey]store.TrafficDelta{
		{Hour: "2026-11-27T17", Attribution: identity.Attribution{Source: "中转A", InboundTag: "vless-in", Protocol: "vless", User: "u1"}}: {Up: 1024, Down: 2048},
	})
	_ = st.InsertAlert(ctx, sshOK.ToStoreRecord())

	b.HandleUpdate(ctx, bot.Update{Message: &bot.Message{From: &bot.User{ID: 10001}, Chat: &bot.Chat{ID: 10001}, Text: "/users"}})
	if !strings.Contains(tgSrv.last().Text, "u1") || !strings.Contains(tgSrv.last().Text, "vless") {
		t.Fatalf("unexpected /users output: %q", tgSrv.last().Text)
	}
	b.HandleUpdate(ctx, bot.Update{Message: &bot.Message{From: &bot.User{ID: 10001}, Chat: &bot.Chat{ID: 10001}, Text: "/alerts"}})
	if !strings.Contains(tgSrv.last().Text, "ssh_login") {
		t.Fatalf("unexpected /alerts output: %q", tgSrv.last().Text)
	}
}

func TestBotAsyncLLMNonBlockingReplyClearAndChunking(t *testing.T) {
	tgSrv := newFakeTGServer()
	defer tgSrv.close()

	cfg, err := config.Parse([]byte(`
ssh_port: 8086
proxy_ports: [{ port: 443, proto: tcp }]
timezone: Asia/Shanghai
billing: { mode: in_plus_out, reset_day: 1 }
singbox:
  main_config: /etc/sing-box/config.json
  conf_dir: /etc/sing-box/conf
  guard_config_output: /etc/sing-box/conf/00-pg-guard.json
  version_pin: "1.11.4"
clash_api: { external_controller: "127.0.0.1:9090" }
telegram:
  bot_token: "test-token"
  admin_ids: [10001]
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

	started := make(chan struct{}, 4)
	release := make(chan struct{})
	cancelled := make(chan struct{}, 2)

	var (
		mu             sync.Mutex
		gotReplyInfo   *bot.ReplyInfo
		clearCallCount int
		longMode       bool
	)

	clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			_ = json.NewEncoder(w).Encode(clashapi.ConnectionsResponse{})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/proxies/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"now": "pg-deny"})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/proxies/"):
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer clashSrv.Close()
	clashCli := clashapi.NewClient(strings.TrimPrefix(clashSrv.URL, "http://"), "", nil)
	ub := blocker.NewUserBlocker(st, clashCli, cfg.Users)

	b := bot.New(cfg, st, identity.NewRelayResolver(cfg.Relays), clashCli, nil, ub, nil, bot.Options{
		APIBaseURL: tgSrv.server.URL,
		Handlers: bot.CommandHandlers{
			Status: func(context.Context) (string, error) {
				return "STATUS_OK_IMMEDIATE", nil
			},
			ClearSession: func(adminID int64) {
				mu.Lock()
				clearCallCount++
				mu.Unlock()
			},
			FreeText: func(ctx context.Context, adminID int64, text string, reply *bot.ReplyInfo) (string, *bot.InlineKeyboardMarkup, error) {
				mu.Lock()
				gotReplyInfo = reply
				isLong := longMode
				mu.Unlock()
				started <- struct{}{}
				if isLong {
					return strings.Repeat("测", 4500), &bot.InlineKeyboardMarkup{
						InlineKeyboard: [][]bot.InlineButton{{{Text: "OK", CallbackData: "prop_ok:1"}}},
					}, nil
				}
				select {
				case <-release:
					return "诊断完成：u1 连接了 googlevideo.com", nil, nil
				case <-ctx.Done():
					cancelled <- struct{}{}
					return "", nil, ctx.Err()
				}
			},
		},
	})

	ctx := context.Background()
	alertUnix := time.Date(2026, 12, 3, 10, 20, 0, 0, cfg.Location()).Unix()

	// 1. Send free-text replying to an alert -> must immediately return placeholder & run async
	b.HandleUpdate(ctx, bot.Update{Message: &bot.Message{
		From: &bot.User{ID: 10001},
		Chat: &bot.Chat{ID: 10001},
		Text: "详细查查原因",
		ReplyToMessage: &bot.Message{
			MessageID: 77,
			Date:      alertUnix,
			Text:      "[中转A | vless-in | u1] 近 15 分钟流量 20.00 GB",
		},
	}})

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected async FreeText handler to start immediately")
	}

	// Placeholder message should already be sent.
	msgs := tgSrv.waitMessages(t, 1)
	if !strings.Contains(msgs[0].Text, "正在检索") {
		t.Fatalf("expected placeholder message first, got: %q", msgs[0].Text)
	}

	// 2. While LLM is blocked, BOTH /status AND emergency ban_u callback MUST respond immediately!
	b.HandleUpdate(ctx, bot.Update{Message: &bot.Message{
		From: &bot.User{ID: 10001},
		Chat: &bot.Chat{ID: 10001},
		Text: "/status",
	}})
	msgs = tgSrv.waitMessages(t, 2)
	if msgs[1].Text != "STATUS_OK_IMMEDIATE" {
		t.Fatalf("expected /status to respond without blocking on slow LLM, got: %q", msgs[1].Text)
	}

	b.HandleUpdate(ctx, bot.Update{CallbackQuery: &bot.CallbackQuery{
		ID:      "cb-emerg",
		From:    &bot.User{ID: 10001},
		Message: &bot.Message{Chat: &bot.Chat{ID: 10001}},
		Data:    "ban_u:u1:60",
	}})
	msgs = tgSrv.waitMessages(t, 3)
	if !strings.Contains(msgs[2].Text, "已停用账号 u1") {
		t.Fatalf("expected emergency ban_u callback to respond immediately during slow LLM, got: %q", msgs[2].Text)
	}

	// 3. Concurrent second free-text from same admin -> single-flight busy notice!
	b.HandleUpdate(ctx, bot.Update{Message: &bot.Message{
		From: &bot.User{ID: 10001},
		Chat: &bot.Chat{ID: 10001},
		Text: "再来一个问题",
	}})
	msgs = tgSrv.waitMessages(t, 4)
	if !strings.Contains(msgs[3].Text, "仍在分析中") {
		t.Fatalf("expected single-flight busy notice, got: %q", msgs[3].Text)
	}

	// 4. /clear cancels in-flight query and calls ClearSession!
	b.HandleUpdate(ctx, bot.Update{Message: &bot.Message{
		From: &bot.User{ID: 10001},
		Chat: &bot.Chat{ID: 10001},
		Text: "/clear",
	}})
	select {
	case <-cancelled:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected /clear to cancel in-flight LLM query")
	}
	mu.Lock()
	if clearCallCount != 1 || gotReplyInfo == nil || !strings.Contains(gotReplyInfo.Text, "20.00 GB") || gotReplyInfo.MessageTime.Unix() != alertUnix {
		t.Fatalf("unexpected clear/reply state: clear=%d reply=%+v", clearCallCount, gotReplyInfo)
	}
	longMode = true
	mu.Unlock()

	// 5. Long response (> 4096 runes) -> edits placeholder with first chunk and sends remainder with markup on final chunk!
	msgsBefore := tgSrv.count()
	b.HandleUpdate(ctx, bot.Update{Message: &bot.Message{
		From: &bot.User{ID: 10001},
		Chat: &bot.Chat{ID: 10001},
		Text: "输出长报告",
	}})
	// Expect placeholder (+1) + second chunk (+2) beyond msgsBefore
	allMsgs := tgSrv.waitMessages(t, msgsBefore+2)
	lastChunk := allMsgs[len(allMsgs)-1]
	if lastChunk.ReplyMarkup == nil || !strings.Contains(lastChunk.Text, "测") || len([]rune(lastChunk.Text)) > 4096 {
		t.Fatalf("expected final chunk <= 4096 runes with proposal markup attached, got len=%d markup=%+v", len([]rune(lastChunk.Text)), lastChunk.ReplyMarkup)
	}
	tgSrv.mu.Lock()
	foundLongEdit := false
	for _, ed := range tgSrv.edits {
		if strings.Contains(ed.Text, "测") && len([]rune(ed.Text)) <= 4096 {
			foundLongEdit = true
		}
	}
	tgSrv.mu.Unlock()
	if !foundLongEdit {
		t.Fatalf("expected placeholder edited with first chunk <= 4096 runes")
	}
}

func TestHelpStartAndUnknownCommands(t *testing.T) {
	cfg := &config.Config{
		Telegram: config.TelegramConfig{
			BotToken: "test-token",
			AdminIDs: []int64{10001},
		},
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "pg.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	tgSrv := newFakeTGServer()
	defer tgSrv.server.Close()

	b := bot.New(cfg, st, identity.NewRelayResolver(cfg.Relays), nil, nil, nil, nil, bot.Options{
		APIBaseURL: tgSrv.server.URL,
		Handlers: bot.CommandHandlers{
			FreeText: func(ctx context.Context, adminID int64, text string, replyInfo *bot.ReplyInfo) (string, *bot.InlineKeyboardMarkup, error) {
				return "ok", nil, nil
			},
		},
	})

	ctx := context.Background()
	b.HandleUpdate(ctx, bot.Update{Message: &bot.Message{
		From: &bot.User{ID: 10001},
		Chat: &bot.Chat{ID: 10001},
		Text: "/help",
	}})
	b.HandleUpdate(ctx, bot.Update{Message: &bot.Message{
		From: &bot.User{ID: 10001},
		Chat: &bot.Chat{ID: 10001},
		Text: "/start",
	}})
	b.HandleUpdate(ctx, bot.Update{Message: &bot.Message{
		From: &bot.User{ID: 10001},
		Chat: &bot.Chat{ID: 10001},
		Text: "/relays",
	}})

	msgs := tgSrv.waitMessages(t, 3)
	for _, idx := range []int{0, 1} {
		for _, want := range []string{"/status", "/traffic", "/users", "/alerts", "/bans", "/limits", "/backup", "/clear", "/help", "自然语言排障助手"} {
			if !strings.Contains(msgs[idx].Text, want) {
				t.Fatalf("help msg[%d] missing %q: %s", idx, want, msgs[idx].Text)
			}
		}
	}
	if !strings.Contains(msgs[2].Text, "未知指令 /relays") || !strings.Contains(msgs[2].Text, "/help") {
		t.Fatalf("expected unknown command hint, got: %q", msgs[2].Text)
	}
}

func TestBotRejectsAdminCommandsAndCallbacksInGroupChats(t *testing.T) {
	cfg := &config.Config{
		Telegram: config.TelegramConfig{
			BotToken: "test-token",
			AdminIDs: []int64{10001},
		},
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "pg.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	tgSrv := newFakeTGServer()
	defer tgSrv.close()

	b := bot.New(cfg, st, identity.NewRelayResolver(cfg.Relays), nil, nil, nil, nil, bot.Options{
		APIBaseURL: tgSrv.server.URL,
		Handlers: bot.CommandHandlers{
			Status: func(context.Context) (string, error) { return "secret status", nil },
		},
	})

	ctx := context.Background()
	// Admin sending /status in a group or supergroup must be silently dropped.
	b.HandleUpdate(ctx, bot.Update{Message: &bot.Message{
		From: &bot.User{ID: 10001},
		Chat: &bot.Chat{ID: -100123456, Type: "supergroup"},
		Text: "/status",
	}})
	b.HandleUpdate(ctx, bot.Update{Message: &bot.Message{
		From: &bot.User{ID: 10001},
		Chat: &bot.Chat{ID: -987654, Type: "group"},
		Text: "/alerts",
	}})
	// Admin clicking a button in a group chat must also be silently dropped.
	b.HandleUpdate(ctx, bot.Update{CallbackQuery: &bot.CallbackQuery{
		ID:      "cb-group",
		From:    &bot.User{ID: 10001},
		Message: &bot.Message{Chat: &bot.Chat{ID: -100123456, Type: "supergroup"}},
		Data:    "ban_u:u1:60",
	}})
	// Even if Type is omitted, mismatched chat.ID != from.ID must be rejected.
	b.HandleUpdate(ctx, bot.Update{Message: &bot.Message{
		From: &bot.User{ID: 10001},
		Chat: &bot.Chat{ID: 20002},
		Text: "/help",
	}})

	if tgSrv.count() != 0 {
		t.Fatalf("expected 0 messages sent to non-private chats, got %d", tgSrv.count())
	}

	// Private chat with matching admin ID succeeds.
	b.HandleUpdate(ctx, bot.Update{Message: &bot.Message{
		From: &bot.User{ID: 10001},
		Chat: &bot.Chat{ID: 10001, Type: "private"},
		Text: "/status",
	}})
	msgs := tgSrv.waitMessages(t, 1)
	if msgs[0].ChatID != 10001 || msgs[0].Text != "secret status" {
		t.Fatalf("expected private admin reply, got: %+v", msgs[0])
	}
}

func TestSendDocumentUsesLongerUploadTimeoutThanShortSendTimeout(t *testing.T) {
	slowTG := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/sendDocument") {
			time.Sleep(150 * time.Millisecond)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	defer slowTG.Close()

	cfg := &config.Config{
		Telegram: config.TelegramConfig{
			BotToken: "test-token",
			AdminIDs: []int64{10001},
		},
	}
	b := bot.New(cfg, nil, nil, nil, nil, nil, nil, bot.Options{
		APIBaseURL:    slowTG.URL,
		SendTimeout:   50 * time.Millisecond,
		UploadTimeout: 1 * time.Second,
	})

	if err := b.SendDocument(context.Background(), 10001, "backup.tar.gz.age", []byte("encrypted")); err != nil {
		t.Fatalf("expected SendDocument to use UploadTimeout (>150ms) instead of short SendTimeout (50ms), got: %v", err)
	}
}
