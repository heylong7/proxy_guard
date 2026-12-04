package bot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"proxy-guard/internal/blocker"
	"proxy-guard/internal/collector/clashapi"
	"proxy-guard/internal/config"
	"proxy-guard/internal/detector"
	"proxy-guard/internal/identity"
	"proxy-guard/internal/store"
)

const (
	defaultAPIBase          = "https://api.telegram.org"
	maxTelegramMessageRunes = 4096
)

type InlineButton struct {
	Text         string `json:"text"`
	CallbackData string `json:"callback_data"`
}

type InlineKeyboardMarkup struct {
	InlineKeyboard [][]InlineButton `json:"inline_keyboard"`
}

type Update struct {
	UpdateID      int64          `json:"update_id"`
	Message       *Message       `json:"message,omitempty"`
	CallbackQuery *CallbackQuery `json:"callback_query,omitempty"`
}

type Message struct {
	MessageID      int64    `json:"message_id"`
	Date           int64    `json:"date,omitempty"`
	From           *User    `json:"from,omitempty"`
	Chat           *Chat    `json:"chat,omitempty"`
	Text           string   `json:"text,omitempty"`
	Caption        string   `json:"caption,omitempty"`
	ReplyToMessage *Message `json:"reply_to_message,omitempty"`
}

type ReplyInfo struct {
	MessageTime time.Time
	Text        string
}

type CallbackQuery struct {
	ID      string   `json:"id"`
	From    *User    `json:"from,omitempty"`
	Message *Message `json:"message,omitempty"`
	Data    string   `json:"data,omitempty"`
}

type User struct {
	ID int64 `json:"id"`
}

type Chat struct {
	ID   int64  `json:"id"`
	Type string `json:"type,omitempty"`
}

type notifyJob struct {
	text   string
	markup *InlineKeyboardMarkup
}

const (
	defaultPollTimeout   = 35 * time.Second
	defaultUploadTimeout = 35 * time.Second
	defaultSendTimeout   = 10 * time.Second
	notifyQueueCap       = 64
)

type CommandHandlers struct {
	Status           func(ctx context.Context) (string, error)
	Traffic          func(ctx context.Context) (string, error)
	Limits           func(ctx context.Context) (string, error)
	UsersExtra       func(ctx context.Context, user string) string
	Backup           func(ctx context.Context) (filename string, encrypted []byte, err error)
	ProposalCallback func(ctx context.Context, adminID int64, approve bool, nonce string) (string, error)
	FreeText         func(ctx context.Context, adminID int64, text string, reply *ReplyInfo) (replyText string, markup *InlineKeyboardMarkup, err error)
	ClearSession     func(adminID int64)
}

type inFlightQuery struct {
	cancel context.CancelFunc
	seq    uint64
}

type Bot struct {
	token        string
	baseURL      string
	httpClient   *http.Client
	pollClient   *http.Client
	uploadClient *http.Client
	sendTimeout  time.Duration
	adminSet     map[int64]struct{}
	adminIDs     []int64
	cfg          *config.Config
	store        *store.Store
	resolver     *identity.RelayResolver
	clash        *clashapi.Client
	detector     *detector.Engine
	userBlocker  *blocker.UserBlocker
	ipBlocker    *blocker.IPBlocker
	now          func() time.Time
	handlers     CommandHandlers

	notifyCh   chan notifyJob
	notifyOnce sync.Once

	inFlightMu  sync.Mutex
	inFlight    map[int64]*inFlightQuery
	inFlightSeq uint64
}

type Options struct {
	APIBaseURL    string
	HTTPClient    *http.Client
	SendTimeout   time.Duration
	UploadTimeout time.Duration
	Now           func() time.Time
	Handlers      CommandHandlers
}

func New(
	cfg *config.Config,
	st *store.Store,
	resolver *identity.RelayResolver,
	clash *clashapi.Client,
	det *detector.Engine,
	ub *blocker.UserBlocker,
	ib *blocker.IPBlocker,
	opts Options,
) *Bot {
	base := strings.TrimRight(opts.APIBaseURL, "/")
	if base == "" {
		base = defaultAPIBase
	}
	sendTimeout := opts.SendTimeout
	if sendTimeout <= 0 {
		sendTimeout = defaultSendTimeout
	}
	uploadTimeout := opts.UploadTimeout
	if uploadTimeout <= 0 {
		uploadTimeout = defaultUploadTimeout
	}
	sendCli := opts.HTTPClient
	pollCli := opts.HTTPClient
	uploadCli := opts.HTTPClient
	if sendCli == nil {
		sendCli = &http.Client{Timeout: sendTimeout}
		pollCli = &http.Client{Timeout: defaultPollTimeout}
		uploadCli = &http.Client{Timeout: uploadTimeout}
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	admins := make(map[int64]struct{}, len(cfg.Telegram.AdminIDs))
	for _, id := range cfg.Telegram.AdminIDs {
		admins[id] = struct{}{}
	}
	return &Bot{
		token:        cfg.Telegram.BotToken,
		baseURL:      base,
		httpClient:   sendCli,
		pollClient:   pollCli,
		uploadClient: uploadCli,
		sendTimeout:  sendTimeout,
		adminSet:     admins,
		adminIDs:     append([]int64(nil), cfg.Telegram.AdminIDs...),
		cfg:          cfg,
		store:        st,
		resolver:     resolver,
		clash:        clash,
		detector:     det,
		userBlocker:  ub,
		ipBlocker:    ib,
		now:          nowFn,
		handlers:     opts.Handlers,
		notifyCh:     make(chan notifyJob, notifyQueueCap),
		inFlight:     make(map[int64]*inFlightQuery),
	}
}

func (b *Bot) SetHandlers(h CommandHandlers) {
	b.handlers = h
}

func (b *Bot) isAdmin(u *User) bool {
	if u == nil {
		return false
	}
	_, ok := b.adminSet[u.ID]
	return ok
}

func (b *Bot) isPrivateAdminChat(from *User, chat *Chat) bool {
	if !b.isAdmin(from) || chat == nil {
		return false
	}
	if chat.Type != "" && !strings.EqualFold(chat.Type, "private") {
		return false
	}
	return chat.ID == from.ID
}

func (b *Bot) StartNotifier(ctx context.Context) {
	b.notifyOnce.Do(func() {
		go b.runNotifier(ctx)
	})
}

func (b *Bot) runNotifier(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-b.notifyCh:
			for _, id := range b.adminIDs {
				if ctx.Err() != nil {
					return
				}
				sendCtx, cancel := context.WithTimeout(ctx, b.sendTimeout)
				_ = b.SendMessage(sendCtx, id, job.text, job.markup)
				cancel()
			}
		}
	}
}

func (b *Bot) EnqueueBroadcast(text string, markup *InlineKeyboardMarkup) bool {
	if b == nil || b.notifyCh == nil {
		return false
	}
	select {
	case b.notifyCh <- notifyJob{text: text, markup: markup}:
		return true
	default:
		return false
	}
}

func (b *Bot) EnqueueStartup(reason store.ExitReason) bool {
	return b.EnqueueBroadcast(formatStartupMessage(reason), nil)
}

func (b *Bot) EnqueueAlert(a detector.Alert) bool {
	return b.EnqueueBroadcast(a.Message, b.AlertKeyboard(a))
}

func (b *Bot) Run(ctx context.Context) error {
	b.StartNotifier(ctx)
	regCtx, cancel := context.WithTimeout(ctx, b.sendTimeout)
	b.registerCommands(regCtx)
	cancel()
	var offset int64
	for {
		if ctx.Err() != nil {
			return nil
		}
		updates, err := b.getUpdates(ctx, offset)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(2 * time.Second):
			}
			continue
		}
		for _, upd := range updates {
			if upd.UpdateID >= offset {
				offset = upd.UpdateID + 1
			}
			b.HandleUpdate(ctx, upd)
		}
	}
}

func (b *Bot) HandleUpdate(ctx context.Context, upd Update) {
	if upd.Message != nil {
		if !b.isPrivateAdminChat(upd.Message.From, upd.Message.Chat) {
			return // Silent drop for non-admin users or non-private chats (groups/channels).
		}
		b.handleMessage(ctx, upd.Message)
		return
	}
	if upd.CallbackQuery != nil {
		var cbChat *Chat
		if upd.CallbackQuery.Message != nil {
			cbChat = upd.CallbackQuery.Message.Chat
		}
		if !b.isPrivateAdminChat(upd.CallbackQuery.From, cbChat) {
			return // Silent drop for non-admin users or callbacks outside admin private chat.
		}
		b.handleCallback(ctx, upd.CallbackQuery)
	}
}

func formatStartupMessage(reason store.ExitReason) string {
	label := "首次启动"
	switch reason {
	case store.ExitReasonNormal:
		label = "正常停止"
	case store.ExitReasonAbnormal:
		label = "异常重启"
	}
	return fmt.Sprintf("proxy-guard 已启动（上次退出原因：%s）", label)
}

func (b *Bot) NotifyStartup(ctx context.Context, reason store.ExitReason) {
	b.Broadcast(ctx, formatStartupMessage(reason), nil)
}

func (b *Bot) PushAlert(ctx context.Context, a detector.Alert) {
	markup := b.AlertKeyboard(a)
	b.Broadcast(ctx, a.Message, markup)
}

func (b *Bot) Broadcast(ctx context.Context, text string, markup *InlineKeyboardMarkup) {
	for _, id := range b.adminIDs {
		sendCtx, cancel := context.WithTimeout(ctx, b.sendTimeout)
		_ = b.SendMessage(sendCtx, id, text, markup)
		cancel()
	}
}

func (b *Bot) AlertKeyboard(a detector.Alert) *InlineKeyboardMarkup {
	// SSH 8086, config drift, and data source outages NEVER offer block buttons.
	switch a.Rule {
	case detector.RuleSSHLogin, detector.RuleConfigDrift, detector.RuleLogSilence, detector.RuleClashAPIOutage:
		return nil
	}

	var row []InlineButton
	user := a.Attribution.User
	if user != "" && user != identity.UnattributedUser && user != identity.Wildcard {
		row = append(row, InlineButton{
			Text:         "停用该账号 1h",
			CallbackData: "ban_u:" + user + ":60",
		})
		if a.Rule == detector.RuleSingleDomainRate && a.Snapshot.Domain != "" {
			row = append(row, InlineButton{
				Text:         "域名加白名单",
				CallbackData: "wl_dom:" + a.Snapshot.Domain,
			})
		}
		if a.Rule == detector.RuleTraffic15m {
			row = append(row, InlineButton{
				Text:         "今日忽略",
				CallbackData: "ign_tr:" + user,
			})
		}
	} else if user == identity.UnattributedUser && b.resolver != nil && b.resolver.IsExclusiveSource(a.Attribution.Source) {
		row = append(row, InlineButton{
			Text:         "按来源 IP 封代理端口",
			CallbackData: "ban_ip:" + a.Attribution.Source + ":60",
		})
	}

	if len(row) == 0 {
		return nil
	}
	return &InlineKeyboardMarkup{InlineKeyboard: [][]InlineButton{row}}
}

func (b *Bot) handleMessage(ctx context.Context, msg *Message) {
	if msg.Chat == nil {
		return
	}
	chatID := msg.Chat.ID
	text := strings.TrimSpace(msg.Text)
	cmd := strings.Fields(text)
	if len(cmd) == 0 {
		return
	}

	switch strings.Split(cmd[0], "@")[0] {
	case "/bans":
		reply, markup, err := b.renderBans(ctx)
		if err != nil {
			_ = b.SendMessage(ctx, chatID, "查询封禁失败: "+err.Error(), nil)
			return
		}
		_ = b.SendMessage(ctx, chatID, reply, markup)

	case "/alerts":
		reply, err := b.renderAlerts(ctx)
		if err != nil {
			_ = b.SendMessage(ctx, chatID, "查询告警失败: "+err.Error(), nil)
			return
		}
		_ = b.SendMessage(ctx, chatID, reply, nil)

	case "/users":
		reply, err := b.renderUsers(ctx)
		if err != nil {
			_ = b.SendMessage(ctx, chatID, "查询用户失败: "+err.Error(), nil)
			return
		}
		_ = b.SendMessage(ctx, chatID, reply, nil)

	case "/status":
		if b.handlers.Status == nil {
			_ = b.SendMessage(ctx, chatID, "状态模块尚未启用", nil)
			return
		}
		reply, err := b.handlers.Status(ctx)
		if err != nil {
			reply = "查询状态失败: " + err.Error()
		}
		_ = b.SendMessage(ctx, chatID, reply, nil)

	case "/traffic":
		if b.handlers.Traffic == nil {
			_ = b.SendMessage(ctx, chatID, "流量报表尚未启用", nil)
			return
		}
		reply, err := b.handlers.Traffic(ctx)
		if err != nil {
			reply = "查询流量失败: " + err.Error()
		}
		_ = b.SendMessage(ctx, chatID, reply, nil)

	case "/limits":
		if b.handlers.Limits == nil {
			_ = b.SendMessage(ctx, chatID, "限额与限速模块尚未启用", nil)
			return
		}
		reply, err := b.handlers.Limits(ctx)
		if err != nil {
			reply = "查询限额失败: " + err.Error()
		}
		_ = b.SendMessage(ctx, chatID, reply, nil)

	case "/backup":
		if b.handlers.Backup == nil {
			_ = b.SendMessage(ctx, chatID, "备份模块尚未启用", nil)
			return
		}
		fname, payload, err := b.handlers.Backup(ctx)
		if err != nil {
			_ = b.SendMessage(ctx, chatID, "备份拒绝或失败: "+err.Error(), nil)
			return
		}
		if err := b.SendDocument(ctx, chatID, fname, payload); err != nil {
			_ = b.SendMessage(ctx, chatID, "发送加密备份失败: "+err.Error(), nil)
			return
		}
		b.recordAudit(ctx, fmt.Sprintf("admin:%d", msg.From.ID), "backup", map[string]any{"file": fname}, "ok")

	case "/help", "/start":
		_ = b.SendMessage(ctx, chatID, b.renderHelp(), nil)

	case "/clear":
		b.handleClearSession(ctx, msg.From.ID, chatID)

	default:
		if strings.HasPrefix(text, "/") {
			_ = b.SendMessage(ctx, chatID, fmt.Sprintf("未知指令 %s，发送 /help 查看可用指令。", strings.Split(cmd[0], "@")[0]), nil)
			return
		}
		if b.handlers.FreeText != nil {
			b.handleFreeTextAsync(ctx, msg.From.ID, chatID, text, extractReplyInfo(msg.ReplyToMessage))
		}
	}
}

func extractReplyInfo(ref *Message) *ReplyInfo {
	if ref == nil {
		return nil
	}
	content := strings.TrimSpace(ref.Text)
	if content == "" {
		content = strings.TrimSpace(ref.Caption)
	}
	if content == "" {
		return nil
	}
	var ts time.Time
	if ref.Date > 0 {
		ts = time.Unix(ref.Date, 0).UTC()
	}
	return &ReplyInfo{
		MessageTime: ts,
		Text:        content,
	}
}

func (b *Bot) renderHelp() string {
	var sb strings.Builder
	sb.WriteString("可用指令（零 Token 本地直出）：\n")
	sb.WriteString("- /status - 主机 CPU/内存/磁盘、Clash API 与日志源健康\n")
	sb.WriteString("- /traffic - 当前账期网卡水位、按中转/协议流量与未归因量\n")
	sb.WriteString("- /users - 各用户流量、活跃连接数与配额进度\n")
	sb.WriteString("- /alerts - 最近告警记录\n")
	sb.WriteString("- /bans - 当前生效封禁名单（附一键解封按钮）\n")
	sb.WriteString("- /limits - 月度配额与 tc 带宽限速状态\n")
	sb.WriteString("- /backup - 导出 age 加密数据库备份\n")
	sb.WriteString("- /clear - 清空当前排障对话上下文（并取消进行中的查询）\n")
	sb.WriteString("- /help - 显示本帮助菜单")
	if b.handlers.FreeText != nil {
		sb.WriteString("\n\n自然语言排障助手（已启用）：\n直接发送中文/英文问题（或直接回复某条告警消息追问），即可自动检索日志、连接与流量并给出诊断或待确认提案卡片。")
	}
	return sb.String()
}

func (b *Bot) registerCommands(ctx context.Context) {
	commands := []map[string]string{
		{"command": "status", "description": "主机与代理组件健康状态"},
		{"command": "traffic", "description": "当前账期流量与网卡水位"},
		{"command": "users", "description": "各用户流量与活跃连接数"},
		{"command": "alerts", "description": "最近告警记录"},
		{"command": "bans", "description": "封禁名单与一键解封"},
		{"command": "limits", "description": "月度配额与 tc 限速"},
		{"command": "backup", "description": "导出加密数据库备份"},
		{"command": "clear", "description": "清空排障对话上下文"},
		{"command": "help", "description": "显示指令帮助"},
	}
	_ = b.postJSON(ctx, "setMyCommands", map[string]any{"commands": commands}, nil)
}

func (b *Bot) handleClearSession(ctx context.Context, adminID, chatID int64) {
	b.inFlightMu.Lock()
	slot := b.inFlight[adminID]
	delete(b.inFlight, adminID)
	b.inFlightMu.Unlock()

	if slot != nil && slot.cancel != nil {
		slot.cancel()
	}
	if b.handlers.ClearSession != nil {
		b.handlers.ClearSession(adminID)
	}
	_ = b.SendMessage(ctx, chatID, "已清空当前排障对话上下文", nil)
}

func (b *Bot) handleFreeTextAsync(parentCtx context.Context, adminID, chatID int64, text string, replyInfo *ReplyInfo) {
	b.inFlightMu.Lock()
	if b.inFlight[adminID] != nil {
		b.inFlightMu.Unlock()
		_ = b.SendMessage(parentCtx, chatID, "上一条查询仍在分析中，请稍候（或发送 /clear 取消并重置会话）", nil)
		return
	}
	qCtx, cancel := context.WithCancel(parentCtx)
	b.inFlightSeq++
	slot := &inFlightQuery{cancel: cancel, seq: b.inFlightSeq}
	b.inFlight[adminID] = slot
	b.inFlightMu.Unlock()

	placeholderID, _ := b.SendMessageReturningID(parentCtx, chatID, "🔍 正在检索相关日志…", nil)

	go func() {
		defer func() {
			cancel()
			b.inFlightMu.Lock()
			if cur := b.inFlight[adminID]; cur != nil && cur.seq == slot.seq {
				delete(b.inFlight, adminID)
			}
			b.inFlightMu.Unlock()
		}()

		reply, markup, err := b.handlers.FreeText(qCtx, adminID, text, replyInfo)
		if err != nil {
			if errors.Is(err, context.Canceled) || qCtx.Err() != nil {
				if parentCtx.Err() == nil && placeholderID > 0 {
					_ = b.EditMessageText(parentCtx, chatID, placeholderID, "已取消本次日志检索。", nil)
				}
				return
			}
			b.deliverAsyncReply(parentCtx, chatID, placeholderID, "助手处理失败: "+err.Error(), nil)
			return
		}
		if strings.TrimSpace(reply) == "" {
			reply = "已完成日志检索，但未生成文本回复。"
		}
		b.deliverAsyncReply(parentCtx, chatID, placeholderID, reply, markup)
	}()
}

func (b *Bot) deliverAsyncReply(ctx context.Context, chatID, placeholderID int64, text string, markup *InlineKeyboardMarkup) {
	chunks := splitTelegramChunks(text, maxTelegramMessageRunes)
	if len(chunks) == 0 {
		return
	}
	startIdx := 0
	if placeholderID > 0 {
		var firstMarkup *InlineKeyboardMarkup
		if len(chunks) == 1 {
			firstMarkup = markup
		}
		if err := b.EditMessageText(ctx, chatID, placeholderID, chunks[0], firstMarkup); err == nil {
			startIdx = 1
		}
	}
	for i := startIdx; i < len(chunks); i++ {
		var m *InlineKeyboardMarkup
		if i == len(chunks)-1 {
			m = markup
		}
		_ = b.SendMessage(ctx, chatID, chunks[i], m)
	}
}

func (b *Bot) handleCallback(ctx context.Context, cb *CallbackQuery) {
	actor := fmt.Sprintf("admin:%d", cb.From.ID)
	var chatID int64
	if cb.Message != nil && cb.Message.Chat != nil {
		chatID = cb.Message.Chat.ID
	} else {
		chatID = cb.From.ID
	}

	parts := strings.Split(cb.Data, ":")
	var reply string

	switch parts[0] {
	case "ban_u":
		if len(parts) >= 3 && b.userBlocker != nil {
			user := parts[1]
			mins, _ := strconv.Atoi(parts[2])
			if mins <= 0 {
				mins = 60
			}
			now := b.now()
			exp := now.Add(time.Duration(mins) * time.Minute)
			if _, err := b.userBlocker.BanUser(ctx, user, "telegram button", actor, &exp, now); err != nil {
				var partial *blocker.PartialDisconnectError
				if errors.As(err, &partial) {
					reply = fmt.Sprintf("已阻止账号 %s 新连接（%d 分钟），但存量连接断开未确认完成（后台对账将自动重试）: %v", user, mins, partial.Cause)
				} else {
					reply = fmt.Sprintf("停用账号 %s 失败: %v", user, err)
				}
			} else {
				reply = fmt.Sprintf("已停用账号 %s（%d 分钟）", user, mins)
			}
		}

	case "unban_u":
		if len(parts) >= 2 && b.userBlocker != nil {
			user := parts[1]
			if err := b.userBlocker.UnbanUser(ctx, user, actor, store.BanStateRevoked, b.now()); err != nil {
				reply = fmt.Sprintf("解封账号 %s 失败: %v", user, err)
			} else {
				reply = fmt.Sprintf("已解除账号 %s 停用", user)
			}
		}

	case "ban_ip":
		if len(parts) >= 3 && b.ipBlocker != nil {
			relayName := parts[1]
			mins, _ := strconv.Atoi(parts[2])
			if mins <= 0 {
				mins = 60
			}
			ips := b.exclusiveRelayIPs(relayName)
			if len(ips) == 0 {
				reply = fmt.Sprintf("拒绝封禁：%s 不是独占中转", relayName)
			} else {
				now := b.now()
				exp := now.Add(time.Duration(mins) * time.Minute)
				var errs []string
				for _, ip := range ips {
					if _, err := b.ipBlocker.BlockIP(ctx, ip, "telegram button", actor, &exp, now); err != nil {
						errs = append(errs, err.Error())
					}
				}
				if len(errs) > 0 {
					reply = "封禁来源 IP 部分失败: " + strings.Join(errs, "; ")
				} else {
					reply = fmt.Sprintf("已按来源 IP 封禁独占中转 %s（%s，%d 分钟）", relayName, strings.Join(ips, ","), mins)
				}
			}
		}

	case "unban_ip":
		if len(parts) >= 2 && b.ipBlocker != nil {
			ip := strings.Join(parts[1:], ":") // IPv6 contains colons
			if err := b.ipBlocker.UnblockIP(ctx, ip, actor, store.BanStateRevoked, b.now()); err != nil {
				reply = fmt.Sprintf("解封 IP %s 失败: %v", ip, err)
			} else {
				reply = fmt.Sprintf("已解除 IP %s 代理端口封禁", ip)
			}
		}

	case "wl_dom":
		if len(parts) >= 2 && b.detector != nil {
			dom := parts[1]
			b.detector.AddDomainWhitelist(dom)
			b.recordAudit(ctx, actor, "whitelist_domain", map[string]any{"domain": dom}, "ok")
			reply = fmt.Sprintf("已将域名 %s 加入白名单", dom)
		}

	case "ign_tr":
		if len(parts) >= 2 && b.detector != nil {
			user := parts[1]
			b.detector.IgnoreTrafficToday(identity.Attribution{User: user}, b.now())
			b.recordAudit(ctx, actor, "ignore_traffic_today", map[string]any{"user": user}, "ok")
			reply = fmt.Sprintf("已对账号 %s 今日忽略短时大流量提醒", user)
		}

	case "prop_ok", "prop_no":
		if len(parts) >= 2 && b.handlers.ProposalCallback != nil {
			msg, err := b.handlers.ProposalCallback(ctx, cb.From.ID, parts[0] == "prop_ok", parts[1])
			if err != nil {
				reply = "提案执行失败: " + err.Error()
			} else {
				reply = msg
			}
		}
	}

	_ = b.answerCallback(ctx, cb.ID, reply)
	if reply != "" {
		_ = b.SendMessage(ctx, chatID, reply, nil)
	}
}

func (b *Bot) renderBans(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	bans, err := b.store.ListActiveBans(ctx, "")
	if err != nil {
		return "", nil, err
	}
	if len(bans) == 0 {
		return "当前无生效封禁。", nil, nil
	}
	var sb strings.Builder
	sb.WriteString("当前生效封禁：\n")
	var rows [][]InlineButton
	for _, rec := range bans {
		expStr := "永久"
		if rec.ExpiresAt != nil {
			expStr = rec.ExpiresAt.In(b.cfg.Location()).Format("2006-01-02 15:04")
		}
		fmt.Fprintf(&sb, "- [%s] %s（到期：%s，原因：%s）\n", rec.Kind, rec.Target, expStr, rec.Reason)
		cbData := "unban_u:" + rec.Target
		if rec.Kind == store.BanKindIP {
			cbData = "unban_ip:" + rec.Target
		}
		rows = append(rows, []InlineButton{{
			Text:         "解除 " + rec.Target,
			CallbackData: cbData,
		}})
	}
	return sb.String(), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) renderAlerts(ctx context.Context) (string, error) {
	alerts, err := b.store.QueryAlerts(ctx, 10)
	if err != nil {
		return "", err
	}
	if len(alerts) == 0 {
		return "近期无告警记录。", nil
	}
	var sb strings.Builder
	sb.WriteString("近期告警：\n")
	for _, a := range alerts {
		ts := a.TS.In(b.cfg.Location()).Format("01-02 15:04:05")
		fmt.Fprintf(&sb, "- [%s] %s %s %s\n", ts, a.Rule, a.ContextJSON, a.SnapshotJSON)
	}
	return sb.String(), nil
}

func (b *Bot) renderUsers(ctx context.Context) (string, error) {
	rows, err := b.store.QueryTrafficHourly(ctx)
	if err != nil {
		return "", err
	}
	byUserProto := make(map[string]map[string]int64)
	for _, r := range rows {
		if byUserProto[r.Key.User] == nil {
			byUserProto[r.Key.User] = make(map[string]int64)
		}
		byUserProto[r.Key.User][r.Key.Protocol] += r.Delta.Up + r.Delta.Down
	}

	activeConns := make(map[string]int)
	if b.clash != nil {
		if snap, err := b.clash.FetchConnections(ctx); err == nil {
			for _, conn := range snap.Connections {
				u := identity.ExtractUserFromChains(conn.Chains)
				activeConns[u]++
			}
		}
	}

	var sb strings.Builder
	sb.WriteString("用户流量与活跃连接：\n")
	for _, u := range b.cfg.Users {
		protos := byUserProto[u.Name]
		var total int64
		var parts []string
		keys := make([]string, 0, len(protos))
		for p := range protos {
			keys = append(keys, p)
		}
		sort.Strings(keys)
		for _, p := range keys {
			total += protos[p]
			parts = append(parts, fmt.Sprintf("%s:%s", p, FormatBytes(protos[p])))
		}
		detail := "0 B"
		if len(parts) > 0 {
			detail = strings.Join(parts, ", ")
		}
		extra := ""
		if b.handlers.UsersExtra != nil {
			extra = b.handlers.UsersExtra(ctx, u.Name)
		}
		fmt.Fprintf(&sb, "- %s：总计 %s（%s），活跃连接 %d%s\n", u.Name, FormatBytes(total), detail, activeConns[u.Name], extra)
	}
	return sb.String(), nil
}

func (b *Bot) exclusiveRelayIPs(relayName string) []string {
	for _, r := range b.cfg.Relays {
		if r.Name == relayName && r.Exclusive {
			return append([]string(nil), r.IPs...)
		}
	}
	return nil
}

func (b *Bot) getUpdates(ctx context.Context, offset int64) ([]Update, error) {
	url := fmt.Sprintf("%s/bot%s/getUpdates?timeout=30&offset=%d", b.baseURL, b.token, offset)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := b.pollClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var parsed struct {
		OK     bool     `json:"ok"`
		Result []Update `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, err
	}
	return parsed.Result, nil
}

func (b *Bot) SendMessage(ctx context.Context, chatID int64, text string, markup *InlineKeyboardMarkup) error {
	chunks := splitTelegramChunks(text, maxTelegramMessageRunes)
	for i, chunk := range chunks {
		var m *InlineKeyboardMarkup
		if i == len(chunks)-1 {
			m = markup
		}
		if _, err := b.SendMessageReturningID(ctx, chatID, chunk, m); err != nil {
			return err
		}
	}
	return nil
}

func (b *Bot) SendMessageReturningID(ctx context.Context, chatID int64, text string, markup *InlineKeyboardMarkup) (int64, error) {
	payload := map[string]any{
		"chat_id": chatID,
		"text":    text,
	}
	if markup != nil {
		payload["reply_markup"] = markup
	}
	var parsed struct {
		OK     bool `json:"ok"`
		Result struct {
			MessageID int64 `json:"message_id"`
		} `json:"result"`
	}
	if err := b.postJSON(ctx, "sendMessage", payload, &parsed); err != nil {
		return 0, err
	}
	return parsed.Result.MessageID, nil
}

func (b *Bot) EditMessageText(ctx context.Context, chatID, messageID int64, text string, markup *InlineKeyboardMarkup) error {
	payload := map[string]any{
		"chat_id":    chatID,
		"message_id": messageID,
		"text":       text,
	}
	if markup != nil {
		payload["reply_markup"] = markup
	}
	return b.postJSON(ctx, "editMessageText", payload, nil)
}

func (b *Bot) postJSON(ctx context.Context, method string, payload any, out any) error {
	raw, _ := json.Marshal(payload)
	url := fmt.Sprintf("%s/bot%s/%s", b.baseURL, b.token, method)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("telegram %s HTTP %d", method, resp.StatusCode)
	}
	if out != nil {
		_ = json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

func splitTelegramChunks(text string, maxRunes int) []string {
	if maxRunes <= 0 {
		maxRunes = maxTelegramMessageRunes
	}
	runes := []rune(text)
	if len(runes) <= maxRunes {
		return []string{text}
	}
	var out []string
	for len(runes) > 0 {
		if len(runes) <= maxRunes {
			out = append(out, string(runes))
			break
		}
		cut := maxRunes
		for i := maxRunes; i > maxRunes/2; i-- {
			if runes[i-1] == '\n' {
				cut = i
				break
			}
		}
		out = append(out, string(runes[:cut]))
		runes = runes[cut:]
	}
	return out
}

func (b *Bot) SendDocument(ctx context.Context, chatID int64, filename string, content []byte) error {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	_ = mw.WriteField("chat_id", strconv.FormatInt(chatID, 10))
	part, err := mw.CreateFormFile("document", filename)
	if err != nil {
		return err
	}
	if _, err := io.Copy(part, bytes.NewReader(content)); err != nil {
		return err
	}
	if err := mw.Close(); err != nil {
		return err
	}

	url := fmt.Sprintf("%s/bot%s/sendDocument", b.baseURL, b.token)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, &body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := b.uploadClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("telegram sendDocument HTTP %d", resp.StatusCode)
	}
	return nil
}

func (b *Bot) answerCallback(ctx context.Context, callbackID, text string) error {
	return b.postJSON(ctx, "answerCallbackQuery", map[string]any{"callback_query_id": callbackID, "text": text}, nil)
}

func (b *Bot) recordAudit(ctx context.Context, actor, action string, params map[string]any, result string) {
	raw, _ := json.Marshal(params)
	_ = b.store.InsertAudit(ctx, store.AuditRecord{
		TS:         b.now(),
		Actor:      actor,
		Action:     action,
		ParamsJSON: string(raw),
		Result:     result,
	})
}

func FormatBytes(n int64) string {
	const (
		kb = 1024.0
		mb = kb * 1024
		gb = mb * 1024
	)
	f := float64(n)
	switch {
	case f >= gb:
		return fmt.Sprintf("%.2f GB", f/gb)
	case f >= mb:
		return fmt.Sprintf("%.2f MB", f/mb)
	case f >= kb:
		return fmt.Sprintf("%.1f KB", f/kb)
	default:
		return fmt.Sprintf("%d B", n)
	}
}
