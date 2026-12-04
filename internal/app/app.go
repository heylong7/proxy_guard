package app

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	"proxy-guard/internal/backup"
	"proxy-guard/internal/blocker"
	"proxy-guard/internal/bot"
	"proxy-guard/internal/collector/clashapi"
	"proxy-guard/internal/collector/hostmetrics"
	"proxy-guard/internal/collector/singlog"
	"proxy-guard/internal/collector/sshlog"
	"proxy-guard/internal/config"
	"proxy-guard/internal/detector"
	"proxy-guard/internal/identity"
	"proxy-guard/internal/llm"
	"proxy-guard/internal/logquery"
	"proxy-guard/internal/singbox"
	"proxy-guard/internal/store"
	"proxy-guard/internal/sys"
	"sort"
	"strings"
)

const (
	DefaultFlushInterval     = 60 * time.Second
	DefaultWatchdogInterval  = 20 * time.Second
	DefaultReconcileInterval = 5 * time.Minute
	DefaultNICInterval       = 1 * time.Minute
	DBFileName               = "proxy-guard.db"
)

type LogSourceRunner interface {
	Run(ctx context.Context, onLine func(string)) error
}

type Options struct {
	Now               func() time.Time
	HTTPClient        *http.Client
	Runner            sys.CommandRunner
	HostMetrics       hostmetrics.Provider
	PollTicks         <-chan time.Time
	FlushTicks        <-chan time.Time
	WatchdogTicks     <-chan time.Time
	ReconcileTicks    <-chan time.Time
	NICTicks          <-chan time.Time
	LogRunner         LogSourceRunner
	SSHRunner         LogSourceRunner
	DisableLogTail    bool
	DisableBot        bool
	TelegramAPIBase   string
	SDNotify          func(string) error
	OnStartup         func(store.ExitReason)
	OnSingBoxRestart  func()
	OnDataSourceAlert func(string)
	OnAlert           func(detector.Alert)
}

type Runtime struct {
	cfg         *config.Config
	store       *store.Store
	resolver    *identity.RelayResolver
	clashCli    *clashapi.Client
	collector   *clashapi.Collector
	parser      *singlog.Parser
	detector    *detector.Engine
	sshMonitor  *sshlog.Monitor
	hostProv    hostmetrics.Provider
	nicTracker  *hostmetrics.NICTracker
	userBlocker *blocker.UserBlocker
	ipBlocker   *blocker.IPBlocker
	quotaMgr    *blocker.QuotaManager
	tcMgr       *blocker.TCManager
	llmAsst     *llm.Assistant
	tgBot       *bot.Bot
	opts        Options

	startedAt     time.Time
	logMu         sync.Mutex
	lastLogTime   time.Time
	lastClashOK   bool
	lastActiveCnt int
}

func NewRuntime(cfg *config.Config, opts Options) (*Runtime, error) {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.SDNotify == nil {
		opts.SDNotify = sys.SDNotify
	}
	if opts.Runner == nil {
		opts.Runner = sys.ExecRunner{}
	}
	if opts.HostMetrics == nil {
		opts.HostMetrics = hostmetrics.GopsutilProvider{}
	}

	dbPath := filepath.Join(cfg.DataDir, DBFileName)
	st, err := store.Open(dbPath)
	if err != nil {
		return nil, err
	}

	resolver := identity.NewRelayResolver(cfg.Relays)
	client := clashapi.NewClient(cfg.ClashAPI.ExternalController, cfg.ClashAPI.Secret, opts.HTTPClient)
	userBlocker := blocker.NewUserBlocker(st, client, cfg.Users)
	ipBlocker := blocker.NewIPBlocker(st, client, opts.Runner, cfg)
	quotaMgr := blocker.NewQuotaManager(cfg, st, userBlocker)
	_ = quotaMgr.SyncFromConfig(context.Background())
	tcMgr := blocker.NewTCManager(cfg, st, opts.Runner)
	_ = tcMgr.SyncFromConfig(context.Background())
	restartHandler := func() {
		_ = userBlocker.ReconcileUsers(context.Background(), opts.Now())
		if opts.OnSingBoxRestart != nil {
			opts.OnSingBoxRestart()
		}
	}
	var rt *Runtime
	outageHandler := func(msg string) {
		if rt != nil {
			rt.dispatchAlerts(context.Background(), []detector.Alert{{
				Rule: detector.RuleClashAPIOutage,
				Time: opts.Now(),
				Attribution: identity.Attribution{
					Source:     identity.Wildcard,
					InboundTag: identity.Wildcard,
					Protocol:   identity.Wildcard,
					User:       identity.Wildcard,
				},
				Message: msg,
			}})
		}
		if opts.OnDataSourceAlert != nil {
			opts.OnDataSourceAlert(msg)
		}
	}
	collector := clashapi.NewCollector(client, resolver, cfg.Location(), restartHandler, outageHandler)
	knownUsers := make([]string, 0, len(cfg.Users))
	for _, u := range cfg.Users {
		knownUsers = append(knownUsers, u.Name)
	}
	parser := singlog.NewParser(resolver, knownUsers...)
	det := detector.NewEngine(cfg.Thresholds, cfg.Location())
	sshMon := sshlog.NewMonitor(cfg.SSHPort)
	nicTracker := hostmetrics.NewNICTracker()

	var tgBot *bot.Bot
	if !opts.DisableBot && cfg.Telegram.BotToken != "" && len(cfg.Telegram.AdminIDs) > 0 {
		tgBot = bot.New(cfg, st, resolver, client, det, userBlocker, ipBlocker, bot.Options{
			APIBaseURL: opts.TelegramAPIBase,
			HTTPClient: opts.HTTPClient,
			Now:        opts.Now,
		})
	}

	rt = &Runtime{
		cfg:         cfg,
		store:       st,
		resolver:    resolver,
		clashCli:    client,
		collector:   collector,
		parser:      parser,
		detector:    det,
		sshMonitor:  sshMon,
		hostProv:    opts.HostMetrics,
		nicTracker:  nicTracker,
		userBlocker: userBlocker,
		ipBlocker:   ipBlocker,
		quotaMgr:    quotaMgr,
		tcMgr:       tcMgr,
		tgBot:       tgBot,
		opts:        opts,
		startedAt:   opts.Now(),
	}

	ipBlocker.SetOnNotice(func(msg string) {
		rt.dispatchAlerts(context.Background(), []detector.Alert{{
			Rule: detector.RuleConfigDrift,
			Time: opts.Now(),
			Attribution: identity.Attribution{
				Source:     identity.Wildcard,
				InboundTag: identity.Wildcard,
				Protocol:   identity.Wildcard,
				User:       identity.Wildcard,
			},
			Message: msg,
		}})
	})

	var llmAsst *llm.Assistant
	if cfg.LLM.BaseURL != "" {
		logScanner := logquery.NewScanner(cfg, resolver, nil)
		llmAsst = llm.NewAssistant(llm.Deps{
			Config:      cfg,
			Store:       st,
			HostProv:    opts.HostMetrics,
			Detector:    det,
			Collector:   collector,
			LogScanner:  logScanner,
			Resolver:    resolver,
			UserBlocker: userBlocker,
			QuotaMgr:    quotaMgr,
			TCMgr:       tcMgr,
			HealthFunc:  rt.healthSnapshot,
			HTTPClient:  opts.HTTPClient,
			Now:         opts.Now,
		})
		rt.llmAsst = llmAsst
	}

	if tgBot != nil {
		h := bot.CommandHandlers{
			Status:  rt.RenderStatus,
			Traffic: rt.RenderTraffic,
			Limits:  rt.RenderLimits,
			UsersExtra: func(ctx context.Context, user string) string {
				return rt.quotaMgr.FormatUserExtra(ctx, rt.opts.Now(), user)
			},
			Backup: func(ctx context.Context) (string, []byte, error) {
				return backup.CreateEncryptedArchive(ctx, rt.cfg, rt.store, rt.opts.Now())
			},
		}
		if llmAsst != nil {
			h.ProposalCallback = llmAsst.HandleProposalCallback
			h.ClearSession = llmAsst.ClearSession
			h.FreeText = llmAsst.HandleQueryWithReply
		}
		tgBot.SetHandlers(h)
	}

	collector.SetOnPollSummary(func(now time.Time, summary clashapi.PollSummary) {
		rt.logMu.Lock()
		rt.lastClashOK = true
		rt.lastActiveCnt = summary.TotalActive
		lastLog := rt.lastLogTime
		rt.logMu.Unlock()

		var triggered []detector.Alert
		triggered = append(triggered, det.EvaluateActiveConnections(now, summary.ActiveByAttr)...)
		for attr, deltaBytes := range summary.BytesByAttr {
			triggered = append(triggered, det.RecordTrafficBytes(now, attr, deltaBytes)...)
		}
		triggered = append(triggered, det.EvaluateLogSilence(now, lastLog, summary.TotalActive, summary.NewConnCount)...)
		rt.dispatchAlerts(context.Background(), triggered)
	})

	return rt, nil
}

func (r *Runtime) Store() *store.Store               { return r.store }
func (r *Runtime) Detector() *detector.Engine        { return r.detector }
func (r *Runtime) Resolver() *identity.RelayResolver { return r.resolver }
func (r *Runtime) ClashClient() *clashapi.Client     { return r.clashCli }
func (r *Runtime) UserBlocker() *blocker.UserBlocker { return r.userBlocker }
func (r *Runtime) IPBlocker() *blocker.IPBlocker     { return r.ipBlocker }

func (r *Runtime) HandleLogLine(ctx context.Context, line string) {
	now := r.opts.Now()
	r.logMu.Lock()
	r.lastLogTime = now
	r.logMu.Unlock()

	if ev, ok := r.parser.ParseLine(line, now); ok {
		alerts := r.detector.HandleLogEvent(ev)
		r.dispatchAlerts(ctx, alerts)
	}
}

func (r *Runtime) dispatchAlerts(ctx context.Context, alerts []detector.Alert) {
	for _, a := range alerts {
		_ = r.store.InsertAlert(ctx, a.ToStoreRecord())
		if r.tgBot != nil {
			r.tgBot.EnqueueAlert(a)
		}
		if r.opts.OnAlert != nil {
			r.opts.OnAlert(a)
		}
	}
}

func (r *Runtime) HandleSSHLine(ctx context.Context, line string) {
	if a, ok := r.sshMonitor.HandleLine(line, r.opts.Now()); ok {
		r.dispatchAlerts(ctx, []detector.Alert{a})
	}
}

func (r *Runtime) Run(ctx context.Context) error {
	defer r.store.Close()

	lastExit, err := r.store.RecordStartupAndGetLastExit(ctx, r.opts.Now())
	if err != nil {
		return fmt.Errorf("record startup state: %w", err)
	}
	if r.tgBot != nil {
		r.tgBot.StartNotifier(ctx)
		r.tgBot.EnqueueStartup(lastExit)
		go func() { _ = r.tgBot.Run(ctx) }()
	}
	if r.opts.OnStartup != nil {
		r.opts.OnStartup(lastExit)
	}
	_ = r.opts.SDNotify(sys.SDNotifyReady)

	go singbox.WatchInboundDrift(ctx, r.cfg, nil, func(f singbox.DriftFinding) {
		r.dispatchAlerts(ctx, []detector.Alert{{
			Rule: detector.RuleConfigDrift,
			Time: r.opts.Now(),
			Attribution: identity.Attribution{
				Source:     identity.Wildcard,
				InboundTag: f.InboundTag,
				Protocol:   identity.Wildcard,
				User:       identity.Wildcard,
			},
			Message: f.AlertMessage(),
		}})
	}, nil)

	if !r.opts.DisableLogTail {
		sshRunner := r.opts.SSHRunner
		if sshRunner == nil {
			sshRunner = sshlog.JournaldRunner{}
		}
		go func() {
			_ = sshRunner.Run(ctx, func(line string) {
				r.HandleSSHLine(ctx, line)
			})
		}()
	}

	r.logMu.Lock()
	if r.lastLogTime.IsZero() {
		r.lastLogTime = r.opts.Now()
	}
	r.logMu.Unlock()

	if !r.opts.DisableLogTail {
		runner := r.opts.LogRunner
		if runner == nil {
			if r.cfg.SingBox.LogSource == config.LogSourceJournald {
				runner = singlog.NewJournaldTailer(r.cfg.SingBox.JournalUnit)
			} else {
				runner = singlog.NewFileTailer(r.cfg.SingBox.LogFile, 200*time.Millisecond)
			}
		}
		go func() {
			_ = runner.Run(ctx, func(line string) {
				r.HandleLogLine(ctx, line)
			})
		}()
	}

	pollTicks, stopPoll := orTicker(r.opts.PollTicks, r.cfg.ClashAPI.PollInterval)
	defer stopPoll()
	flushTicks, stopFlush := orTicker(r.opts.FlushTicks, DefaultFlushInterval)
	defer stopFlush()
	watchdogTicks, stopWatchdog := orTicker(r.opts.WatchdogTicks, DefaultWatchdogInterval)
	defer stopWatchdog()
	reconcileTicks, stopReconcile := orTicker(r.opts.ReconcileTicks, DefaultReconcileInterval)
	defer stopReconcile()
	nicTicks, stopNIC := orTicker(r.opts.NICTicks, DefaultNICInterval)
	defer stopNIC()

	// Startup reconcile + initial baseline poll + initial NIC sample.
	_ = r.userBlocker.ReconcileUsers(ctx, r.opts.Now())
	_ = r.ipBlocker.ReconcileIPs(ctx, r.opts.Now())
	_ = r.tcMgr.Reconcile(ctx)
	_ = r.collector.Poll(ctx, r.opts.Now())
	r.sampleNIC(ctx)

	for {
		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := r.flush(shutdownCtx); err != nil {
				return fmt.Errorf("final flush on shutdown: %w", err)
			}
			if err := r.store.RecordGracefulShutdown(shutdownCtx, r.opts.Now()); err != nil {
				return fmt.Errorf("record graceful shutdown: %w", err)
			}
			return nil
		case <-pollTicks:
			if err := r.collector.Poll(ctx, r.opts.Now()); err != nil {
				r.logMu.Lock()
				r.lastClashOK = false
				r.logMu.Unlock()
			}
		case <-flushTicks:
			_ = r.flush(ctx)
			if qAlerts, err := r.quotaMgr.Evaluate(ctx, r.opts.Now()); err == nil && len(qAlerts) > 0 {
				r.dispatchAlerts(ctx, qAlerts)
			}
		case <-nicTicks:
			r.sampleNIC(ctx)
		case <-reconcileTicks:
			_ = r.userBlocker.ReconcileUsers(ctx, r.opts.Now())
			_ = r.ipBlocker.ReconcileIPs(ctx, r.opts.Now())
			_ = r.tcMgr.Reconcile(ctx)
			r.maintainStorage(ctx)
			if a, ok := r.sshMonitor.FlushFailures(r.opts.Now()); ok {
				r.dispatchAlerts(ctx, []detector.Alert{a})
			}
		case <-watchdogTicks:
			_ = r.opts.SDNotify(sys.SDNotifyWatchdog)
		}
	}
}

func (r *Runtime) sampleNIC(ctx context.Context) {
	c, err := r.hostProv.ReadNICCounter(ctx, r.cfg.WANInterface)
	if err != nil {
		return
	}
	rx, tx := r.nicTracker.RecordSample(c)
	if rx > 0 || tx > 0 {
		minute := r.opts.Now().In(r.cfg.Location()).Format("2006-01-02T15:04")
		_ = r.store.RecordNICUsage(ctx, minute, r.cfg.WANInterface, rx, tx)
	}
}

func (r *Runtime) maintainStorage(ctx context.Context) {
	now := r.opts.Now()
	loc := r.cfg.Location()
	cycle, start, nextReset := hostmetrics.BillingCycleBounds(now, r.cfg.Billing.ResetDay, loc)

	// Finalize the immediately preceding billing cycle while its hourly rows are
	// still within retention, so late-flushed traffic near a cycle boundary is never lost.
	prevCycle, prevStart, prevEnd := hostmetrics.BillingCycleBounds(start.Add(-time.Hour), r.cfg.Billing.ResetDay, loc)
	if now.Sub(prevStart) < 85*24*time.Hour {
		_ = r.store.RollupTrafficMonthly(ctx, prevCycle, prevStart.Format("2006-01-02T15"), prevEnd.Format("2006-01-02T15"))
	}

	_ = r.store.RollupTrafficMonthly(ctx, cycle, start.Format("2006-01-02T15"), nextReset.Format("2006-01-02T15"))
	_ = r.store.CleanupRetention(ctx, now, loc)
}

func (r *Runtime) healthSnapshot() llm.HealthSnapshot {
	now := r.opts.Now()
	r.logMu.Lock()
	clashOK := r.lastClashOK
	activeCnt := r.lastActiveCnt
	lastLog := r.lastLogTime
	r.logMu.Unlock()

	var logSilence int64
	if !lastLog.IsZero() && now.After(lastLog) {
		logSilence = int64(now.Sub(lastLog).Seconds())
	}
	return llm.HealthSnapshot{
		ClashAPIOK:        clashOK,
		ActiveConnections: activeCnt,
		LogSilenceSeconds: logSilence,
		UptimeSeconds:     int64(now.Sub(r.startedAt).Seconds()),
		WANInterface:      r.cfg.WANInterface,
	}
}

func (r *Runtime) RenderStatus(ctx context.Context) (string, error) {
	stats, _ := r.hostProv.ReadHostStats(ctx)
	now := r.opts.Now()
	uptime := now.Sub(r.startedAt).Round(time.Second)

	r.logMu.Lock()
	clashOK := r.lastClashOK
	activeConns := r.lastActiveCnt
	r.logMu.Unlock()

	sbStatus := "异常/不可达"
	if clashOK {
		sbStatus = "正常"
	}
	logHealth := "正常"
	if r.detector != nil && r.detector.IsLogSilent() {
		logHealth = "静默告警"
	}

	return fmt.Sprintf(
		"系统状态：\n- CPU：%.1f%% | 负载(1m)：%.2f\n- 内存：%.1f%% (%s / %s)\n- 磁盘：%.1f%% (%s / %s)\n- sing-box / Clash API：%s | 活跃连接：%d\n- 日志源健康：%s | 运行时长：%s",
		stats.CPUPercent, stats.Load1,
		stats.MemUsedPercent, bot.FormatBytes(int64(stats.MemUsedBytes)), bot.FormatBytes(int64(stats.MemTotalBytes)),
		stats.DiskUsedPercent, bot.FormatBytes(int64(stats.DiskUsedBytes)), bot.FormatBytes(int64(stats.DiskTotalBytes)),
		sbStatus, activeConns, logHealth, uptime,
	), nil
}

func (r *Runtime) RenderTraffic(ctx context.Context) (string, error) {
	now := r.opts.Now()
	cycle, start, _ := hostmetrics.BillingCycleBounds(now, r.cfg.Billing.ResetDay, r.cfg.Location())
	rx, tx, err := r.store.QueryNICUsageSince(ctx, r.cfg.WANInterface, start.Format("2006-01-02T15:04"))
	if err != nil {
		return "", err
	}
	billed := hostmetrics.BilledBytes(rx, tx, r.cfg.Billing.Mode)

	rows, err := r.store.QueryTrafficHourlySince(ctx, start.Format("2006-01-02T15"))
	if err != nil {
		return "", err
	}
	bySource := make(map[string]int64)
	byProto := make(map[string]int64)
	var unacc int64
	for _, row := range rows {
		total := row.Delta.Up + row.Delta.Down
		if row.Key.User == identity.UnaccountedUser {
			unacc += total
			continue
		}
		bySource[row.Key.Source] += total
		byProto[row.Key.Protocol] += total
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "计费周期 %s 流量统计：\n", cycle)
	fmt.Fprintf(&sb, "- 网卡水位（%s，口径 %s）：%s（入 %s / 出 %s）\n",
		r.cfg.WANInterface, r.cfg.Billing.Mode, bot.FormatBytes(billed), bot.FormatBytes(rx), bot.FormatBytes(tx))
	sb.WriteString("- 按中转汇总：")
	sb.WriteString(formatSortedMap(bySource))
	sb.WriteString("\n- 按入站协议汇总：")
	sb.WriteString(formatSortedMap(byProto))
	fmt.Fprintf(&sb, "\n- 未归因量：%s", bot.FormatBytes(unacc))
	return sb.String(), nil
}

func (r *Runtime) RenderLimits(ctx context.Context) (string, error) {
	quotaText, err := r.quotaMgr.RenderLimits(ctx, r.opts.Now())
	if err != nil {
		return "", err
	}
	tcText := r.tcMgr.RenderStatus(ctx)
	return quotaText + "\n\n" + tcText, nil
}

func formatSortedMap(m map[string]int64) string {
	if len(m) == 0 {
		return "0 B"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s %s", k, bot.FormatBytes(m[k])))
	}
	return strings.Join(parts, " | ")
}

func (r *Runtime) flush(ctx context.Context) error {
	drained := r.collector.DrainBuckets()
	if len(drained) == 0 {
		return nil
	}
	if err := r.store.FlushTrafficHourly(ctx, drained); err != nil {
		r.collector.RestoreBuckets(drained)
		return err
	}
	return nil
}

func orTicker(ch <-chan time.Time, interval time.Duration) (<-chan time.Time, func()) {
	if ch != nil {
		return ch, func() {}
	}
	t := time.NewTicker(interval)
	return t.C, t.Stop
}
