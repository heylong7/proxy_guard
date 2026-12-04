package detector

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"proxy-guard/internal/collector/singlog"
	"proxy-guard/internal/config"
	"proxy-guard/internal/identity"
	"proxy-guard/internal/store"
)

type Rule string

const (
	RulePort25           Rule = "port25"
	RuleMailSubmission   Rule = "mail_submission"
	RuleBitTorrent       Rule = "bittorrent"
	RulePrivateScan      Rule = "private_scan"
	RuleActiveConn       Rule = "active_conn"
	RuleSingleDomainRate Rule = "single_domain_rate"
	RuleTraffic15m       Rule = "traffic_15m"
	RuleLogSilence       Rule = "log_silence"
	RuleSSHLogin         Rule = "ssh_login"
	RuleConfigDrift      Rule = "config_drift"
	RuleQuota            Rule = "quota"
	RuleClashAPIOutage   Rule = "clash_api_outage"

	logSilenceThreshold   = 5 * time.Minute
	logSilenceGrace       = 15 * time.Second
	logSilenceMinNewConns = 3
	bytesPerGB            = int64(1024 * 1024 * 1024)
)

type AlertSnapshot struct {
	Count      int    `json:"count,omitempty"`
	TargetPort int    `json:"target_port,omitempty"`
	Domain     string `json:"domain,omitempty"`
	Bytes      int64  `json:"bytes,omitempty"`
	Level      string `json:"level,omitempty"`
}

type Alert struct {
	Rule            Rule
	Time            time.Time
	Attribution     identity.Attribution
	Message         string
	Snapshot        AlertSnapshot
	SuppressedCount int
}

func (a Alert) ToStoreRecord() store.AlertRecord {
	ctxBytes, _ := json.Marshal(a.Attribution)
	snapBytes, _ := json.Marshal(a.Snapshot)
	return store.AlertRecord{
		TS:           a.Time,
		Rule:         string(a.Rule),
		ContextJSON:  string(ctxBytes),
		SnapshotJSON: string(snapBytes),
	}
}

type dedupKey struct {
	rule  Rule
	actor string
}

type dedupState struct {
	lastSent   time.Time
	suppressed int
}

type trafficSample struct {
	ts    time.Time
	bytes int64
}

type Traffic15mEntry struct {
	User       string `json:"user"`
	Source     string `json:"source,omitempty"`
	InboundTag string `json:"inbound_tag,omitempty"`
	Bytes      int64  `json:"bytes"`
}

type Engine struct {
	cfg      config.ThresholdsConfig
	location *time.Location

	mu               sync.Mutex
	whitelist        map[string]struct{}
	port25Times      map[string][]time.Time
	mailTimes        map[string][]time.Time
	privateTimes     map[string][]time.Time
	domainMinCounts    map[string]map[string]map[int64]int // actor -> mainDomain -> minuteUnix -> count
	lastDomainPruneMin int64
	traffic15m         map[string][]trafficSample
	ignoreTraffic    map[string]time.Time // actor -> ignore until midnight
	dedup            map[dedupKey]*dedupState
	unloggedSince    time.Time
	unloggedNewConns int
	logSilent        bool
}

func NewEngine(cfg config.ThresholdsConfig, location *time.Location) *Engine {
	if location == nil {
		location = time.UTC
	}
	wl := make(map[string]struct{}, len(cfg.DomainWhitelist))
	for _, d := range cfg.DomainWhitelist {
		if norm := normalizeMainDomain(d); norm != "" {
			wl[norm] = struct{}{}
		}
	}
	return &Engine{
		cfg:             cfg,
		location:        location,
		whitelist:       wl,
		port25Times:     make(map[string][]time.Time),
		mailTimes:       make(map[string][]time.Time),
		privateTimes:    make(map[string][]time.Time),
		domainMinCounts: make(map[string]map[string]map[int64]int),
		traffic15m:      make(map[string][]trafficSample),
		ignoreTraffic:   make(map[string]time.Time),
		dedup:           make(map[dedupKey]*dedupState),
	}
}

func (e *Engine) AddDomainWhitelist(domain string) {
	norm := normalizeMainDomain(domain)
	if norm == "" {
		return
	}
	e.mu.Lock()
	e.whitelist[norm] = struct{}{}
	e.mu.Unlock()
}

func (e *Engine) IgnoreTrafficToday(attr identity.Attribution, now time.Time) {
	local := now.In(e.location)
	nextMidnight := time.Date(local.Year(), local.Month(), local.Day()+1, 0, 0, 0, 0, e.location)
	e.mu.Lock()
	e.ignoreTraffic[actorKey(attr)] = nextMidnight
	e.mu.Unlock()
}

func (e *Engine) UpdateThreshold(name string, value int) error {
	if value <= 0 {
		return fmt.Errorf("threshold %q value must be positive (got %d)", name, value)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	switch name {
	case "port25_per_min":
		e.cfg.Port25PerMin = value
	case "mail_submission_per_min":
		e.cfg.MailSubmissionPerMin = value
	case "private_ip_per_min":
		e.cfg.PrivateIPPerMin = value
	case "active_conn_warn":
		e.cfg.ActiveConnWarn = value
	case "active_conn_high":
		e.cfg.ActiveConnHigh = value
	case "single_domain_per_min":
		e.cfg.SingleDomainPerMin = value
	case "traffic_15m_warn_gb":
		e.cfg.Traffic15mWarnGB = value
	case "traffic_15m_high_gb":
		e.cfg.Traffic15mHighGB = value
	default:
		return fmt.Errorf("unknown threshold %q", name)
	}
	return nil
}

func (e *Engine) HandleLogEvent(ev singlog.Event) []Alert {
	e.mu.Lock()
	defer e.mu.Unlock()

	actor := actorKey(ev.Attribution)
	var out []Alert

	switch ev.Kind {
	case singlog.EventRejectBT:
		msg := fmt.Sprintf("%s 触发 bittorrent 特征匹配，已被路由规则阻断", ev.Attribution.FormatContext())
		if a, ok := e.emitDedupLocked(RuleBitTorrent, actor, ev.Time, ev.Attribution, msg, AlertSnapshot{Count: 1}); ok {
			out = append(out, a)
		}
		return out

	case singlog.EventNewConnection:
		// 1. TCP/25
		if ev.TargetPort == 25 {
			cnt := e.recordWindowLocked(e.port25Times, actor, ev.Time, time.Minute)
			if cnt >= e.cfg.Port25PerMin {
				msg := fmt.Sprintf("%s 近 1 分钟尝试连接 TCP/25 共 %d 次，已被路由规则阻断", ev.Attribution.FormatContext(), cnt)
				if a, ok := e.emitDedupLocked(RulePort25, actor, ev.Time, ev.Attribution, msg, AlertSnapshot{Count: cnt, TargetPort: 25}); ok {
					out = append(out, a)
				}
			}
		}

		// 2. Mail submission ports (465/587/2525)
		if ev.TargetPort == 465 || ev.TargetPort == 587 || ev.TargetPort == 2525 {
			cnt := e.recordWindowLocked(e.mailTimes, actor, ev.Time, time.Minute)
			if cnt > e.cfg.MailSubmissionPerMin {
				msg := fmt.Sprintf("%s 近 1 分钟新建 %d 端口连接 %d 次", ev.Attribution.FormatContext(), ev.TargetPort, cnt)
				if a, ok := e.emitDedupLocked(RuleMailSubmission, actor, ev.Time, ev.Attribution, msg, AlertSnapshot{Count: cnt, TargetPort: ev.TargetPort}); ok {
					out = append(out, a)
				}
			}
		}

		// 3. Private IP scan
		if ev.IsPrivateTarget {
			cnt := e.recordWindowLocked(e.privateTimes, actor, ev.Time, time.Minute)
			if cnt > e.cfg.PrivateIPPerMin {
				msg := fmt.Sprintf("%s 近 1 分钟连接私网地址 %d 次（已丢弃）", ev.Attribution.FormatContext(), cnt)
				if a, ok := e.emitDedupLocked(RulePrivateScan, actor, ev.Time, ev.Attribution, msg, AlertSnapshot{Count: cnt}); ok {
					out = append(out, a)
				}
			}
		}

		// 4. Single-domain new connection rate (in-memory only, never stored unless alerting)
		if mainDom := normalizeMainDomain(ev.TargetHost); mainDom != "" {
			if _, whitelisted := e.whitelist[mainDom]; !whitelisted {
				if rate, triggered := e.recordDomainMinuteLocked(actor, mainDom, ev.Time); triggered {
					msg := fmt.Sprintf("%s 连续 %d 分钟对 %s 新建连接约 %d 次/分",
						ev.Attribution.FormatContext(), e.cfg.SingleDomainMinutes, mainDom, rate)
					if a, ok := e.emitDedupLocked(RuleSingleDomainRate, actor+"|"+mainDom, ev.Time, ev.Attribution, msg, AlertSnapshot{Count: rate, Domain: mainDom}); ok {
						out = append(out, a)
					}
				}
			}
		}
	}

	return out
}

func (e *Engine) EvaluateActiveConnections(now time.Time, byAttr map[identity.Attribution]int) []Alert {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.pruneExpiredDomainsLocked(now.Unix() / 60)

	totals := make(map[string]int)
	repAttr := make(map[string]identity.Attribution)
	for attr, count := range byAttr {
		ak := actorKey(attr)
		totals[ak] += count
		if _, ok := repAttr[ak]; !ok {
			repAttr[ak] = attr
		}
	}

	var out []Alert
	for ak, total := range totals {
		level := ""
		if total > e.cfg.ActiveConnHigh {
			level = "high"
		} else if total > e.cfg.ActiveConnWarn {
			level = "warn"
		}
		if level == "" {
			continue
		}
		attr := repAttr[ak]
		msg := fmt.Sprintf("%s 当前活跃连接 %d 条", attr.FormatContext(), total)
		if a, ok := e.emitDedupLocked(RuleActiveConn, ak, now, attr, msg, AlertSnapshot{Count: total, Level: level}); ok {
			out = append(out, a)
		}
	}
	return out
}

func (e *Engine) RecordTrafficBytes(now time.Time, attr identity.Attribution, deltaBytes int64) []Alert {
	if deltaBytes <= 0 {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	ak := actorKey(attr)
	if until, ok := e.ignoreTraffic[ak]; ok {
		if now.Before(until) {
			return nil
		}
		delete(e.ignoreTraffic, ak)
	}

	cutoff := now.Add(-15 * time.Minute)
	samples := append(e.traffic15m[ak], trafficSample{ts: now, bytes: deltaBytes})
	kept := samples[:0]
	var total int64
	for _, s := range samples {
		if !s.ts.Before(cutoff) {
			kept = append(kept, s)
			total += s.bytes
		}
	}
	e.traffic15m[ak] = kept

	warnBytes := int64(e.cfg.Traffic15mWarnGB) * bytesPerGB
	highBytes := int64(e.cfg.Traffic15mHighGB) * bytesPerGB
	level := ""
	if total > highBytes {
		level = "high"
	} else if total > warnBytes {
		level = "warn"
	}
	if level == "" {
		return nil
	}

	gb := float64(total) / float64(bytesPerGB)
	msg := fmt.Sprintf("%s 近 15 分钟流量 %.2f GB", attr.FormatContext(), gb)
	if a, ok := e.emitDedupLocked(RuleTraffic15m, ak, now, attr, msg, AlertSnapshot{Bytes: total, Level: level}); ok {
		return []Alert{a}
	}
	return nil
}

func (e *Engine) SnapshotTraffic15m(now time.Time) []Traffic15mEntry {
	e.mu.Lock()
	defer e.mu.Unlock()

	cutoff := now.Add(-15 * time.Minute)
	out := make([]Traffic15mEntry, 0, len(e.traffic15m))
	for ak, samples := range e.traffic15m {
		var total int64
		for _, s := range samples {
			if !s.ts.Before(cutoff) {
				total += s.bytes
			}
		}
		if total <= 0 {
			continue
		}
		entry := Traffic15mEntry{Bytes: total}
		if user, ok := strings.CutPrefix(ak, "user:"); ok {
			entry.User = user
		} else if rest, ok := strings.CutPrefix(ak, "unattrib:"); ok {
			entry.User = identity.UnattributedUser
			entry.Source, entry.InboundTag, _ = strings.Cut(rest, "|")
		} else {
			entry.User = ak
		}
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Bytes != out[j].Bytes {
			return out[i].Bytes > out[j].Bytes
		}
		return out[i].User < out[j].User
	})
	return out
}

func (e *Engine) EvaluateLogSilence(now, lastLogTime time.Time, activeConns, newConns int) []Alert {
	e.mu.Lock()
	defer e.mu.Unlock()

	if lastLogTime.IsZero() {
		return nil
	}

	// Reset tracker whenever a fresh log line arrived since unlogged connections began,
	// or when no connections remain active and no new connections appeared.
	if !e.unloggedSince.IsZero() && !lastLogTime.Before(e.unloggedSince) {
		e.unloggedSince = time.Time{}
		e.unloggedNewConns = 0
		e.logSilent = false
	}
	if activeConns <= 0 && newConns <= 0 {
		e.unloggedSince = time.Time{}
		e.unloggedNewConns = 0
		e.logSilent = false
		return nil
	}

	// Only count new connections discovered well after the last log line (beyond poll/tail grace),
	// so normal log-before-Clash ordering and long-lived idle connections never trigger false alarms.
	if newConns > 0 && now.Sub(lastLogTime) >= logSilenceGrace {
		if e.unloggedSince.IsZero() {
			e.unloggedSince = now
		}
		e.unloggedNewConns += newConns
	}

	if activeConns <= 0 || e.unloggedSince.IsZero() || e.unloggedNewConns < logSilenceMinNewConns {
		return nil
	}
	if now.Sub(lastLogTime) < logSilenceThreshold || now.Sub(e.unloggedSince) < logSilenceThreshold {
		return nil
	}

	e.logSilent = true
	attr := identity.Attribution{Source: identity.Wildcard, InboundTag: identity.Wildcard, Protocol: identity.Wildcard, User: identity.Wildcard}
	msg := fmt.Sprintf("sing-box 日志已超过 5 分钟无新行，期间 Clash API 观测到 %d 条新建连接（当前活跃 %d 条）", e.unloggedNewConns, activeConns)
	if a, ok := e.emitDedupLocked(RuleLogSilence, "global", now, attr, msg, AlertSnapshot{Count: activeConns}); ok {
		return []Alert{a}
	}
	return nil
}

func (e *Engine) IsLogSilent() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.logSilent
}

func (e *Engine) recordWindowLocked(storeMap map[string][]time.Time, actor string, now time.Time, window time.Duration) int {
	cutoff := now.Add(-window)
	list := append(storeMap[actor], now)
	kept := list[:0]
	for _, ts := range list {
		if !ts.Before(cutoff) {
			kept = append(kept, ts)
		}
	}
	storeMap[actor] = kept
	return len(kept)
}

func (e *Engine) TrackedDomainCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	total := 0
	for _, byDom := range e.domainMinCounts {
		total += len(byDom)
	}
	return total
}

func (e *Engine) pruneExpiredDomainsLocked(curMin int64) {
	if curMin <= e.lastDomainPruneMin {
		return
	}
	e.lastDomainPruneMin = curMin
	minKeep := curMin - int64(e.cfg.SingleDomainMinutes+2)
	for actor, byDom := range e.domainMinCounts {
		for dom, byMin := range byDom {
			for m := range byMin {
				if m < minKeep {
					delete(byMin, m)
				}
			}
			if len(byMin) == 0 {
				delete(byDom, dom)
			}
		}
		if len(byDom) == 0 {
			delete(e.domainMinCounts, actor)
		}
	}
}

func (e *Engine) recordDomainMinuteLocked(actor, mainDom string, now time.Time) (int, bool) {
	curMin := now.Unix() / 60
	e.pruneExpiredDomainsLocked(curMin)

	byDom := e.domainMinCounts[actor]
	if byDom == nil {
		byDom = make(map[string]map[int64]int)
		e.domainMinCounts[actor] = byDom
	}
	byMin := byDom[mainDom]
	if byMin == nil {
		byMin = make(map[int64]int)
		byDom[mainDom] = byMin
	}

	byMin[curMin]++

	// Prune minute buckets older than (SingleDomainMinutes + 2) minutes.
	minKeep := curMin - int64(e.cfg.SingleDomainMinutes+2)
	for m := range byMin {
		if m < minKeep {
			delete(byMin, m)
		}
	}

	consecutive := e.cfg.SingleDomainMinutes
	if consecutive < 1 {
		consecutive = 1
	}
	sum := 0
	for i := 0; i < consecutive; i++ {
		c := byMin[curMin-int64(i)]
		if c <= e.cfg.SingleDomainPerMin {
			return 0, false
		}
		sum += c
	}
	return sum / consecutive, true
}

func (e *Engine) emitDedupLocked(rule Rule, actor string, now time.Time, attr identity.Attribution, msg string, snap AlertSnapshot) (Alert, bool) {
	cooldown := time.Duration(e.cfg.AlertDedupMinutes) * time.Minute
	key := dedupKey{rule: rule, actor: actor}
	st, exists := e.dedup[key]
	if exists && now.Sub(st.lastSent) < cooldown {
		st.suppressed++
		return Alert{}, false
	}

	suppressed := 0
	if exists {
		suppressed = st.suppressed
	}
	e.dedup[key] = &dedupState{lastSent: now, suppressed: 0}

	if suppressed > 0 {
		msg = fmt.Sprintf("%s（期间已合并 %d 次）", msg, suppressed)
	}
	return Alert{
		Rule:            rule,
		Time:            now,
		Attribution:     attr,
		Message:         msg,
		Snapshot:        snap,
		SuppressedCount: suppressed,
	}, true
}

func actorKey(attr identity.Attribution) string {
	if attr.User != "" && attr.User != identity.UnattributedUser && attr.User != identity.Wildcard {
		return "user:" + attr.User
	}
	return "unattrib:" + attr.Source + "|" + attr.InboundTag
}

func normalizeMainDomain(host string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return ""
	}
	if _, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		return ""
	}
	parts := strings.Split(h, ".")
	if len(parts) < 2 {
		return h
	}
	return parts[len(parts)-2] + "." + parts[len(parts)-1]
}
