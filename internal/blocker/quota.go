package blocker

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"proxy-guard/internal/collector/hostmetrics"
	"proxy-guard/internal/config"
	"proxy-guard/internal/detector"
	"proxy-guard/internal/identity"
	"proxy-guard/internal/store"
)

var quotaTiers = []int{85, 95, 100}

type QuotaProgress struct {
	Scope        config.QuotaScope
	Target       string
	UsedBytes    int64
	MonthlyBytes int64
	Percent      float64
	OnFull       config.QuotaAction
}

type quotaSentKey struct {
	cycle  string
	scope  string
	target string
	tier   int
}

type QuotaManager struct {
	cfg         *config.Config
	store       *store.Store
	userBlocker *UserBlocker

	mu   sync.Mutex
	sent map[quotaSentKey]bool
}

func NewQuotaManager(cfg *config.Config, st *store.Store, ub *UserBlocker) *QuotaManager {
	return &QuotaManager{
		cfg:         cfg,
		store:       st,
		userBlocker: ub,
		sent:        make(map[quotaSentKey]bool),
	}
}

func (m *QuotaManager) SyncFromConfig(ctx context.Context) error {
	for _, q := range m.cfg.Quotas {
		target := q.Target
		if q.Scope == config.QuotaScopeTotal && target == "" {
			target = identity.Wildcard
		}
		if err := m.store.UpsertQuota(ctx, store.QuotaRecord{
			Scope:        string(q.Scope),
			Target:       target,
			MonthlyBytes: q.MonthlyBytes,
			OnFull:       string(q.OnFull),
		}); err != nil {
			return err
		}
	}
	return nil
}

func (m *QuotaManager) ProgressList(ctx context.Context, now time.Time) ([]QuotaProgress, error) {
	quotas, err := m.store.ListQuotas(ctx)
	if err != nil {
		return nil, err
	}
	if len(quotas) == 0 {
		return nil, nil
	}

	_, start, _ := hostmetrics.BillingCycleBounds(now, m.cfg.Billing.ResetDay, m.cfg.Location())
	rx, tx, err := m.store.QueryNICUsageSince(ctx, m.cfg.WANInterface, start.Format("2006-01-02T15:04"))
	if err != nil {
		return nil, err
	}
	nicBilled := hostmetrics.BilledBytes(rx, tx, m.cfg.Billing.Mode)

	rows, err := m.store.QueryTrafficHourlySince(ctx, start.Format("2006-01-02T15"))
	if err != nil {
		return nil, err
	}
	byUser := make(map[string]int64)
	byInbound := make(map[string]int64)
	for _, r := range rows {
		total := r.Delta.Up + r.Delta.Down
		byUser[r.Key.User] += total
		byInbound[r.Key.InboundTag] += total
	}

	out := make([]QuotaProgress, 0, len(quotas))
	for _, q := range quotas {
		scope := config.QuotaScope(q.Scope)
		var used int64
		switch scope {
		case config.QuotaScopeTotal:
			used = nicBilled
		case config.QuotaScopeInbound:
			used = byInbound[q.Target]
		case config.QuotaScopeUser:
			used = byUser[q.Target]
		}
		pct := 0.0
		if q.MonthlyBytes > 0 {
			pct = float64(used) * 100 / float64(q.MonthlyBytes)
		}
		out = append(out, QuotaProgress{
			Scope:        scope,
			Target:       q.Target,
			UsedBytes:    used,
			MonthlyBytes: q.MonthlyBytes,
			Percent:      pct,
			OnFull:       config.QuotaAction(q.OnFull),
		})
	}
	return out, nil
}

func (m *QuotaManager) Evaluate(ctx context.Context, now time.Time) ([]detector.Alert, error) {
	progress, err := m.ProgressList(ctx, now)
	if err != nil {
		return nil, err
	}
	cycle, _, nextReset := hostmetrics.BillingCycleBounds(now, m.cfg.Billing.ResetDay, m.cfg.Location())

	var alerts []detector.Alert
	for _, p := range progress {
		for _, tier := range quotaTiers {
			if p.Percent < float64(tier) {
				continue
			}
			key := quotaSentKey{cycle: cycle, scope: string(p.Scope), target: p.Target, tier: tier}
			m.mu.Lock()
			already := m.sent[key]
			m.mu.Unlock()
			if already {
				continue
			}
			marked, err := m.store.TryMarkQuotaNotified(ctx, cycle, string(p.Scope), p.Target, tier, now)
			if err != nil {
				return alerts, err
			}
			m.mu.Lock()
			m.sent[key] = true
			m.mu.Unlock()
			if !marked {
				continue
			}

			attr := identity.Attribution{
				Source:     identity.Wildcard,
				InboundTag: identity.Wildcard,
				Protocol:   identity.Wildcard,
				User:       identity.Wildcard,
			}
			if p.Scope == config.QuotaScopeUser {
				attr.User = p.Target
			} else if p.Scope == config.QuotaScopeInbound {
				attr.InboundTag = p.Target
			}

			actionNote := ""
			if tier == 100 && p.OnFull == config.QuotaActionAutoBan && p.Scope == config.QuotaScopeUser && m.userBlocker != nil {
				exp := nextReset
				if _, err := m.userBlocker.BanUser(ctx, p.Target, "月度配额已用尽(100%)", "auto", &exp, now); err == nil {
					actionNote = fmt.Sprintf("，已自动停用至下个重置日 %s", nextReset.Format("2006-01-02 15:04"))
				} else {
					var partial *PartialDisconnectError
					if errors.As(err, &partial) {
						actionNote = fmt.Sprintf("，已阻止新连接至下个重置日 %s（存量断连重试中）", nextReset.Format("2006-01-02 15:04"))
					}
				}
			}

			msg := fmt.Sprintf("配额提醒 [%s:%s] 计费周期 %s 已使用 %.1f%%（档位 %d%%）%s",
				p.Scope, p.Target, cycle, p.Percent, tier, actionNote)
			alerts = append(alerts, detector.Alert{
				Rule:        detector.RuleQuota,
				Time:        now,
				Attribution: attr,
				Message:     msg,
				Snapshot:    detector.AlertSnapshot{Count: tier, Bytes: p.UsedBytes, Level: string(p.OnFull)},
			})
		}
	}
	return alerts, nil
}

func (m *QuotaManager) FormatUserExtra(ctx context.Context, now time.Time, user string) string {
	list, err := m.ProgressList(ctx, now)
	if err != nil {
		return ""
	}
	for _, p := range list {
		if p.Scope == config.QuotaScopeUser && p.Target == user {
			return fmt.Sprintf("，月配额 %.1f%% (%s)", p.Percent, p.OnFull)
		}
	}
	return ""
}

func (m *QuotaManager) RenderLimits(ctx context.Context, now time.Time) (string, error) {
	list, err := m.ProgressList(ctx, now)
	if err != nil {
		return "", err
	}
	if len(list) == 0 {
		return "月度配额：未配置", nil
	}
	var sb strings.Builder
	sb.WriteString("月度配额进度：\n")
	for _, p := range list {
		fmt.Fprintf(&sb, "- [%s] %s：%.1f%%（%d / %d bytes，满额策略：%s）\n",
			p.Scope, p.Target, p.Percent, p.UsedBytes, p.MonthlyBytes, p.OnFull)
	}
	return strings.TrimRight(sb.String(), "\n"), nil
}
