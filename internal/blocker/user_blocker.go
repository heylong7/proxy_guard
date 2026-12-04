package blocker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"proxy-guard/internal/collector/clashapi"
	"proxy-guard/internal/config"
	"proxy-guard/internal/singbox"
	"proxy-guard/internal/store"
)

// PartialDisconnectError indicates new connections have been blocked (selector
// switched or UFW rule applied), but terminating existing connections did not
// finish cleanly and will be retried on subsequent reconciliation.
type PartialDisconnectError struct {
	Target string
	Cause  error
}

func (e *PartialDisconnectError) Error() string {
	return fmt.Sprintf("new connections blocked for %s, but existing connection termination incomplete (will retry): %v", e.Target, e.Cause)
}

func (e *PartialDisconnectError) Unwrap() error {
	return e.Cause
}

type UserBlocker struct {
	store  *store.Store
	clash  *clashapi.Client
	users  map[string]struct{}
	order  []string

	mu               sync.Mutex
	pendingKillUsers map[string]bool
}

func NewUserBlocker(st *store.Store, clash *clashapi.Client, users []config.UserConfig) *UserBlocker {
	m := make(map[string]struct{}, len(users))
	order := make([]string, 0, len(users))
	for _, u := range users {
		m[u.Name] = struct{}{}
		order = append(order, u.Name)
	}
	return &UserBlocker{
		store:            st,
		clash:            clash,
		users:            m,
		order:            order,
		pendingKillUsers: make(map[string]bool),
	}
}

func (b *UserBlocker) BanUser(ctx context.Context, user, reason, actor string, expiresAt *time.Time, now time.Time) (int64, error) {
	if _, ok := b.users[user]; !ok {
		return 0, fmt.Errorf("unknown user %q", user)
	}

	id, err := b.store.InsertBan(ctx, store.BanRecord{
		Kind:      store.BanKindUser,
		Target:    user,
		Reason:    reason,
		CreatedAt: now,
		ExpiresAt: expiresAt,
		State:     store.BanStateActive,
		Actor:     actor,
	})
	if err != nil {
		return 0, fmt.Errorf("record user ban: %w", err)
	}

	if err := b.enforceUserSelector(ctx, user, singbox.DenyOutboundTag, true); err != nil {
		var partial *PartialDisconnectError
		if errors.As(err, &partial) {
			b.recordAudit(ctx, now, actor, "ban_user", map[string]any{"user": user, "reason": reason, "expires_at": expiresAt}, "partial: "+err.Error())
		} else {
			b.recordAudit(ctx, now, actor, "ban_user", map[string]any{"user": user, "reason": reason}, "error: "+err.Error())
		}
		return id, err
	}

	b.recordAudit(ctx, now, actor, "ban_user", map[string]any{"user": user, "reason": reason, "expires_at": expiresAt}, "ok")
	return id, nil
}

func (b *UserBlocker) UnbanUser(ctx context.Context, user, actor string, finalState store.BanState, now time.Time) error {
	if _, ok := b.users[user]; !ok {
		return fmt.Errorf("unknown user %q", user)
	}
	if finalState != store.BanStateExpired && finalState != store.BanStateRevoked {
		finalState = store.BanStateRevoked
	}

	if err := b.enforceUserSelector(ctx, user, singbox.DirectOutboundTag, false); err != nil {
		b.recordAudit(ctx, now, actor, "unban_user", map[string]any{"user": user, "state": finalState}, "error: "+err.Error())
		return err
	}
	b.setPendingKill(user, false)

	active, err := b.store.ListActiveBans(ctx, store.BanKindUser)
	if err != nil {
		return err
	}
	for _, rec := range active {
		if rec.Target == user {
			if err := b.store.UpdateBanState(ctx, rec.ID, finalState); err != nil {
				return err
			}
		}
	}

	b.recordAudit(ctx, now, actor, "unban_user", map[string]any{"user": user, "state": finalState}, "ok")
	return nil
}

func (b *UserBlocker) ReconcileUsers(ctx context.Context, now time.Time) error {
	active, err := b.store.ListActiveBans(ctx, store.BanKindUser)
	if err != nil {
		return fmt.Errorf("list active user bans: %w", err)
	}

	shouldBeBanned := make(map[string]bool)
	expiredUsers := make(map[string][]int64)
	for _, rec := range active {
		if rec.ExpiresAt != nil && !now.Before(*rec.ExpiresAt) {
			expiredUsers[rec.Target] = append(expiredUsers[rec.Target], rec.ID)
			continue
		}
		shouldBeBanned[rec.Target] = true
	}

	for user, ids := range expiredUsers {
		for _, id := range ids {
			if err := b.store.UpdateBanState(ctx, id, store.BanStateExpired); err != nil {
				return err
			}
		}
		if !shouldBeBanned[user] {
			if err := b.enforceUserSelector(ctx, user, singbox.DirectOutboundTag, false); err != nil {
				return err
			}
			b.recordAudit(ctx, now, "auto", "expire_user_ban", map[string]any{"user": user}, "ok")
		}
	}

	var firstErr error
	for _, user := range b.order {
		desired := singbox.DirectOutboundTag
		disconnect := false
		if shouldBeBanned[user] {
			desired = singbox.DenyOutboundTag
			disconnect = true
		} else {
			b.setPendingKill(user, false)
		}
		current, err := b.clash.GetProxySelection(ctx, singbox.SelectorTag(user))
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if current != desired {
			if err := b.enforceUserSelector(ctx, user, desired, disconnect); err != nil {
				if firstErr == nil {
					firstErr = err
				}
			}
		} else if disconnect && b.hasPendingKill(user) {
			if err := b.killUserConnections(ctx, user); err != nil {
				if firstErr == nil {
					firstErr = &PartialDisconnectError{Target: user, Cause: err}
				}
			} else {
				b.setPendingKill(user, false)
			}
		}
	}
	return firstErr
}

func (b *UserBlocker) setPendingKill(user string, pending bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if pending {
		b.pendingKillUsers[user] = true
	} else {
		delete(b.pendingKillUsers, user)
	}
}

func (b *UserBlocker) hasPendingKill(user string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.pendingKillUsers[user]
}

func (b *UserBlocker) killUserConnections(ctx context.Context, user string) error {
	selTag := singbox.SelectorTag(user)
	snap, err := b.clash.FetchConnections(ctx)
	if err != nil {
		return fmt.Errorf("list active connections: %w", err)
	}
	var failed []string
	for _, conn := range snap.Connections {
		if slices.Contains(conn.Chains, selTag) {
			if err := b.clash.DeleteConnection(ctx, conn.ID); err != nil {
				failed = append(failed, fmt.Sprintf("%s: %v", conn.ID, err))
			}
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("failed deleting %d connection(s): %s", len(failed), strings.Join(failed, "; "))
	}
	return nil
}

func (b *UserBlocker) enforceUserSelector(ctx context.Context, user, target string, deleteConns bool) error {
	selTag := singbox.SelectorTag(user)
	if err := b.clash.SetProxySelection(ctx, selTag, target); err != nil {
		return err
	}
	actual, err := b.clash.GetProxySelection(ctx, selTag)
	if err != nil {
		return fmt.Errorf("read-back verify %s: %w", selTag, err)
	}
	if actual != target {
		return fmt.Errorf("selector %s read-back mismatch: expected %q, got %q", selTag, target, actual)
	}
	if deleteConns {
		if err := b.killUserConnections(ctx, user); err != nil {
			b.setPendingKill(user, true)
			return &PartialDisconnectError{Target: user, Cause: err}
		}
		b.setPendingKill(user, false)
	}
	return nil
}

func (b *UserBlocker) recordAudit(ctx context.Context, now time.Time, actor, action string, params map[string]any, result string) {
	raw, _ := json.Marshal(params)
	_ = b.store.InsertAudit(ctx, store.AuditRecord{
		TS:         now,
		Actor:      actor,
		Action:     action,
		ParamsJSON: string(raw),
		Result:     result,
	})
}
