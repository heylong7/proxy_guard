package blocker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"proxy-guard/internal/collector/clashapi"
	"proxy-guard/internal/config"
	"proxy-guard/internal/store"
	"proxy-guard/internal/sys"
)

const UFWCommentTag = "pg-ipblock"

type UFWRule struct {
	IP      string
	Port    int
	Proto   config.Proto
	Action  string
	Comment string
}

type IPBlocker struct {
	store        *store.Store
	clash        *clashapi.Client
	runner       sys.CommandRunner
	sshPort      int
	proxyPorts   []config.ProxyPort
	allowedPorts map[config.ProxyPort]struct{}
	exclusiveIPs map[netip.Addr]string

	mu             sync.Mutex
	onNotice       func(string)
	pendingKillIPs map[string]netip.Addr
}

func NewIPBlocker(st *store.Store, clash *clashapi.Client, runner sys.CommandRunner, cfg *config.Config) *IPBlocker {
	allowed := make(map[config.ProxyPort]struct{}, len(cfg.ProxyPorts))
	for _, pp := range cfg.ProxyPorts {
		allowed[pp] = struct{}{}
	}
	excl := make(map[netip.Addr]string)
	for _, r := range cfg.Relays {
		if !r.Exclusive {
			continue
		}
		for _, raw := range r.IPs {
			if addr, err := netip.ParseAddr(raw); err == nil {
				excl[addr.Unmap()] = r.Name
			}
		}
	}
	return &IPBlocker{
		store:          st,
		clash:          clash,
		runner:         runner,
		sshPort:        cfg.SSHPort,
		proxyPorts:     append([]config.ProxyPort(nil), cfg.ProxyPorts...),
		allowedPorts:   allowed,
		exclusiveIPs:   excl,
		pendingKillIPs: make(map[string]netip.Addr),
	}
}

func (b *IPBlocker) SetOnNotice(fn func(string)) {
	b.mu.Lock()
	b.onNotice = fn
	b.mu.Unlock()
}

func (b *IPBlocker) notify(msg string) {
	b.mu.Lock()
	fn := b.onNotice
	b.mu.Unlock()
	if fn != nil {
		fn(msg)
	}
}

// AssertSafeUFWRule enforces the non-bypassable SSH management port hard guard:
// every ufw rule MUST specify an explicit port in proxy_ports, MUST NEVER equal
// ssh_port, and MUST NEVER generate a port-less "from <IP> to any" rule.
func (b *IPBlocker) AssertSafeUFWRule(rawIP string, port int, proto config.Proto) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid IP %q: %w", rawIP, err)
	}
	addr = addr.Unmap()

	if port <= 0 || port > 65535 {
		return netip.Addr{}, fmt.Errorf("ufw hard guard violation: explicit port required (port-less rule forbidden, got %d)", port)
	}
	if port == b.sshPort {
		return netip.Addr{}, fmt.Errorf("ufw hard guard violation: refusing to touch ssh_port (%d)", b.sshPort)
	}
	normProto := config.Proto(strings.ToLower(string(proto)))
	if normProto != config.ProtoTCP && normProto != config.ProtoUDP {
		return netip.Addr{}, fmt.Errorf("ufw hard guard violation: invalid proto %q", proto)
	}
	if _, ok := b.allowedPorts[config.ProxyPort{Port: port, Proto: normProto}]; !ok {
		return netip.Addr{}, fmt.Errorf("ufw hard guard violation: %d/%s is not in proxy_ports whitelist", port, normProto)
	}
	return addr, nil
}

func (b *IPBlocker) BuildUFWDenyArgs(rawIP string, port int, proto config.Proto) ([]string, error) {
	addr, err := b.AssertSafeUFWRule(rawIP, port, proto)
	if err != nil {
		return nil, err
	}
	args := []string{
		"insert", "1", "deny",
		"proto", string(proto),
		"from", addr.String(),
		"to", "any",
		"port", strconv.Itoa(port),
		"comment", UFWCommentTag,
	}
	if !slices.Contains(args, "port") {
		return nil, errors.New("ufw hard guard violation: generated rule missing explicit port")
	}
	return args, nil
}

func (b *IPBlocker) BuildUFWDeleteArgs(rawIP string, port int, proto config.Proto) ([]string, error) {
	addr, err := b.AssertSafeUFWRule(rawIP, port, proto)
	if err != nil {
		return nil, err
	}
	return []string{
		"delete", "deny",
		"proto", string(proto),
		"from", addr.String(),
		"to", "any",
		"port", strconv.Itoa(port),
	}, nil
}

func (b *IPBlocker) BlockIP(ctx context.Context, rawIP, reason, actor string, expiresAt *time.Time, now time.Time) (int64, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return 0, fmt.Errorf("invalid IP %q: %w", rawIP, err)
	}
	addr = addr.Unmap()
	if _, ok := b.exclusiveIPs[addr]; !ok {
		return 0, fmt.Errorf("refusing IP block for %s: IP is not configured as an exclusive relay", addr)
	}

	portsLabel := formatProxyPorts(b.proxyPorts)
	id, err := b.store.InsertBan(ctx, store.BanRecord{
		Kind:      store.BanKindIP,
		Target:    addr.String(),
		Ports:     portsLabel,
		Reason:    reason,
		CreatedAt: now,
		ExpiresAt: expiresAt,
		State:     store.BanStateActive,
		Actor:     actor,
	})
	if err != nil {
		return 0, fmt.Errorf("record IP ban: %w", err)
	}

	if err := b.applyIPBlockRules(ctx, addr); err != nil {
		var partial *PartialDisconnectError
		if errors.As(err, &partial) {
			b.recordAudit(ctx, now, actor, "block_ip", map[string]any{"ip": addr.String(), "ports": portsLabel, "reason": reason, "expires_at": expiresAt}, "partial: "+err.Error())
		} else {
			b.recordAudit(ctx, now, actor, "block_ip", map[string]any{"ip": addr.String(), "ports": portsLabel, "reason": reason}, "error: "+err.Error())
		}
		return id, err
	}

	b.recordAudit(ctx, now, actor, "block_ip", map[string]any{"ip": addr.String(), "ports": portsLabel, "reason": reason, "expires_at": expiresAt}, "ok")
	return id, nil
}

func (b *IPBlocker) UnblockIP(ctx context.Context, rawIP, actor string, finalState store.BanState, now time.Time) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return fmt.Errorf("invalid IP %q: %w", rawIP, err)
	}
	addr = addr.Unmap()
	if finalState != store.BanStateExpired && finalState != store.BanStateRevoked {
		finalState = store.BanStateRevoked
	}

	existing, err := b.readUFWStatus(ctx)
	if err != nil {
		return err
	}
	for _, pp := range b.proxyPorts {
		if hasMatchingManagedRule(existing, addr.String(), pp.Port, pp.Proto) {
			if err := b.deleteUFWRule(ctx, addr.String(), pp.Port, pp.Proto); err != nil {
				return err
			}
		}
	}

	active, err := b.store.ListActiveBans(ctx, store.BanKindIP)
	if err != nil {
		return err
	}
	for _, rec := range active {
		if rec.Target == addr.String() {
			if err := b.store.UpdateBanState(ctx, rec.ID, finalState); err != nil {
				return err
			}
		}
	}

	b.setPendingKillIP(addr, false)
	b.recordAudit(ctx, now, actor, "unblock_ip", map[string]any{"ip": addr.String(), "state": finalState}, "ok")
	return nil
}

func (b *IPBlocker) ReconcileIPs(ctx context.Context, now time.Time) error {
	active, err := b.store.ListActiveBans(ctx, store.BanKindIP)
	if err != nil {
		return fmt.Errorf("list active IP bans: %w", err)
	}

	desiredIPs := make(map[string]netip.Addr)
	expiredIPs := make(map[string][]int64)
	nonExclusiveIPs := make(map[string][]int64)
	for _, rec := range active {
		if rec.ExpiresAt != nil && !now.Before(*rec.ExpiresAt) {
			expiredIPs[rec.Target] = append(expiredIPs[rec.Target], rec.ID)
			continue
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(rec.Target))
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if _, stillExclusive := b.exclusiveIPs[addr]; !stillExclusive {
			nonExclusiveIPs[addr.String()] = append(nonExclusiveIPs[addr.String()], rec.ID)
			continue
		}
		desiredIPs[addr.String()] = addr
	}

	for ip, ids := range expiredIPs {
		for _, id := range ids {
			if err := b.store.UpdateBanState(ctx, id, store.BanStateExpired); err != nil {
				return err
			}
		}
		if _, stillActive := desiredIPs[ip]; !stillActive {
			if addr, err := netip.ParseAddr(ip); err == nil {
				b.setPendingKillIP(addr.Unmap(), false)
			}
			b.recordAudit(ctx, now, "auto", "expire_ip_ban", map[string]any{"ip": ip}, "ok")
		}
	}

	for ip, ids := range nonExclusiveIPs {
		for _, id := range ids {
			if err := b.store.UpdateBanState(ctx, id, store.BanStateRevoked); err != nil {
				return err
			}
		}
		if addr, err := netip.ParseAddr(ip); err == nil {
			b.setPendingKillIP(addr.Unmap(), false)
		}
		b.recordAudit(ctx, now, "auto", "revoke_non_exclusive_ip_ban", map[string]any{"ip": ip}, "ok")
		b.notify(fmt.Sprintf("来源 IP %s 已不再属于独占中转，对账已自动撤销其代理端口封禁规则以避免误伤共享中转", ip))
	}

	existing, err := b.readUFWStatus(ctx)
	if err != nil {
		return err
	}

	// 1. Add missing rules for active exclusive IP bans.
	var firstKillErr error
	for ipStr, addr := range desiredIPs {
		addedAny := false
		for _, pp := range b.proxyPorts {
			if !hasMatchingManagedRule(existing, ipStr, pp.Port, pp.Proto) {
				if err := b.insertUFWRule(ctx, addr, pp); err != nil {
					return err
				}
				addedAny = true
			}
		}
		if addedAny || b.hasPendingKillIP(ipStr) {
			if err := b.disconnectExistingByIP(ctx, addr); err != nil {
				b.setPendingKillIP(addr, true)
				if firstKillErr == nil {
					firstKillErr = &PartialDisconnectError{Target: ipStr, Cause: err}
				}
			} else {
				b.setPendingKillIP(addr, false)
			}
		}
	}

	// 2. Clean orphan pg-ipblock rules (NEVER touch rules without comment pg-ipblock).
	for _, rule := range existing {
		if rule.Comment != UFWCommentTag || !strings.EqualFold(rule.Action, "DENY") {
			continue
		}
		_, isDesiredIP := desiredIPs[rule.IP]
		_, isProxyPort := b.allowedPorts[config.ProxyPort{Port: rule.Port, Proto: rule.Proto}]
		if !isDesiredIP || !isProxyPort {
			if err := b.deleteUFWRule(ctx, rule.IP, rule.Port, rule.Proto); err != nil {
				return err
			}
		}
	}

	return firstKillErr
}

func (b *IPBlocker) setPendingKillIP(addr netip.Addr, pending bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if pending {
		b.pendingKillIPs[addr.String()] = addr
	} else {
		delete(b.pendingKillIPs, addr.String())
	}
}

func (b *IPBlocker) hasPendingKillIP(ip string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.pendingKillIPs[ip]
	return ok
}

func (b *IPBlocker) killConnectionsByIP(ctx context.Context, addr netip.Addr) error {
	if b.clash == nil {
		return nil
	}
	snap, err := b.clash.FetchConnections(ctx)
	if err != nil {
		return fmt.Errorf("list active connections: %w", err)
	}
	var failed []string
	for _, conn := range snap.Connections {
		if srcAddr, err := netip.ParseAddr(strings.TrimSpace(conn.Metadata.SourceIP)); err == nil && srcAddr.Unmap() == addr {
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

func (b *IPBlocker) flushConntrackByIP(ctx context.Context, addr netip.Addr) error {
	var failed []string
	for _, pp := range b.proxyPorts {
		_, stderr, err := b.runner.Run(ctx, "conntrack",
			"-D", "-s", addr.String(),
			"-p", string(pp.Proto),
			"--dport", strconv.Itoa(pp.Port),
		)
		if err != nil && !strings.Contains(strings.ToLower(string(stderr)), "0 flow entries") {
			failed = append(failed, fmt.Sprintf("%d/%s: %v (%s)", pp.Port, pp.Proto, err, strings.TrimSpace(string(stderr))))
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("conntrack flush failed: %s", strings.Join(failed, "; "))
	}
	return nil
}

func (b *IPBlocker) disconnectExistingByIP(ctx context.Context, addr netip.Addr) error {
	var errs []string
	if err := b.flushConntrackByIP(ctx, addr); err != nil {
		errs = append(errs, err.Error())
	}
	if err := b.killConnectionsByIP(ctx, addr); err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func (b *IPBlocker) applyIPBlockRules(ctx context.Context, addr netip.Addr) error {
	var conntrackErrs []string
	for _, pp := range b.proxyPorts {
		if err := b.insertUFWRule(ctx, addr, pp); err != nil {
			return err
		}
		// Flush established kernel conntrack flows (essential for Hysteria2 / QUIC / UDP).
		_, stderr, err := b.runner.Run(ctx, "conntrack",
			"-D", "-s", addr.String(),
			"-p", string(pp.Proto),
			"--dport", strconv.Itoa(pp.Port),
		)
		if err != nil && !strings.Contains(strings.ToLower(string(stderr)), "0 flow entries") {
			conntrackErrs = append(conntrackErrs, fmt.Sprintf("conntrack flush %d/%s failed: %v (%s)", pp.Port, pp.Proto, err, strings.TrimSpace(string(stderr))))
		}
	}

	if err := b.killConnectionsByIP(ctx, addr); err != nil {
		conntrackErrs = append(conntrackErrs, err.Error())
	}
	if len(conntrackErrs) > 0 {
		b.setPendingKillIP(addr, true)
		return &PartialDisconnectError{Target: addr.String(), Cause: errors.New(strings.Join(conntrackErrs, "; "))}
	}
	b.setPendingKillIP(addr, false)
	return nil
}

func (b *IPBlocker) insertUFWRule(ctx context.Context, addr netip.Addr, pp config.ProxyPort) error {
	args, err := b.BuildUFWDenyArgs(addr.String(), pp.Port, pp.Proto)
	if err != nil {
		return err
	}
	if _, stderr, err := b.runner.Run(ctx, "ufw", args...); err != nil {
		return fmt.Errorf("ufw insert deny failed: %w: %s", err, strings.TrimSpace(string(stderr)))
	}
	return nil
}

func (b *IPBlocker) deleteUFWRule(ctx context.Context, ip string, port int, proto config.Proto) error {
	args, err := b.BuildUFWDeleteArgs(ip, port, proto)
	if err != nil {
		return err
	}
	if _, stderr, err := b.runner.Run(ctx, "ufw", args...); err != nil {
		return fmt.Errorf("ufw delete deny failed: %w: %s", err, strings.TrimSpace(string(stderr)))
	}
	return nil
}

func (b *IPBlocker) readUFWStatus(ctx context.Context) ([]UFWRule, error) {
	stdout, stderr, err := b.runner.Run(ctx, "ufw", "status")
	if err != nil {
		return nil, fmt.Errorf("ufw status failed: %w: %s", err, strings.TrimSpace(string(stderr)))
	}
	return ParseUFWStatus(string(stdout)), nil
}

var ufwRuleLineRe = regexp.MustCompile(`^(\d+)/(tcp|udp)(?:\s+\(v6\))?\s+(ALLOW|DENY)(?:\s+IN)?\s+([^\s#]+)(?:\s+#\s*(.+))?$`)

func ParseUFWStatus(output string) []UFWRule {
	var rules []UFWRule
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		m := ufwRuleLineRe.FindStringSubmatch(line)
		if len(m) < 5 {
			continue
		}
		port, err := strconv.Atoi(m[1])
		if err != nil {
			continue
		}
		ipStr := strings.TrimSpace(m[4])
		if addr, err := netip.ParseAddr(ipStr); err == nil {
			ipStr = addr.Unmap().String()
		}
		comment := ""
		if len(m) >= 6 {
			comment = strings.TrimSpace(m[5])
		}
		rules = append(rules, UFWRule{
			IP:      ipStr,
			Port:    port,
			Proto:   config.Proto(strings.ToLower(m[2])),
			Action:  strings.ToUpper(m[3]),
			Comment: comment,
		})
	}
	return rules
}

func hasMatchingManagedRule(rules []UFWRule, ip string, port int, proto config.Proto) bool {
	for _, r := range rules {
		if r.IP == ip && r.Port == port && r.Proto == proto && strings.EqualFold(r.Action, "DENY") && r.Comment == UFWCommentTag {
			return true
		}
	}
	return false
}

func formatProxyPorts(ports []config.ProxyPort) string {
	parts := make([]string, 0, len(ports))
	for _, pp := range ports {
		parts = append(parts, fmt.Sprintf("%d/%s", pp.Port, pp.Proto))
	}
	return strings.Join(parts, ",")
}

func (b *IPBlocker) recordAudit(ctx context.Context, now time.Time, actor, action string, params map[string]any, result string) {
	raw, _ := json.Marshal(params)
	_ = b.store.InsertAudit(ctx, store.AuditRecord{
		TS:         now,
		Actor:      actor,
		Action:     action,
		ParamsJSON: string(raw),
		Result:     result,
	})
}
