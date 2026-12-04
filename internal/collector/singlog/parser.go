package singlog

import (
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"proxy-guard/internal/identity"
)

const connEntryTTL = 120 * time.Second

type EventKind string

const (
	EventNewConnection EventKind = "new_connection"
	EventRejectBT      EventKind = "reject_bt"
)

type Event struct {
	Kind            EventKind
	Time            time.Time
	ConnID          string
	Attribution     identity.Attribution
	TargetHost      string
	TargetPort      int
	IsPrivateTarget bool
}

type connEntry struct {
	attr     identity.Attribution
	lastSeen time.Time
}

type Parser struct {
	resolver   *identity.RelayResolver
	knownUsers map[string]struct{}

	mu      sync.Mutex
	conns   map[string]connEntry
	lastRun time.Time
}

func NewParser(resolver *identity.RelayResolver, knownUsers ...string) *Parser {
	ku := make(map[string]struct{}, len(knownUsers))
	for _, u := range knownUsers {
		u = strings.TrimSpace(u)
		if u != "" {
			ku[u] = struct{}{}
		}
	}
	return &Parser{
		resolver:   resolver,
		knownUsers: ku,
		conns:      make(map[string]connEntry),
	}
}

var (
	connIDRe  = regexp.MustCompile(`\[(\d+)\s+[^\]]+\]`)
	inboundRe = regexp.MustCompile(`inbound/([^/\[\s:]+)\[([^\]]+)\]:`)
	userRe    = regexp.MustCompile(`inbound/[^/\[\s:]+\[[^\]]+\]:\s+\[([^\]]+)\]\s+`)
)

func (p *Parser) ParseLine(line string, now time.Time) (Event, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return Event{}, false
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	p.pruneExpiredLocked(now)

	var connID string
	if m := connIDRe.FindStringSubmatch(line); len(m) == 2 {
		connID = m[1]
	}

	var lineProto, lineInbound, lineUser string
	if m := inboundRe.FindStringSubmatch(line); len(m) == 3 {
		lineProto = m[1]
		lineInbound = m[2]
	}
	if m := userRe.FindStringSubmatch(line); len(m) == 2 {
		lineUser = p.normalizeUser(m[1])
	}

	// 1. "inbound [packet] connection from <ip:port>" -> establish connID table entry.
	if after, ok := cutInboundFrom(line); ok {
		fields := strings.Fields(after)
		if len(fields) == 0 {
			return Event{}, false
		}
		srcAddr := fields[0]
		srcHost := stripPort(srcAddr)
		source := p.resolver.ResolveSource(srcHost)
		user := lineUser
		if user == "" {
			user = identity.UnattributedUser
		}
		if connID != "" {
			p.conns[connID] = connEntry{
				attr: identity.Attribution{
					Source:     source,
					InboundTag: lineInbound,
					Protocol:   lineProto,
					User:       user,
				},
				lastSeen: now,
			}
		}
		return Event{}, false
	}

	// 2. "inbound [packet] connection to <host:port>" -> emit new connection event.
	if after, ok := cutInboundTo(line); ok {
		fields := strings.Fields(after)
		if len(fields) == 0 {
			return Event{}, false
		}
		dstAddr := fields[0]
		host, port := splitHostPort(dstAddr)
		attr := p.lookupAndMergeLocked(connID, lineProto, lineInbound, lineUser, now, true)
		return Event{
			Kind:            EventNewConnection,
			Time:            now,
			ConnID:          connID,
			Attribution:     attr,
			TargetHost:      host,
			TargetPort:      port,
			IsPrivateTarget: isPrivateIP(host),
		}, true
	}

	// 3. Reject log matching bittorrent -> correlate with connID and emit EventRejectBT.
	lower := strings.ToLower(line)
	if strings.Contains(lower, "bittorrent") && strings.Contains(lower, "reject") {
		attr := p.lookupAndMergeLocked(connID, lineProto, lineInbound, lineUser, now, false)
		return Event{
			Kind:        EventRejectBT,
			Time:        now,
			ConnID:      connID,
			Attribution: attr,
		}, true
	}

	return Event{}, false
}

func (p *Parser) normalizeUser(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if _, ok := p.knownUsers[raw]; ok {
		return raw
	}
	// sing-box logs unnamed users as their 0-based array index (e.g. "[0]").
	// Treat pure numeric tokens not explicitly listed in knownUsers as unattributed.
	if isAllDigits(raw) {
		return ""
	}
	return raw
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func cutInboundFrom(line string) (string, bool) {
	if _, after, ok := strings.Cut(line, "inbound connection from "); ok {
		return after, true
	}
	if _, after, ok := strings.Cut(line, "inbound packet connection from "); ok {
		return after, true
	}
	return "", false
}

func cutInboundTo(line string) (string, bool) {
	if _, after, ok := strings.Cut(line, "inbound connection to "); ok {
		return after, true
	}
	if _, after, ok := strings.Cut(line, "inbound packet connection to "); ok {
		return after, true
	}
	return "", false
}

func (p *Parser) lookupAndMergeLocked(connID, proto, inboundTag, user string, now time.Time, persist bool) identity.Attribution {
	attr := identity.Attribution{
		Source:     identity.Wildcard,
		InboundTag: inboundTag,
		Protocol:   proto,
		User:       identity.UnattributedUser,
	}
	var found bool
	if connID != "" {
		if entry, ok := p.conns[connID]; ok && now.Sub(entry.lastSeen) <= connEntryTTL {
			attr = entry.attr
			found = true
		}
	}
	if proto != "" {
		attr.Protocol = proto
	}
	if inboundTag != "" {
		attr.InboundTag = inboundTag
	}
	if user != "" {
		attr.User = user
	}
	if connID != "" && (persist || found) {
		p.conns[connID] = connEntry{
			attr:     attr,
			lastSeen: now,
		}
	}
	return attr
}

func (p *Parser) pruneExpiredLocked(now time.Time) {
	if !p.lastRun.IsZero() && now.Sub(p.lastRun) < 10*time.Second {
		return
	}
	p.lastRun = now
	for id, entry := range p.conns {
		if now.Sub(entry.lastSeen) > connEntryTTL {
			delete(p.conns, id)
		}
	}
}

func stripPort(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err == nil {
		return host
	}
	return strings.Trim(addr, "[]")
}

func splitHostPort(addr string) (string, int) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return strings.Trim(addr, "[]"), 0
	}
	port, _ := strconv.Atoi(portStr)
	return host, port
}

func isPrivateIP(host string) bool {
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsUnspecified()
}
