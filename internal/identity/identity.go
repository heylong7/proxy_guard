package identity

import (
	"fmt"
	"net/netip"
	"strings"

	"proxy-guard/internal/config"
	"proxy-guard/internal/singbox"
)

const (
	UnattributedUser = "未细分用户"
	UnaccountedUser  = "未归因"
	Wildcard         = "*"
)

// Attribution holds the three-tier identity fields for a connection or event
// (source relay/IP, inbound tag + protocol, and protocol-level user).
type Attribution struct {
	Source     string `json:"source"`
	InboundTag string `json:"inbound_tag"`
	Protocol   string `json:"protocol"`
	User       string `json:"user"`
}

func (a Attribution) FormatContext() string {
	return fmt.Sprintf("[%s | %s | %s]", a.Source, a.InboundTag, a.User)
}

type relayEntry struct {
	name      string
	exclusive bool
}

type RelayResolver struct {
	byIP   map[netip.Addr]relayEntry
	byName map[string]bool
}

func NewRelayResolver(relays []config.RelayConfig) *RelayResolver {
	byIP := make(map[netip.Addr]relayEntry)
	byName := make(map[string]bool, len(relays))
	for _, r := range relays {
		byName[r.Name] = r.Exclusive
		for _, raw := range r.IPs {
			if addr, err := netip.ParseAddr(raw); err == nil {
				byIP[addr.Unmap()] = relayEntry{name: r.Name, exclusive: r.Exclusive}
			}
		}
	}
	return &RelayResolver{byIP: byIP, byName: byName}
}

func (r *RelayResolver) ResolveSource(rawIP string) string {
	src, _ := r.Resolve(rawIP)
	return src
}

func (r *RelayResolver) Resolve(rawIP string) (source string, exclusive bool) {
	cleaned := strings.TrimSpace(rawIP)
	if cleaned == "" {
		return Wildcard, false
	}
	addr, err := netip.ParseAddr(cleaned)
	if err != nil {
		return cleaned, false
	}
	addr = addr.Unmap()
	if entry, ok := r.byIP[addr]; ok {
		return entry.name, entry.exclusive
	}
	return addr.String(), false
}

func (r *RelayResolver) IsExclusiveSource(source string) bool {
	return r.byName[source]
}

// SplitMetadataType splits Clash API metadata.type ("<protocol>/<inbound_tag>")
// on the first '/'.
func SplitMetadataType(metaType string) (protocol, inboundTag string) {
	p, tag, ok := strings.Cut(strings.TrimSpace(metaType), "/")
	if !ok {
		return p, ""
	}
	return p, tag
}

// ExtractUserFromChains inspects Clash API chains for a "sel-<user>" selector
// and falls back to UnattributedUser when no user selector is present.
func ExtractUserFromChains(chains []string) string {
	for _, ch := range chains {
		if user, ok := strings.CutPrefix(ch, singbox.SelectorPrefix); ok && user != "" {
			return user
		}
	}
	return UnattributedUser
}
