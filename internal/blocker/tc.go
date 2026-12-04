package blocker

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"proxy-guard/internal/config"
	"proxy-guard/internal/store"
	"proxy-guard/internal/sys"
)

type TCManager struct {
	cfg    *config.Config
	store  *store.Store
	runner sys.CommandRunner
}

func NewTCManager(cfg *config.Config, st *store.Store, runner sys.CommandRunner) *TCManager {
	return &TCManager{cfg: cfg, store: st, runner: runner}
}

func (m *TCManager) SyncFromConfig(ctx context.Context) error {
	for _, l := range m.cfg.TC.Limits {
		addr, err := netip.ParseAddr(strings.TrimSpace(l.IP))
		if err != nil {
			return err
		}
		if err := m.store.UpsertTCLimit(ctx, store.TCLimitRecord{
			IP:           addr.Unmap().String(),
			DownloadMbps: l.DownloadMbps,
			UploadMbps:   l.UploadMbps,
		}); err != nil {
			return err
		}
	}
	return nil
}

func (m *TCManager) SetRateLimit(ctx context.Context, rawIP string, downMbps, upMbps int, actor string, now time.Time) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return fmt.Errorf("invalid IP %q: %w", rawIP, err)
	}
	if downMbps < 0 || upMbps < 0 || (downMbps == 0 && upMbps == 0) {
		return fmt.Errorf("invalid tc rates down=%d up=%d", downMbps, upMbps)
	}
	ip := addr.Unmap().String()
	if err := m.store.UpsertTCLimit(ctx, store.TCLimitRecord{
		IP:           ip,
		DownloadMbps: downMbps,
		UploadMbps:   upMbps,
	}); err != nil {
		return err
	}
	if err := m.ApplyAll(ctx); err != nil {
		return err
	}
	raw, _ := json.Marshal(map[string]any{"ip": ip, "download_mbps": downMbps, "upload_mbps": upMbps})
	_ = m.store.InsertAudit(ctx, store.AuditRecord{
		TS: now, Actor: actor, Action: "set_tc_limit", ParamsJSON: string(raw), Result: "ok",
	})
	return nil
}

// Reconcile checks live tc state (egress HTB class + actual rate + u32 filter
// bindings, plus ingress qdisc/police or IFB HTB classes & filters when uplink
// limits exist) and reapplies all desired limits whenever any piece drifted.
func (m *TCManager) Reconcile(ctx context.Context) error {
	limits, err := m.store.ListTCLimits(ctx)
	if err != nil || len(limits) == 0 {
		return err
	}

	if !m.isLiveStateMatching(ctx, limits) {
		return m.ApplyAll(ctx)
	}
	return nil
}

func (m *TCManager) isLiveStateMatching(ctx context.Context, limits []store.TCLimitRecord) bool {
	wan := m.cfg.WANInterface
	outClass, _, err := m.runner.Run(ctx, "tc", "-s", "class", "show", "dev", wan)
	if err != nil {
		return false
	}
	wanClasses := string(outClass)
	if !strings.Contains(wanClasses, "htb 1:") {
		return false
	}

	var wanFilters string
	needsWanFilters := false
	hasUplink := false
	for _, lim := range limits {
		if lim.DownloadMbps > 0 {
			needsWanFilters = true
		}
		if lim.UploadMbps > 0 {
			hasUplink = true
		}
	}
	if needsWanFilters {
		outFilter, _, err := m.runner.Run(ctx, "tc", "filter", "show", "dev", wan, "parent", "1:")
		if err != nil {
			return false
		}
		wanFilters = string(outFilter)
	}

	for i, lim := range limits {
		if lim.DownloadMbps <= 0 {
			continue
		}
		cid := fmt.Sprintf("1:%d", 10+i)
		if !tcClassMatchesRate(wanClasses, cid, lim.DownloadMbps) {
			return false
		}
		if !strings.Contains(wanFilters, "flowid "+cid) {
			return false
		}
	}

	if !hasUplink {
		return true
	}

	qdiscOut, _, err := m.runner.Run(ctx, "tc", "qdisc", "show", "dev", wan)
	if err != nil || !strings.Contains(string(qdiscOut), "ingress") {
		return false
	}
	ingressFiltersOut, _, err := m.runner.Run(ctx, "tc", "filter", "show", "dev", wan, "parent", "ffff:")
	if err != nil {
		return false
	}
	ingressFilters := string(ingressFiltersOut)

	if m.cfg.TC.IngressMode == config.TCIngressPolice {
		for _, lim := range limits {
			if lim.UploadMbps <= 0 {
				continue
			}
			if !strings.Contains(strings.ToLower(ingressFilters), "police") || !tcContainsRateToken(ingressFilters, lim.UploadMbps) {
				return false
			}
		}
		return true
	}

	// IFB mode: verify mirred redirect on wan ingress + IFB classes/rates + IFB filters.
	ifb := m.cfg.TC.IFBDevice
	if !strings.Contains(ingressFilters, "mirred") || !strings.Contains(ingressFilters, ifb) {
		return false
	}
	ifbClassOut, _, err := m.runner.Run(ctx, "tc", "-s", "class", "show", "dev", ifb)
	if err != nil {
		return false
	}
	ifbClasses := string(ifbClassOut)
	if !strings.Contains(ifbClasses, "htb 2:") {
		return false
	}
	ifbFilterOut, _, err := m.runner.Run(ctx, "tc", "filter", "show", "dev", ifb, "parent", "2:")
	if err != nil {
		return false
	}
	ifbFilters := string(ifbFilterOut)
	for i, lim := range limits {
		if lim.UploadMbps <= 0 {
			continue
		}
		cid := fmt.Sprintf("2:%d", 10+i)
		if !tcClassMatchesRate(ifbClasses, cid, lim.UploadMbps) {
			return false
		}
		if !strings.Contains(ifbFilters, "flowid "+cid) {
			return false
		}
	}
	return true
}

var tcRateFieldRe = regexp.MustCompile(`(?i)\brate\s+(\d+(?:\.\d+)?)\s*(gbit|mbit|kbit|bit)\b`)

func tcClassMatchesRate(output, classID string, mbps int) bool {
	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, "class htb "+classID+" ") || strings.HasSuffix(strings.TrimSpace(line), "class htb "+classID) {
			return tcContainsRateToken(line, mbps)
		}
	}
	return false
}

func tcContainsRateToken(s string, mbps int) bool {
	wantBits := float64(mbps) * 1_000_000
	for _, m := range tcRateFieldRe.FindAllStringSubmatch(s, -1) {
		if len(m) != 3 {
			continue
		}
		val, err := strconv.ParseFloat(m[1], 64)
		if err != nil {
			continue
		}
		var bits float64
		switch strings.ToLower(m[2]) {
		case "gbit":
			bits = val * 1_000_000_000
		case "mbit":
			bits = val * 1_000_000
		case "kbit":
			bits = val * 1_000
		case "bit":
			bits = val
		}
		if math.Abs(bits-wantBits) < 1 {
			return true
		}
	}
	return false
}

func (m *TCManager) ApplyAll(ctx context.Context) error {
	limits, err := m.store.ListTCLimits(ctx)
	if err != nil || len(limits) == 0 {
		return err
	}

	wan := m.cfg.WANInterface
	defRate := m.cfg.TC.DefaultRate

	// 1. Egress HTB on wan_interface (user download: exit -> relay IP)
	if err := m.runTC(ctx, "tc", "qdisc", "replace", "dev", wan, "root", "handle", "1:", "htb", "default", "999"); err != nil {
		return err
	}
	if err := m.runTC(ctx, "tc", "class", "replace", "dev", wan, "parent", "1:", "classid", "1:999", "htb", "rate", defRate); err != nil {
		return err
	}

	hasUplink := false
	for i, lim := range limits {
		if lim.UploadMbps > 0 {
			hasUplink = true
		}
		if lim.DownloadMbps <= 0 {
			continue
		}
		cid := strconv.Itoa(10 + i)
		rate := fmt.Sprintf("%dmbit", lim.DownloadMbps)
		proto, matchFamily := u32Family(lim.IP)

		if err := m.runTC(ctx, "tc", "class", "replace", "dev", wan, "parent", "1:", "classid", "1:"+cid, "htb", "rate", rate, "ceil", rate); err != nil {
			return err
		}
		if err := m.runTC(ctx, "tc", "filter", "replace", "dev", wan, "protocol", proto, "parent", "1:", "prio", cid,
			"u32", "match", matchFamily, "dst", lim.IP, "flowid", "1:"+cid); err != nil {
			return err
		}
	}

	if !hasUplink {
		return nil
	}

	// 2. Ingress / Uplink (relay IP -> exit): IFB HTB or simplified ingress police
	if err := m.runTC(ctx, "tc", "qdisc", "replace", "dev", wan, "handle", "ffff:", "ingress"); err != nil {
		return err
	}

	if m.cfg.TC.IngressMode == config.TCIngressPolice {
		for i, lim := range limits {
			if lim.UploadMbps <= 0 {
				continue
			}
			cid := strconv.Itoa(10 + i)
			rate := fmt.Sprintf("%dmbit", lim.UploadMbps)
			proto, matchFamily := u32Family(lim.IP)
			if err := m.runTC(ctx, "tc", "filter", "replace", "dev", wan, "parent", "ffff:", "protocol", proto, "prio", cid,
				"u32", "match", matchFamily, "src", lim.IP, "police", "rate", rate, "burst", "1m", "drop", "flowid", ":1"); err != nil {
				return err
			}
		}
		return nil
	}

	// Default IFB redirect + HTB on ifb device
	ifb := m.cfg.TC.IFBDevice
	if err := m.runTC(ctx, "ip", "link", "set", "dev", ifb, "up"); err != nil {
		return err
	}
	if err := m.runTC(ctx, "tc", "filter", "replace", "dev", wan, "parent", "ffff:", "protocol", "all",
		"u32", "match", "u32", "0", "0", "action", "mirred", "egress", "redirect", "dev", ifb); err != nil {
		return err
	}
	if err := m.runTC(ctx, "tc", "qdisc", "replace", "dev", ifb, "root", "handle", "2:", "htb", "default", "999"); err != nil {
		return err
	}
	if err := m.runTC(ctx, "tc", "class", "replace", "dev", ifb, "parent", "2:", "classid", "2:999", "htb", "rate", defRate); err != nil {
		return err
	}
	for i, lim := range limits {
		if lim.UploadMbps <= 0 {
			continue
		}
		cid := strconv.Itoa(10 + i)
		rate := fmt.Sprintf("%dmbit", lim.UploadMbps)
		proto, matchFamily := u32Family(lim.IP)
		if err := m.runTC(ctx, "tc", "class", "replace", "dev", ifb, "parent", "2:", "classid", "2:"+cid, "htb", "rate", rate, "ceil", rate); err != nil {
			return err
		}
		if err := m.runTC(ctx, "tc", "filter", "replace", "dev", ifb, "protocol", proto, "parent", "2:", "prio", cid,
			"u32", "match", matchFamily, "src", lim.IP, "flowid", "2:"+cid); err != nil {
			return err
		}
	}
	return nil
}

func (m *TCManager) RenderStatus(ctx context.Context) string {
	limits, _ := m.store.ListTCLimits(ctx)
	var sb strings.Builder
	sb.WriteString("tc 限速实态：\n")
	if len(limits) == 0 {
		sb.WriteString("- 期望限速：未配置")
		return sb.String()
	}
	for _, l := range limits {
		fmt.Fprintf(&sb, "- %s：下行 %d Mbps / 上行 %d Mbps（模式 %s）\n",
			l.IP, l.DownloadMbps, l.UploadMbps, m.cfg.TC.IngressMode)
	}
	if out, _, err := m.runner.Run(ctx, "tc", "-s", "class", "show", "dev", m.cfg.WANInterface); err == nil {
		trimmed := strings.TrimSpace(string(out))
		if trimmed != "" {
			fmt.Fprintf(&sb, "tc -s (%s):\n%s", m.cfg.WANInterface, trimmed)
		}
	}
	return strings.TrimRight(sb.String(), "\n")
}

func (m *TCManager) runTC(ctx context.Context, name string, args ...string) error {
	if _, stderr, err := m.runner.Run(ctx, name, args...); err != nil {
		return fmt.Errorf("%s %s failed: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(stderr)))
	}
	return nil
}

func u32Family(ip string) (protocol, matchFamily string) {
	if addr, err := netip.ParseAddr(ip); err == nil && addr.Is6() {
		return "ipv6", "ip6"
	}
	return "ip", "ip"
}
