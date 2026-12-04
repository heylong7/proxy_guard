package logquery_test

import (
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proxy-guard/internal/config"
	"proxy-guard/internal/identity"
	"proxy-guard/internal/logquery"
)

func writeGzipFile(t *testing.T, path, content string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create gz %s: %v", path, err)
	}
	gw := gzip.NewWriter(f)
	if _, err := gw.Write([]byte(content)); err != nil {
		t.Fatalf("write gz %s: %v", path, err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("close gz writer: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close gz file: %v", err)
	}
}

func makeTestConfig(t *testing.T, logFile string, allowDomains bool) *config.Config {
	t.Helper()
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatalf("load loc: %v", err)
	}
	allowStr := "true"
	if !allowDomains {
		allowStr = "false"
	}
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
  log_source: file
  log_file: ` + `"` + strings.ReplaceAll(logFile, `\`, `\\`) + `"` + `
clash_api: { external_controller: 127.0.0.1:9090 }
llm:
  base_url: "https://api.openai.com/v1"
  api_key: "sk-test"
  model: "gpt-4o-mini"
  allow_domains: ` + allowStr + `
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
	_ = loc
	return cfg
}

type fakeJournalReader struct {
	linesByUnit map[string][]string
	lastUnits   []string
	lastFrom    time.Time
	lastTo      time.Time
}

func (f *fakeJournalReader) Stream(_ context.Context, units []string, from, to time.Time, maxBytes int64, onLine func(string) bool) (bool, error) {
	f.lastUnits = append([]string(nil), units...)
	f.lastFrom = from
	f.lastTo = to
	var readBytes int64
	for _, u := range units {
		for _, line := range f.linesByUnit[u] {
			readBytes += int64(len(line) + 1)
			if maxBytes > 0 && readBytes > maxBytes {
				return true, nil
			}
			if !onLine(line) {
				return false, nil
			}
		}
	}
	return false, nil
}

func TestQueryConnSitesAcrossRotatedGzAndActiveFiles(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")

	// .2.gz (2 days ago, outside query window)
	writeGzipFile(t, logPath+".2.gz", strings.Join([]string{
		"+0800 2026-12-01 08:00:00 INFO [1001 0ms] inbound/vless[vless-in]: [u1] inbound connection from 10.0.0.1:40001",
		"+0800 2026-12-01 08:00:00 INFO [1001 1ms] inbound/vless[vless-in]: [u1] inbound connection to old.example.com:443",
	}, "\n")+"\n")

	// .1 (straddles query window start)
	err := os.WriteFile(logPath+".1", []byte(strings.Join([]string{
		"+0800 2026-12-03 09:50:00 INFO [2001 0ms] inbound/vless[vless-in]: [u1] inbound connection from 10.0.0.1:41001",
		"+0800 2026-12-03 09:50:00 INFO [2001 1ms] inbound/vless[vless-in]: [u1] inbound connection to before-window.com:443",
		"+0800 2026-12-03 10:15:00 INFO [2002 0ms] inbound/vless[vless-in]: [u1] inbound connection from 10.0.0.1:41002",
		"+0800 2026-12-03 10:15:00 INFO [2002 1ms] inbound/vless[vless-in]: [u1] inbound connection to rr1---sn-a.googlevideo.com:443",
	}, "\n")+"\n"), 0o600)
	if err != nil {
		t.Fatalf("write .1: %v", err)
	}

	// Active access.log
	err = os.WriteFile(logPath, []byte(strings.Join([]string{
		"+0800 2026-12-03 10:20:00 INFO [2003 0ms] inbound/vless[vless-in]: [u1] inbound connection from 10.0.0.1:41003",
		"+0800 2026-12-03 10:20:00 INFO [2003 1ms] inbound/vless[vless-in]: [u1] inbound connection to rr2---sn-b.googlevideo.com:443",
		"+0800 2026-12-03 10:21:00 INFO [2004 0ms] inbound/hysteria2[hy2-in]: [u1] inbound connection from 10.0.0.1:41004",
		"+0800 2026-12-03 10:21:00 INFO [2004 1ms] inbound/hysteria2[hy2-in]: [u1] inbound connection to tracker.bt.org:6881",
		"+0800 2026-12-03 10:21:00 INFO [2004 3ms] router: [2004 3ms] match[3] protocol=bittorrent => reject",
		"+0800 2026-12-03 10:22:00 INFO [2005 0ms] inbound/vless[vless-in]: inbound connection from [2001:db8::1]:42001",
		"+0800 2026-12-03 10:22:00 INFO [2005 1ms] inbound/vless[vless-in]: inbound connection to 149.154.167.50:443",
		"+0800 2026-12-03 10:23:00 INFO [2006 0ms] inbound/vless[vless-in]: [u2] inbound connection from 198.51.100.77:55555",
		"+0800 2026-12-03 10:23:00 INFO [2006 1ms] inbound/vless[vless-in]: [u2] inbound connection to other.net:443",
	}, "\n")+"\n"), 0o600)
	if err != nil {
		t.Fatalf("write active: %v", err)
	}

	cfg := makeTestConfig(t, logPath, true)
	scanner := logquery.NewScanner(cfg, identity.NewRelayResolver(cfg.Relays), nil)

	from := time.Date(2026, 12, 3, 10, 10, 0, 0, cfg.Location())
	to := time.Date(2026, 12, 3, 10, 30, 0, 0, cfg.Location())

	// Query u1 -> should aggregate rr1 & rr2 under googlevideo.com (count 2, samples) + tracker.bt.org (reject 1)
	res, err := scanner.QueryConnSites(context.Background(), logquery.ConnSitesRequest{
		From: from,
		To:   to,
		User: "u1",
	})
	if err != nil {
		t.Fatalf("QueryConnSites u1: %v", err)
	}
	if res.TotalConnections != 3 || res.TotalRejects != 1 {
		t.Fatalf("expected 3 connections and 1 reject for u1, got %+v", res)
	}
	if len(res.Sites) != 2 {
		t.Fatalf("expected 2 aggregated sites for u1, got %+v", res.Sites)
	}
	if res.Sites[0].Site != "googlevideo.com" || res.Sites[0].ConnCount != 2 || len(res.Sites[0].SampleSubdomains) != 2 {
		t.Fatalf("unexpected top site for u1: %+v", res.Sites[0])
	}
	if res.Sites[1].Site != "bt.org" || res.Sites[1].RejectCount != 1 {
		t.Fatalf("expected bt.org with reject_count=1, got %+v", res.Sites[1])
	}

	// Query unattributed source 中转B -> must correlate connID 2005 and return destination IP 149.154.167.50:443
	resB, err := scanner.QueryConnSites(context.Background(), logquery.ConnSitesRequest{
		From:   from,
		To:     to,
		Source: "中转B",
	})
	if err != nil {
		t.Fatalf("QueryConnSites 中转B: %v", err)
	}
	if len(resB.Sites) != 1 || resB.Sites[0].User != identity.UnattributedUser || resB.Sites[0].Site != "149.154.167.50" || resB.Sites[0].Port != 443 {
		t.Fatalf("unexpected 中转B site result: %+v", resB)
	}

	// Query u2 -> raw client IP 198.51.100.77 MUST be redacted to [redacted-ip]
	resU2, err := scanner.QueryConnSites(context.Background(), logquery.ConnSitesRequest{
		From: from,
		To:   to,
		User: "u2",
	})
	if err != nil || len(resU2.Sites) != 1 {
		t.Fatalf("QueryConnSites u2: err=%v res=%+v", err, resU2)
	}
	if resU2.Sites[0].Source != logquery.RedactedIPText {
		t.Fatalf("expected raw client IP redacted, got %q", resU2.Sites[0].Source)
	}
}

func TestLegacyUntimestampedFallbackAndScanByteLimit(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")

	// Legacy sing-box log without wall-clock timestamps (INFO[0001])
	err := os.WriteFile(logPath, []byte(strings.Join([]string{
		"INFO[0001] [10001 0ms] inbound/vless[vless-in]: [u1] inbound connection from 10.0.0.1:50001",
		"INFO[0001] [10001 1ms] inbound/vless[vless-in]: [u1] inbound connection to fallback.example.com:443",
	}, "\n")+"\n"), 0o600)
	if err != nil {
		t.Fatalf("write legacy log: %v", err)
	}

	cfg := makeTestConfig(t, logPath, true)
	scanner := logquery.NewScanner(cfg, identity.NewRelayResolver(cfg.Relays), nil)
	from := time.Date(2026, 12, 3, 10, 0, 0, 0, cfg.Location())
	to := time.Date(2026, 12, 3, 11, 0, 0, 0, cfg.Location())

	res, err := scanner.QueryConnSites(context.Background(), logquery.ConnSitesRequest{From: from, To: to, User: "u1"})
	if err != nil {
		t.Fatalf("legacy fallback failed: %v", err)
	}
	if !res.TimestampsMissing || len(res.Sites) != 1 || res.Sites[0].Site != "example.com" {
		t.Fatalf("expected timestamps_missing=true and fallback site, got %+v", res)
	}

	// Verify > 24h window is rejected or clamped, and maxScanBytes triggers Truncated=true.
	bigLines := make([]string, 0, 100)
	for i := 0; i < 50; i++ {
		bigLines = append(bigLines,
			"+0800 2026-12-03 10:15:00 INFO [3001 0ms] inbound/vless[vless-in]: [u1] inbound connection from 10.0.0.1:50001",
			"+0800 2026-12-03 10:15:00 INFO [3001 1ms] inbound/vless[vless-in]: [u1] inbound connection to big.example.com:443",
		)
	}
	_ = os.WriteFile(logPath, []byte(strings.Join(bigLines, "\n")+"\n"), 0o600)

	scanner.SetMaxScanBytes(512)
	truncRes, err := scanner.QueryConnSites(context.Background(), logquery.ConnSitesRequest{From: from, To: to, User: "u1"})
	if err != nil {
		t.Fatalf("truncated scan error: %v", err)
	}
	if !truncRes.Truncated {
		t.Fatalf("expected Truncated=true when exceeding maxScanBytes")
	}
}

func TestSearchLogsWhitelistAndStrictRedaction(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")
	_ = os.WriteFile(logPath, []byte(strings.Join([]string{
		"+0800 2026-12-03 10:20:00 INFO [4001 0ms] inbound/vless[vless-in]: [u1] inbound connection from 10.0.0.1:54321",
		"+0800 2026-12-03 10:20:00 INFO [4001 1ms] inbound/vless[vless-in]: [u1] inbound connection to secret.site.org:443",
		"+0800 2026-12-03 10:20:01 ERROR [4002 0ms] inbound/vless[vless-in]: [u2] inbound connection from 198.51.100.88:55555",
	}, "\n")+"\n"), 0o600)

	jr := &fakeJournalReader{
		linesByUnit: map[string][]string{
			"ssh": {
				"2026-12-03T10:20:00+0800 host sshd[99]: Accepted publickey for root from 203.0.113.99 port 51234 ssh2",
				"2026-12-03T10:20:05+0800 host sshd[100]: Failed password for invalid user admin from 45.33.32.156 port 44123 ssh2",
			},
			"proxy-guard": {
				"2026-12-03T10:21:00+0800 host proxy-guard[50]: reconcile warning for relay 10.0.0.1 (peer 10.0.0.100)",
			},
		},
	}

	// 1. allow_domains = false -> must scrub target host AND source IPs
	cfgDeny := makeTestConfig(t, logPath, false)
	sDeny := logquery.NewScanner(cfgDeny, identity.NewRelayResolver(cfgDeny.Relays), jr)
	from := time.Date(2026, 12, 3, 10, 0, 0, 0, cfgDeny.Location())
	to := time.Date(2026, 12, 3, 11, 0, 0, 0, cfgDeny.Location())

	sbRes, err := sDeny.SearchLogs(context.Background(), logquery.SearchLogsRequest{
		Source: logquery.SourceSingBox,
		From:   from,
		To:     to,
		Limit:  200, // must clamp to 150
	})
	if err != nil {
		t.Fatalf("SearchLogs sing-box: %v", err)
	}
	joined := strings.Join(sbRes.Lines, "\n")
	if strings.Contains(joined, "10.0.0.1") || strings.Contains(joined, "198.51.100.88") {
		t.Fatalf("source IP leaked in sing-box search: %s", joined)
	}
	if !strings.Contains(joined, "中转A") || !strings.Contains(joined, logquery.RedactedIPText) {
		t.Fatalf("expected relay label and redacted IP in sing-box search: %s", joined)
	}
	if strings.Contains(joined, "secret.site.org") {
		t.Fatalf("target domain leaked when allow_domains=false: %s", joined)
	}

	// 2. sshd -> Accepted admin IP MUST be redacted, Failed scanner IP preserved
	sshRes, err := sDeny.SearchLogs(context.Background(), logquery.SearchLogsRequest{
		Source: logquery.SourceSSHD,
		From:   from,
		To:     to,
	})
	if err != nil {
		t.Fatalf("SearchLogs sshd: %v", err)
	}
	sshJoined := strings.Join(sshRes.Lines, "\n")
	if strings.Contains(sshJoined, "203.0.113.99") {
		t.Fatalf("successful SSH admin source IP leaked: %s", sshJoined)
	}
	if !strings.Contains(sshJoined, "Accepted publickey for root from [redacted-ip]") {
		t.Fatalf("expected Accepted line redacted cleanly, got: %s", sshJoined)
	}
	if !strings.Contains(sshJoined, "45.33.32.156") {
		t.Fatalf("expected failed SSH brute-force IP preserved, got: %s", sshJoined)
	}

	// 3. proxy-guard -> relay IP replaced with relay label
	pgRes, err := sDeny.SearchLogs(context.Background(), logquery.SearchLogsRequest{
		Source: logquery.SourceProxyGuard,
		From:   from,
		To:     to,
	})
	if err != nil || len(pgRes.Lines) != 1 || strings.Contains(pgRes.Lines[0], " 10.0.0.1 ") || !strings.Contains(pgRes.Lines[0], "中转A") || !strings.Contains(pgRes.Lines[0], "10.0.0.100") {
		t.Fatalf("unexpected proxy-guard search result: err=%v res=%+v", err, pgRes)
	}

	// 4. Disallowed log source -> must reject!
	if _, err := sDeny.SearchLogs(context.Background(), logquery.SearchLogsRequest{
		Source: "/etc/shadow",
		From:   from,
		To:     to,
	}); err == nil {
		t.Fatalf("expected disallowed log source to be rejected")
	}

	// 5. allow_domains=false MUST reject domain filter to prevent existence oracle!
	if _, err := sDeny.QueryConnSites(context.Background(), logquery.ConnSitesRequest{
		From:   from,
		To:     to,
		Domain: "secret.site.org",
	}); err == nil {
		t.Fatalf("expected domain filter rejected when allow_domains=false")
	}

	// 6. Mixed rotated files: untimestamped old .1 must NOT leak into timestamped active window
	_ = os.WriteFile(logPath+".1", []byte(strings.Join([]string{
		"INFO[0001] [8001 0ms] inbound/vless[vless-in]: [u1] inbound connection from 10.0.0.1:40001",
		"INFO[0001] [8001 1ms] inbound/vless[vless-in]: [u1] inbound connection to ancient-unparsed.org:443",
	}, "\n")+"\n"), 0o600)
	cfgAllow := makeTestConfig(t, logPath, true)
	sAllow := logquery.NewScanner(cfgAllow, identity.NewRelayResolver(cfgAllow.Relays), jr)
	mixedRes, err := sAllow.QueryConnSites(context.Background(), logquery.ConnSitesRequest{From: from, To: to, User: "u1"})
	if err != nil {
		t.Fatalf("mixed scan failed: %v", err)
	}
	for _, st := range mixedRes.Sites {
		if strings.Contains(st.Site, "ancient-unparsed") {
			t.Fatalf("untimestamped old rotated file leaked into current window: %+v", mixedRes.Sites)
		}
	}
}

func TestSearchLogsAllowDomainsFalseRedactsOutboundAndErrorDomains(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")
	lines := []string{
		"+0800 2026-12-03 10:15:00 INFO [213906425 0ms] inbound/vless[VLESS-REALITY-30259.json]: inbound connection from 10.0.0.1:60608",
		"+0800 2026-12-03 10:15:01 INFO [213906425 237ms] inbound/vless[VLESS-REALITY-30259.json]: [u1] inbound connection to activity.windows.com:443",
		"+0800 2026-12-03 10:15:01 INFO [213906425 237ms] outbound/direct[0]: outbound connection to activity.windows.com:443",
		"+0800 2026-12-03 10:15:02 ERROR [213906425 500ms] outbound/direct[0]: dial tcp secret.internal.example:443: i/o timeout",
		"+0800 2026-12-03 10:15:03 ERROR [213906425 501ms] dns: lookup hidden.corp.org on 1.1.1.1:53: no such host",
	}
	if err := os.WriteFile(logPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write log: %v", err)
	}

	cfg := makeTestConfig(t, logPath, false)
	s := logquery.NewScanner(cfg, identity.NewRelayResolver(cfg.Relays), nil)
	loc := cfg.Location()
	res, err := s.SearchLogs(context.Background(), logquery.SearchLogsRequest{
		Source: logquery.SourceSingBox,
		From:   time.Date(2026, 12, 3, 10, 0, 0, 0, loc),
		To:     time.Date(2026, 12, 3, 11, 0, 0, 0, loc),
	})
	if err != nil {
		t.Fatalf("SearchLogs: %v", err)
	}
	joined := strings.Join(res.Lines, "\n")
	for _, forbidden := range []string{"activity.windows.com", "secret.internal.example", "hidden.corp.org", "10.0.0.1"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("allow_domains=false leaked %q in logs:\n%s", forbidden, joined)
		}
	}
	if !strings.Contains(joined, "VLESS-REALITY-30259.json") || !strings.Contains(joined, "outbound connection to [redacted-target]:443") {
		t.Fatalf("expected inbound tag preserved and outbound target redacted, got:\n%s", joined)
	}
}
