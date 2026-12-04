package singlog_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proxy-guard/internal/collector/singlog"
	"proxy-guard/internal/config"
	"proxy-guard/internal/identity"
)

func testResolver() *identity.RelayResolver {
	return identity.NewRelayResolver([]config.RelayConfig{
		{Name: "中转A", IPs: []string{"10.0.0.1"}, Exclusive: false},
		{Name: "中转B", IPs: []string{"2001:db8::1"}, Exclusive: true},
	})
}

func TestParserFixtureRegressionAndConnIDExpiration(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "singbox_info.log"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}

	base := time.Date(2026, 11, 27, 16, 0, 0, 0, time.UTC)
	parser := singlog.NewParser(testResolver())

	var events []singlog.Event
	for i, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if ev, ok := parser.ParseLine(line, base.Add(time.Duration(i)*time.Second)); ok {
			events = append(events, ev)
		}
	}

	if len(events) != 5 {
		t.Fatalf("expected 5 events (4 new connections + 1 BT reject), got %d: %+v", len(events), events)
	}

	// Event 0: u1 -> smtp.example.com:25
	if events[0].Kind != singlog.EventNewConnection || events[0].Attribution.Source != "中转A" ||
		events[0].Attribution.InboundTag != "vless-in" || events[0].Attribution.Protocol != "vless" ||
		events[0].Attribution.User != "u1" || events[0].TargetPort != 25 || events[0].TargetHost != "smtp.example.com" {
		t.Fatalf("unexpected event[0]: %+v", events[0])
	}

	// Event 2: BT reject correlated via connID 10002 to [中转A | hy2-in | u1]
	if events[2].Kind != singlog.EventRejectBT || events[2].Attribution.User != "u1" ||
		events[2].Attribution.InboundTag != "hy2-in" || events[2].Attribution.Source != "中转A" {
		t.Fatalf("unexpected BT reject event[2]: %+v", events[2])
	}

	// Event 3: Relay B unattributed private IP scan
	if events[3].Kind != singlog.EventNewConnection || events[3].Attribution.Source != "中转B" ||
		events[3].Attribution.User != identity.UnattributedUser || !events[3].IsPrivateTarget {
		t.Fatalf("unexpected unattributed private event[3]: %+v", events[3])
	}

	// Verify 120s connID table expiration: after 121s, connID 20001 context is expired.
	parser.ParseLine("INFO[0010] [20001 0ms] inbound/vless[vless-in]: [u1] inbound connection from 10.0.0.1:11111", base.Add(20*time.Second))
	ev, ok := parser.ParseLine("INFO[0150] router: [20001 1ms] match[3] protocol=bittorrent => reject", base.Add(145*time.Second))
	if !ok {
		t.Fatalf("expected reject event even after expiration")
	}
	if ev.Attribution.User != identity.UnattributedUser {
		t.Fatalf("expected expired connID to lose user attribution, got: %+v", ev.Attribution)
	}
}

func TestParserSingBox114RealFormatUnnamedIndexAndToLineUserPersistence(t *testing.T) {
	base := time.Date(2026, 12, 2, 3, 14, 10, 0, time.UTC)
	parser := singlog.NewParser(testResolver(), "u1", "u2")

	// 1. Real sing-box 1.14.4 unnamed user ([0]) + dotted inbound tag + ignored outbound/direct[0].
	if _, ok := parser.ParseLine("+0000 2026-12-02 03:14:10 INFO [213906425 0ms] inbound/vless[VLESS-REALITY-30259.json]: inbound connection from 10.0.0.1:60608", base); ok {
		t.Fatalf("inbound connection from should not emit an event")
	}
	ev, ok := parser.ParseLine("+0000 2026-12-02 03:14:10 INFO [213906425 237ms] inbound/vless[VLESS-REALITY-30259.json]: [0] inbound connection to activity.windows.com:443", base.Add(time.Second))
	if !ok {
		t.Fatalf("expected new connection event")
	}
	if ev.Attribution.Source != "中转A" || ev.Attribution.InboundTag != "VLESS-REALITY-30259.json" ||
		ev.Attribution.Protocol != "vless" || ev.Attribution.User != identity.UnattributedUser ||
		ev.TargetHost != "activity.windows.com" || ev.TargetPort != 443 {
		t.Fatalf("unexpected unnamed [0] event: %+v", ev)
	}
	if _, ok := parser.ParseLine("+0000 2026-12-02 03:14:10 INFO [213906425 237ms] outbound/direct[0]: outbound connection to activity.windows.com:443", base.Add(2*time.Second)); ok {
		t.Fatalf("outbound/direct line should be ignored")
	}

	// 2. Named user appears ONLY on "inbound connection to" (not "from") -> must persist on connID for subsequent BT reject.
	parser.ParseLine("+0000 2026-12-02 03:14:12 INFO [3059378295 0ms] inbound/vless[VLESS-REALITY-30259.json]: inbound connection from 10.0.0.1:60612", base.Add(3*time.Second))
	evTo, ok := parser.ParseLine("+0000 2026-12-02 03:14:12 INFO [3059378295 237ms] inbound/vless[VLESS-REALITY-30259.json]: [u1] inbound connection to tracker.example.org:6881", base.Add(4*time.Second))
	if !ok || evTo.Attribution.User != "u1" || evTo.Attribution.Source != "中转A" {
		t.Fatalf("expected u1 on inbound connection to, got ok=%v ev=%+v", ok, evTo)
	}
	evBT, ok := parser.ParseLine("+0000 2026-12-02 03:14:12 INFO [3059378295 240ms] router: match[0] protocol=bittorrent => reject", base.Add(5*time.Second))
	if !ok {
		t.Fatalf("expected BT reject event")
	}
	if evBT.Kind != singlog.EventRejectBT || evBT.Attribution.User != "u1" || evBT.Attribution.Source != "中转A" || evBT.Attribution.InboundTag != "VLESS-REALITY-30259.json" {
		t.Fatalf("BT reject must retain user learned on inbound connection to, got: %+v", evBT)
	}

	// 3. UDP "inbound packet connection from/to" support (e.g., Hysteria2 / VLESS UDP).
	parser.ParseLine("+0000 2026-12-02 03:14:15 INFO [400000001 0ms] inbound/hysteria2[hy2-in]: inbound packet connection from [2001:db8::1]:51234", base.Add(6*time.Second))
	evUDP, ok := parser.ParseLine("+0000 2026-12-02 03:14:15 INFO [400000001 12ms] inbound/hysteria2[hy2-in]: [u2] inbound packet connection to 192.168.1.10:53", base.Add(7*time.Second))
	if !ok {
		t.Fatalf("expected UDP packet connection event")
	}
	if evUDP.Attribution.Source != "中转B" || evUDP.Attribution.User != "u2" || evUDP.TargetPort != 53 || !evUDP.IsPrivateTarget {
		t.Fatalf("unexpected UDP event: %+v", evUDP)
	}
}

func TestFileTailerHandlesRotationAndTruncation(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")
	if err := os.WriteFile(logPath, []byte("initial-line\n"), 0o600); err != nil {
		t.Fatalf("write initial log: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	lines := make(chan string, 16)
	tailer := singlog.NewFileTailer(logPath, 10*time.Millisecond)
	errCh := make(chan error, 1)
	go func() {
		errCh <- tailer.Run(ctx, func(line string) {
			lines <- line
		})
	}()

	// Wait briefly for tailer to seek to EOF of initial file
	time.Sleep(40 * time.Millisecond)

	// 1. Append new line
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open for append: %v", err)
	}
	_, _ = f.WriteString("after-start-1\n")
	_ = f.Close()

	waitLine := func(want string) {
		t.Helper()
		select {
		case got := <-lines:
			if got != want {
				t.Fatalf("want line %q, got %q", want, got)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for line %q", want)
		}
	}
	waitLine("after-start-1")

	// 2. Simulate copytruncate (file truncated to smaller size)
	if err := os.WriteFile(logPath, []byte("trunc-1\n"), 0o600); err != nil {
		t.Fatalf("truncate log: %v", err)
	}
	waitLine("trunc-1")

	// 3. Simulate logrotate rename + recreate new file (new file identity)
	rotatedPath := filepath.Join(dir, "access.log.1")
	if err := os.Rename(logPath, rotatedPath); err != nil {
		t.Fatalf("rename for rotate: %v", err)
	}
	if err := os.WriteFile(logPath, []byte("rotated-new-1\n"), 0o600); err != nil {
		t.Fatalf("create rotated log: %v", err)
	}
	waitLine("rotated-new-1")

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("tailer returned error: %v", err)
	}
}
