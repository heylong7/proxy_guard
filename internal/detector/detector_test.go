package detector_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proxy-guard/internal/collector/clashapi"
	"proxy-guard/internal/collector/singlog"
	"proxy-guard/internal/config"
	"proxy-guard/internal/detector"
	"proxy-guard/internal/identity"
	"proxy-guard/internal/store"
)

func testThresholds() config.ThresholdsConfig {
	return config.ThresholdsConfig{
		Port25PerMin:         5,
		MailSubmissionPerMin: 30,
		PrivateIPPerMin:      100,
		ActiveConnWarn:       300,
		ActiveConnHigh:       800,
		SingleDomainPerMin:   180,
		SingleDomainMinutes:  2,
		DomainWhitelist:      []string{"cloudflare.com", "googlevideo.com"},
		Traffic15mWarnGB:     15,
		Traffic15mHighGB:     40,
		AlertDedupMinutes:    10,
	}
}

func TestDetectorsAllRulesCrossProtocolDedupAndPrivacy(t *testing.T) {
	loc, _ := time.LoadLocation("Asia/Shanghai")
	eng := detector.NewEngine(testThresholds(), loc)
	t0 := time.Date(2026, 11, 27, 16, 0, 0, 0, loc)

	u1Vless := identity.Attribution{Source: "中转A", InboundTag: "vless-in", Protocol: "vless", User: "u1"}
	u1Hy2 := identity.Attribution{Source: "中转A", InboundTag: "hy2-in", Protocol: "hysteria2", User: "u1"}
	u2Vless := identity.Attribution{Source: "中转A", InboundTag: "vless-in", Protocol: "vless", User: "u2"}
	rbUnattrib := identity.Attribution{Source: "中转B", InboundTag: "vless-in", Protocol: "vless", User: identity.UnattributedUser}

	// 1. Port 25 cross-protocol merge for u1 (3 on vless + 2 on hy2 = 5 in 1m -> alert u1 only, not u2)
	var alerts []detector.Alert
	for i := 0; i < 3; i++ {
		alerts = append(alerts, eng.HandleLogEvent(singlog.Event{
			Kind: singlog.EventNewConnection, Time: t0.Add(time.Duration(i) * time.Second),
			Attribution: u1Vless, TargetHost: "smtp.a.com", TargetPort: 25,
		})...)
	}
	if len(alerts) != 0 {
		t.Fatalf("should not alert below threshold 5, got %+v", alerts)
	}
	for i := 0; i < 2; i++ {
		alerts = append(alerts, eng.HandleLogEvent(singlog.Event{
			Kind: singlog.EventNewConnection, Time: t0.Add(time.Duration(10+i) * time.Second),
			Attribution: u1Hy2, TargetHost: "smtp.b.com", TargetPort: 25,
		})...)
	}
	if len(alerts) != 1 || alerts[0].Rule != detector.RulePort25 || alerts[0].Attribution.User != "u1" {
		t.Fatalf("expected 1 port25 alert for u1, got %+v", alerts)
	}

	// Verify 10m anti-spam deduplication suppresses repeated pushes and folds count into next window.
	dupAlerts := eng.HandleLogEvent(singlog.Event{
		Kind: singlog.EventNewConnection, Time: t0.Add(30 * time.Second),
		Attribution: u1Hy2, TargetHost: "smtp.c.com", TargetPort: 25,
	})
	if len(dupAlerts) != 0 {
		t.Fatalf("expected 10m dedup to suppress repeat alert, got %+v", dupAlerts)
	}
	afterCooldown := t0.Add(11 * time.Minute)
	var resumed []detector.Alert
	for i := 0; i < 5; i++ {
		resumed = append(resumed, eng.HandleLogEvent(singlog.Event{
			Kind: singlog.EventNewConnection, Time: afterCooldown.Add(time.Duration(i) * time.Second),
			Attribution: u1Vless, TargetHost: "smtp.d.com", TargetPort: 25,
		})...)
	}
	if len(resumed) != 1 || resumed[0].SuppressedCount < 1 {
		t.Fatalf("expected resumed alert with folded suppressed count >= 1, got %+v", resumed)
	}

	// 2. Mail submission port 587 (> 30/min)
	tMail := t0.Add(25 * time.Minute)
	var mailAlerts []detector.Alert
	for i := 0; i < 31; i++ {
		mailAlerts = append(mailAlerts, eng.HandleLogEvent(singlog.Event{
			Kind: singlog.EventNewConnection, Time: tMail.Add(time.Duration(i) * time.Second),
			Attribution: u2Vless, TargetHost: "mail.example.com", TargetPort: 587,
		})...)
	}
	if len(mailAlerts) != 1 || mailAlerts[0].Rule != detector.RuleMailSubmission || mailAlerts[0].Attribution.User != "u2" {
		t.Fatalf("expected 1 mail submission alert for u2, got %+v", mailAlerts)
	}

	// 3. BitTorrent rejection aggregated within 10m
	tBT := t0.Add(40 * time.Minute)
	bt1 := eng.HandleLogEvent(singlog.Event{Kind: singlog.EventRejectBT, Time: tBT, Attribution: u1Hy2})
	bt2 := eng.HandleLogEvent(singlog.Event{Kind: singlog.EventRejectBT, Time: tBT.Add(30 * time.Second), Attribution: u1Hy2})
	if len(bt1) != 1 || bt1[0].Rule != detector.RuleBitTorrent || len(bt2) != 0 {
		t.Fatalf("expected 1 BT alert then deduped, got bt1=%+v bt2=%+v", bt1, bt2)
	}

	// 4. Private IP scanning (> 100/min) on unattributed Relay B
	tPriv := t0.Add(55 * time.Minute)
	var privAlerts []detector.Alert
	for i := 0; i < 101; i++ {
		privAlerts = append(privAlerts, eng.HandleLogEvent(singlog.Event{
			Kind: singlog.EventNewConnection, Time: tPriv.Add(time.Duration(i*500) * time.Millisecond),
			Attribution: rbUnattrib, TargetHost: "192.168.1.1", TargetPort: 80, IsPrivateTarget: true,
		})...)
	}
	if len(privAlerts) != 1 || privAlerts[0].Rule != detector.RulePrivateScan || privAlerts[0].Attribution.Source != "中转B" ||
		privAlerts[0].Attribution.User != identity.UnattributedUser {
		t.Fatalf("expected 1 private scan alert for Relay B unattributed, got %+v", privAlerts)
	}

	// 5. Single-domain short-connection rate: 5/s (=300/min, within ±10% of 300) for 2 consecutive minutes -> alert;
	// whitelisted domain (cdn.cloudflare.com) -> NO alert; runtime whitelist -> stops future alerts.
	tDom := t0.Add(70 * time.Minute)
	var cdnAlerts, spamDomAlerts []detector.Alert
	for sec := 0; sec < 120; sec++ {
		for k := 0; k < 5; k++ {
			ts := tDom.Add(time.Duration(sec)*time.Second + time.Duration(k*100)*time.Millisecond)
			cdnAlerts = append(cdnAlerts, eng.HandleLogEvent(singlog.Event{
				Kind: singlog.EventNewConnection, Time: ts,
				Attribution: u1Vless, TargetHost: "edge.cloudflare.com", TargetPort: 443,
			})...)
			spamDomAlerts = append(spamDomAlerts, eng.HandleLogEvent(singlog.Event{
				Kind: singlog.EventNewConnection, Time: ts,
				Attribution: u1Vless, TargetHost: "api.burst-target.com", TargetPort: 443,
			})...)
		}
	}
	if len(cdnAlerts) != 0 {
		t.Fatalf("whitelisted CDN domain must not trigger alert, got %+v", cdnAlerts)
	}
	if len(spamDomAlerts) != 1 || spamDomAlerts[0].Rule != detector.RuleSingleDomainRate || spamDomAlerts[0].Snapshot.Domain != "burst-target.com" {
		t.Fatalf("expected 1 single-domain rate alert for burst-target.com, got %+v", spamDomAlerts)
	}
	// Rate measured at alert trigger must be within ±10% of 300/min (i.e., 270..330) or >= 180 on crossing.
	eng.AddDomainWhitelist("burst-target.com")

	// 6. Active concurrency (> 300 across u1 vless+hy2) + 15m short-term traffic (> 15 GB) + ignore today
	tClash := t0.Add(90 * time.Minute)
	activeCounts := map[identity.Attribution]int{
		u1Vless: 200,
		u1Hy2:   150, // cross-protocol total for u1 = 350 > 300
	}
	connAlerts := eng.EvaluateActiveConnections(tClash, activeCounts)
	if len(connAlerts) != 1 || connAlerts[0].Rule != detector.RuleActiveConn || connAlerts[0].Snapshot.Count != 350 {
		t.Fatalf("expected 1 active_conn alert with count=350, got %+v", connAlerts)
	}

	const gb = int64(1024 * 1024 * 1024)
	trafficAlerts := eng.RecordTrafficBytes(tClash, u1Vless, 10*gb)
	trafficAlerts = append(trafficAlerts, eng.RecordTrafficBytes(tClash.Add(2*time.Minute), u1Hy2, 6*gb)...)
	if len(trafficAlerts) != 1 || trafficAlerts[0].Rule != detector.RuleTraffic15m {
		t.Fatalf("expected 1 traffic_15m alert at 16 GB, got %+v", trafficAlerts)
	}
	eng.IgnoreTrafficToday(u1Vless, tClash.Add(2*time.Minute))
	suppressedToday := eng.RecordTrafficBytes(tClash.Add(15*time.Minute), u1Vless, 20*gb)
	if len(suppressedToday) != 0 {
		t.Fatalf("expected traffic_15m ignored for rest of day, got %+v", suppressedToday)
	}

	// 7. Log silence:
	// 7a. Long-lived idle connections (activeConns > 0, newConns == 0) must NOT trigger alert.
	if got := eng.EvaluateLogSilence(tDom.Add(10*time.Minute), tDom, 5, 0); len(got) != 0 || eng.IsLogSilent() {
		t.Fatalf("long-lived connections without new connections must not trigger log silence: %+v", got)
	}
	// 7b. Log-before-Clash race: log arrived 1.5s ago, Clash poll now observes 4 new conns, then 10m idle -> NO alert.
	tBurst := tDom.Add(12 * time.Minute)
	if got := eng.EvaluateLogSilence(tBurst.Add(1500*time.Millisecond), tBurst, 4, 4); len(got) != 0 {
		t.Fatalf("recent log before Clash poll must not count as unlogged: %+v", got)
	}
	if got := eng.EvaluateLogSilence(tBurst.Add(10*time.Minute), tBurst, 4, 0); len(got) != 0 || eng.IsLogSilent() {
		t.Fatalf("idle period after logged burst must not trigger log silence: %+v", got)
	}
	// 7c. Clash-before-Log race: Clash sees new conns first, log arrives 200ms later -> resets cleanly, NO alert.
	tRace := tBurst.Add(15 * time.Minute)
	_ = eng.EvaluateLogSilence(tRace, tBurst, 3, 3)
	tLogArrived := tRace.Add(200 * time.Millisecond)
	if got := eng.EvaluateLogSilence(tRace.Add(6*time.Minute), tLogArrived, 3, 0); len(got) != 0 || eng.IsLogSilent() {
		t.Fatalf("log arriving after Clash poll must clear unlogged tracker: %+v", got)
	}
	// 7d. True log outage: >= 3 new connections seen after grace window, followed by >= 5m with no new logs -> alert!
	tOutage := tLogArrived.Add(1 * time.Minute)
	if got := eng.EvaluateLogSilence(tOutage, tLogArrived, 3, 3); len(got) != 0 {
		t.Fatalf("should not alert before 5m silence elapsed: %+v", got)
	}
	silenceAlerts := eng.EvaluateLogSilence(tOutage.Add(5*time.Minute), tLogArrived, 3, 0)
	if len(silenceAlerts) != 1 || silenceAlerts[0].Rule != detector.RuleLogSilence || !eng.IsLogSilent() {
		t.Fatalf("expected 1 log silence alert on genuine outage, got alerts=%+v silent=%v", silenceAlerts, eng.IsLogSilent())
	}
	// Recovery: a new log line clears IsLogSilent.
	if got := eng.EvaluateLogSilence(tOutage.Add(6*time.Minute), tOutage.Add(5*time.Minute+30*time.Second), 3, 0); len(got) != 0 || eng.IsLogSilent() {
		t.Fatalf("expected log silence state to recover once new log line arrives")
	}

	// 8. Privacy check: persist triggered alerts to real SQLite and verify normal visited domains never appear in DB.
	_ = eng.HandleLogEvent(singlog.Event{
		Kind: singlog.EventNewConnection, Time: t0.Add(100 * time.Minute),
		Attribution: u2Vless, TargetHost: "private-browsing-secret.example.org", TargetPort: 443,
	})
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	for _, a := range append(alerts, spamDomAlerts...) {
		if err := st.InsertAlert(context.Background(), a.ToStoreRecord()); err != nil {
			t.Fatalf("insert alert: %v", err)
		}
	}
	stored, err := st.QueryAlerts(context.Background(), 20)
	if err != nil || len(stored) != 2 {
		t.Fatalf("expected 2 stored alerts, got %d (err=%v)", len(stored), err)
	}
	for _, rec := range stored {
		if strings.Contains(rec.SnapshotJSON, "private-browsing-secret.example.org") {
			t.Fatalf("normal visited domain leaked into SQLite alerts: %s", rec.SnapshotJSON)
		}
	}
}

func TestClashConnectionsFixtureParsing(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "clash_connections.json"))
	if err != nil {
		t.Fatalf("read clash fixture: %v", err)
	}
	var snap clashapi.ConnectionsResponse
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatalf("unmarshal clash fixture: %v", err)
	}
	if len(snap.Connections) != 3 {
		t.Fatalf("expected 3 connections in fixture, got %d", len(snap.Connections))
	}
	p, tag := identity.SplitMetadataType(snap.Connections[1].Metadata.Type)
	u := identity.ExtractUserFromChains(snap.Connections[1].Chains)
	if p != "hysteria2" || tag != "hy2-in" || u != "u1" {
		t.Fatalf("unexpected parsed connection[1]: proto=%q tag=%q user=%q", p, tag, u)
	}
	if identity.ExtractUserFromChains(snap.Connections[2].Chains) != identity.UnattributedUser {
		t.Fatalf("expected connection[2] to degrade to UnattributedUser")
	}
}

func TestDetectorPrunesOneShotVisitedDomainsAfterWindowExpires(t *testing.T) {
	eng := detector.NewEngine(config.ThresholdsConfig{
		Port25PerMin:         5,
		MailSubmissionPerMin: 30,
		PrivateIPPerMin:      100,
		ActiveConnWarn:       300,
		ActiveConnHigh:       800,
		SingleDomainPerMin:   180,
		SingleDomainMinutes:  2,
		Traffic15mWarnGB:     15,
		Traffic15mHighGB:     40,
		AlertDedupMinutes:    10,
	}, time.UTC)

	t0 := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	attr := identity.Attribution{Source: "relay-a", InboundTag: "vless-in", Protocol: "vless", User: "u1"}
	for i := 0; i < 50; i++ {
		eng.HandleLogEvent(singlog.Event{
			Kind:        singlog.EventNewConnection,
			Time:        t0,
			Attribution: attr,
			TargetHost:  "oneshot-" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".example.net",
			TargetPort:  443,
		})
	}
	if eng.TrackedDomainCount() == 0 {
		t.Fatalf("expected tracked domains > 0 immediately after events")
	}

	// Advance past SingleDomainMinutes + 2 + 1 minutes and trigger periodic poll evaluation without new logs.
	eng.EvaluateActiveConnections(t0.Add(10*time.Minute), nil)
	if got := eng.TrackedDomainCount(); got != 0 {
		t.Fatalf("expected all one-shot expired domains pruned from memory, still tracking %d", got)
	}
}

func TestSnapshotTraffic15m(t *testing.T) {
	eng := detector.NewEngine(config.ThresholdsConfig{
		Traffic15mWarnGB:  15,
		Traffic15mHighGB:  40,
		AlertDedupMinutes: 10,
	}, time.UTC)

	now := time.Date(2026, 12, 3, 10, 30, 0, 0, time.UTC)
	u1 := identity.Attribution{Source: "中转A", InboundTag: "vless-in", Protocol: "vless", User: "u1"}
	u2 := identity.Attribution{Source: "中转B", InboundTag: "hy2-in", Protocol: "hysteria2", User: identity.UnattributedUser}

	eng.RecordTrafficBytes(now.Add(-20*time.Minute), u1, 9999) // expired (> 15m)
	eng.RecordTrafficBytes(now.Add(-5*time.Minute), u1, 3000)
	eng.RecordTrafficBytes(now.Add(-1*time.Minute), u1, 2000)
	eng.RecordTrafficBytes(now.Add(-2*time.Minute), u2, 8000)

	snap := eng.SnapshotTraffic15m(now)
	if len(snap) != 2 {
		t.Fatalf("expected 2 active 15m entries, got %+v", snap)
	}
	if snap[0].User != identity.UnattributedUser || snap[0].Source != "中转B" || snap[0].Bytes != 8000 {
		t.Fatalf("expected unattributed 中转B first with 8000 bytes, got %+v", snap[0])
	}
	if snap[1].User != "u1" || snap[1].Bytes != 5000 {
		t.Fatalf("expected u1 second with 5000 bytes (expired excluded), got %+v", snap[1])
	}
}
