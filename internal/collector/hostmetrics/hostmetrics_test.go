package hostmetrics_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"proxy-guard/internal/collector/hostmetrics"
	"proxy-guard/internal/config"
	"proxy-guard/internal/identity"
	"proxy-guard/internal/store"
)

func TestNICTrackerBillingModesCycleAndRetention(t *testing.T) {
	loc, _ := time.LoadLocation("Asia/Shanghai")

	// 1. NIC tracker deltas & reboot/wraparound reset (no negative deltas)
	tr := hostmetrics.NewNICTracker()
	rx, tx := tr.RecordSample(hostmetrics.NICCounter{RX: 1000, TX: 2000})
	if rx != 0 || tx != 0 {
		t.Fatalf("first sample should baseline to 0/0, got %d/%d", rx, tx)
	}
	rx, tx = tr.RecordSample(hostmetrics.NICCounter{RX: 4000, TX: 7000})
	if rx != 3000 || tx != 5000 {
		t.Fatalf("expected 3000/5000, got %d/%d", rx, tx)
	}
	// Reboot drops counters below previous baseline -> safe reset to 0/0, next delta works cleanly
	rx, tx = tr.RecordSample(hostmetrics.NICCounter{RX: 200, TX: 300})
	if rx != 0 || tx != 0 {
		t.Fatalf("reboot counter drop must not produce negative delta, got %d/%d", rx, tx)
	}
	rx, tx = tr.RecordSample(hostmetrics.NICCounter{RX: 500, TX: 900})
	if rx != 300 || tx != 600 {
		t.Fatalf("expected post-reboot delta 300/600, got %d/%d", rx, tx)
	}

	// 2. Three billing modes
	if got := hostmetrics.BilledBytes(300, 700, config.BillingModeInPlusOut); got != 1000 {
		t.Fatalf("in_plus_out: want 1000, got %d", got)
	}
	if got := hostmetrics.BilledBytes(300, 700, config.BillingModeMax); got != 700 {
		t.Fatalf("max(in,out): want 700, got %d", got)
	}
	if got := hostmetrics.BilledBytes(300, 700, config.BillingModeOutOnly); got != 700 {
		t.Fatalf("out_only: want 700, got %d", got)
	}

	// 3. Billing reset day rollover in Asia/Shanghai
	// reset_day=15: on Nov 10 -> cycle started Oct 15, next reset Nov 15 00:00
	cycle, start, next := hostmetrics.BillingCycleBounds(time.Date(2026, 11, 10, 12, 0, 0, 0, loc), 15, loc)
	if cycle != "2026-10" || start.Month() != 10 || start.Day() != 15 || next.Month() != 11 || next.Day() != 15 {
		t.Fatalf("unexpected pre-reset cycle: cycle=%s start=%s next=%s", cycle, start, next)
	}
	// on Nov 15 00:01 -> cycle started Nov 15, next reset Dec 15 00:00
	cycle2, start2, next2 := hostmetrics.BillingCycleBounds(time.Date(2026, 11, 15, 0, 1, 0, 0, loc), 15, loc)
	if cycle2 != "2026-11" || start2.Month() != 11 || start2.Day() != 15 || next2.Month() != 12 || next2.Day() != 15 {
		t.Fatalf("unexpected post-reset cycle: cycle=%s start=%s next=%s", cycle2, start2, next2)
	}

	// 4. SQLite rollup + retention cleanup boundaries (bans preserved permanently!)
	st, err := store.Open(filepath.Join(t.TempDir(), "pg.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	now := time.Date(2026, 11, 27, 16, 0, 0, 0, loc)
	attr := identity.Attribution{Source: "中转A", InboundTag: "vless-in", Protocol: "vless", User: "u1"}
	_ = st.FlushTrafficHourly(ctx, map[store.TrafficBucketKey]store.TrafficDelta{
		{Hour: "2026-08-01T10", Attribution: attr}: {Up: 100, Down: 200}, // > 90d old -> cleaned
		{Hour: "2026-11-20T10", Attribution: attr}: {Up: 500, Down: 600}, // recent -> kept
	})
	_ = st.RollupTrafficMonthly(ctx, "2026-11", "2026-11-01T00", "2026-12-01T00")
	_ = st.RecordNICUsage(ctx, "2024-01-01T00:00", "eth0", 10, 20) // > 24m old -> cleaned
	_ = st.RecordNICUsage(ctx, "2026-11-27T15:00", "eth0", 300, 700)
	_ = st.InsertAlert(ctx, store.AlertRecord{TS: now.AddDate(0, 0, -20), Rule: "old", ContextJSON: "{}", SnapshotJSON: "{}"})
	_ = st.InsertAlert(ctx, store.AlertRecord{TS: now.AddDate(0, 0, -2), Rule: "new", ContextJSON: "{}", SnapshotJSON: "{}"})
	_ = st.InsertAudit(ctx, store.AuditRecord{TS: now.AddDate(0, 0, -200), Actor: "admin", Action: "old", ParamsJSON: "{}", Result: "ok"})
	_ = st.InsertAudit(ctx, store.AuditRecord{TS: now.AddDate(0, 0, -10), Actor: "admin", Action: "new", ParamsJSON: "{}", Result: "ok"})
	_, _ = st.InsertBan(ctx, store.BanRecord{Kind: store.BanKindUser, Target: "u1", CreatedAt: now.AddDate(-3, 0, 0), State: store.BanStateActive, Actor: "admin"})

	if err := st.CleanupRetention(ctx, now, loc); err != nil {
		t.Fatalf("CleanupRetention failed: %v", err)
	}

	hourly, _ := st.QueryTrafficHourly(ctx)
	if len(hourly) != 1 || hourly[0].Key.Hour != "2026-11-20T10" {
		t.Fatalf("expected only recent hourly row kept, got %+v", hourly)
	}
	monthly, _ := st.QueryTrafficMonthly(ctx, "2026-11")
	if len(monthly) != 1 || monthly[0].Delta.Up != 500 || monthly[0].Delta.Down != 600 {
		t.Fatalf("expected rolled up monthly row 500/600, got %+v", monthly)
	}
	nicRX, nicTX, _ := st.QueryNICUsageSince(ctx, "eth0", "2020-01-01T00:00")
	if nicRX != 300 || nicTX != 700 {
		t.Fatalf("expected old NIC usage cleaned and recent 300/700 kept, got %d/%d", nicRX, nicTX)
	}
	alerts, _ := st.QueryAlerts(ctx, 20)
	if len(alerts) != 1 || alerts[0].Rule != "new" {
		t.Fatalf("expected only recent alert kept, got %+v", alerts)
	}
	audits, _ := st.QueryAudits(ctx, 20)
	if len(audits) != 1 || audits[0].Action != "new" {
		t.Fatalf("expected only recent audit kept, got %+v", audits)
	}
	bans, _ := st.ListActiveBans(ctx, "")
	if len(bans) != 1 {
		t.Fatalf("bans must be retained permanently, got %d", len(bans))
	}
}
