package store_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"proxy-guard/internal/identity"
	"proxy-guard/internal/store"
)

func TestStoreFilteredRangeQueries(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "pg.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	// Seed traffic_hourly across hours, users, protocols, sources.
	err = st.FlushTrafficHourly(ctx, map[store.TrafficBucketKey]store.TrafficDelta{
		{Hour: "2026-12-03T09", Attribution: identity.Attribution{Source: "中转A", InboundTag: "vless-in", Protocol: "vless", User: "u1"}}:   {Up: 100, Down: 900},
		{Hour: "2026-12-03T10", Attribution: identity.Attribution{Source: "中转A", InboundTag: "vless-in", Protocol: "vless", User: "u1"}}:   {Up: 500, Down: 5000},
		{Hour: "2026-12-03T10", Attribution: identity.Attribution{Source: "中转A", InboundTag: "hy2-in", Protocol: "hysteria2", User: "u1"}}: {Up: 200, Down: 1800},
		{Hour: "2026-12-03T10", Attribution: identity.Attribution{Source: "中转B", InboundTag: "hy2-in", Protocol: "hysteria2", User: "u2"}}: {Up: 50, Down: 150},
		{Hour: "2026-12-03T11", Attribution: identity.Attribution{Source: "中转A", InboundTag: "vless-in", Protocol: "vless", User: "u1"}}:   {Up: 10, Down: 20},
	})
	if err != nil {
		t.Fatalf("flush hourly: %v", err)
	}

	rows, err := st.QueryTrafficHourlyRange(ctx, store.TrafficHourlyFilter{
		FromHour: "2026-12-03T10",
		ToHour:   "2026-12-03T10",
		User:     "u1",
		Protocol: "vless",
	})
	if err != nil {
		t.Fatalf("QueryTrafficHourlyRange: %v", err)
	}
	if len(rows) != 1 || rows[0].Delta.Down != 5000 || rows[0].Key.User != "u1" {
		t.Fatalf("unexpected hourly slice: %+v", rows)
	}

	// Seed nic_usage minutes.
	_ = st.RecordNICUsage(ctx, "2026-12-03T10:30", "eth0", 1000, 2000)
	_ = st.RecordNICUsage(ctx, "2026-12-03T10:31", "eth0", 90000, 80000)
	_ = st.RecordNICUsage(ctx, "2026-12-03T10:32", "eth0", 5000, 4000)
	_ = st.RecordNICUsage(ctx, "2026-12-03T10:31", "eth1", 999999, 999999)

	nicRows, err := st.QueryNICUsageRange(ctx, "eth0", "2026-12-03T10:30", "2026-12-03T10:31", 10)
	if err != nil {
		t.Fatalf("QueryNICUsageRange: %v", err)
	}
	if len(nicRows) != 2 || nicRows[1].Minute != "2026-12-03T10:31" || nicRows[1].RX != 90000 {
		t.Fatalf("unexpected nic rows: %+v", nicRows)
	}

	// Seed alerts, bans, audit.
	t0 := time.Date(2026, 12, 3, 2, 0, 0, 0, time.UTC)
	t1 := t0.Add(30 * time.Minute)
	t2 := t0.Add(60 * time.Minute)
	_ = st.InsertAlert(ctx, store.AlertRecord{TS: t0, Rule: "traffic_15m", ContextJSON: `{"user":"u1","source":"中转A"}`, SnapshotJSON: `{"bytes":20000}`})
	_ = st.InsertAlert(ctx, store.AlertRecord{TS: t1, Rule: "port25", ContextJSON: `{"user":"u10","source":"中转A"}`, SnapshotJSON: `{"count":6}`})
	_ = st.InsertAlert(ctx, store.AlertRecord{TS: t2, Rule: "traffic_15m", ContextJSON: `{"user":"u1","source":"中转A"}`, SnapshotJSON: `{"bytes":50000}`})

	fromA := t0.Add(10 * time.Minute)
	toA := t2.Add(5 * time.Minute)
	alerts, err := st.QueryAlertsRange(ctx, store.AlertFilter{From: &fromA, To: &toA, Rule: "traffic_15m", User: "u1", Limit: 10})
	if err != nil {
		t.Fatalf("QueryAlertsRange: %v", err)
	}
	if len(alerts) != 1 || !alerts[0].TS.Equal(t2) {
		t.Fatalf("expected exact match for u1 (not u10) in window, got: %+v", alerts)
	}

	_, _ = st.InsertBan(ctx, store.BanRecord{Kind: store.BanKindUser, Target: "u1", Reason: "spike", CreatedAt: t1, State: store.BanStateActive, Actor: "admin:1"})
	_, _ = st.InsertBan(ctx, store.BanRecord{Kind: store.BanKindUser, Target: "u2", Reason: "old", CreatedAt: t0, State: store.BanStateRevoked, Actor: "admin:1"})
	bans, err := st.QueryBansRange(ctx, store.BanFilter{State: store.BanStateRevoked, Target: "u2", Limit: 10})
	if err != nil {
		t.Fatalf("QueryBansRange: %v", err)
	}
	if len(bans) != 1 || bans[0].Target != "u2" {
		t.Fatalf("unexpected bans: %+v", bans)
	}
	bansInWin, err := st.QueryBansRange(ctx, store.BanFilter{From: &fromA, To: &toA, Limit: 10})
	if err != nil || len(bansInWin) != 1 || bansInWin[0].Target != "u1" {
		t.Fatalf("expected only u1 ban in time window, got err=%v bans=%+v", err, bansInWin)
	}

	_ = st.InsertAudit(ctx, store.AuditRecord{TS: t0, Actor: "admin:1", Action: "backup", ParamsJSON: `{}`, Result: "ok"})
	_ = st.InsertAudit(ctx, store.AuditRecord{TS: t2, Actor: "llm-proposal", Action: "ban_user", ParamsJSON: `{"target":"u1"}`, Result: "ok"})
	audits, err := st.QueryAuditsRange(ctx, store.AuditFilter{From: &fromA, Action: "ban_user", Limit: 10})
	if err != nil {
		t.Fatalf("QueryAuditsRange: %v", err)
	}
	if len(audits) != 1 || audits[0].Actor != "llm-proposal" {
		t.Fatalf("unexpected audits: %+v", audits)
	}
}
