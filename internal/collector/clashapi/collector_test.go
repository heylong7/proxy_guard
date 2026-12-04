package clashapi_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"proxy-guard/internal/collector/clashapi"
	"proxy-guard/internal/config"
	"proxy-guard/internal/identity"
)

func TestQueryLiveConnectionsAndPendingBucketsSnapshot(t *testing.T) {
	payload := `{
		"uploadTotal": 1000,
		"downloadTotal": 9000,
		"connections": [
			{
				"id": "c1",
				"upload": 100,
				"download": 5000,
				"start": "2026-12-03T10:30:00Z",
				"chains": ["direct", "sel-u1"],
				"rule": "AuthUser",
				"metadata": {
					"network": "tcp",
					"type": "vless/vless-in",
					"sourceIP": "10.0.0.1",
					"host": "rr1---sn-abc.googlevideo.com",
					"destinationIP": "142.250.1.1",
					"destinationPort": "443"
				}
			},
			{
				"id": "c2",
				"upload": 200,
				"download": 800,
				"chains": ["direct", "sel-u1"],
				"metadata": {
					"network": "udp",
					"type": "hysteria2/hy2-in",
					"sourceIP": "10.0.0.1",
					"host": "",
					"destinationIP": "149.154.167.50",
					"destinationPort": "443"
				}
			},
			{
				"id": "c3",
				"upload": 300,
				"download": 2000,
				"chains": ["direct", "sel-u2"],
				"metadata": {
					"network": "tcp",
					"type": "vless/vless-in",
					"sourceIP": "198.51.100.2",
					"host": "cdn.example.com",
					"destinationIP": "93.184.216.34",
					"destinationPort": "443"
				}
			}
		]
	}`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(payload))
	}))
	defer srv.Close()

	resolver := identity.NewRelayResolver([]config.RelayConfig{
		{Name: "中转A", IPs: []string{"10.0.0.1"}},
	})
	cli := clashapi.NewClient(strings.TrimPrefix(srv.URL, "http://"), "", nil)
	col := clashapi.NewCollector(cli, resolver, time.UTC, nil, nil)

	conns, total, err := col.QueryLiveConnections(context.Background(), clashapi.LiveConnectionFilter{
		User:  "u1",
		Limit: 10,
	})
	if err != nil {
		t.Fatalf("QueryLiveConnections: %v", err)
	}
	if total != 2 || len(conns) != 2 {
		t.Fatalf("expected 2 connections for u1, got total=%d len=%d", total, len(conns))
	}
	// Must be sorted descending by Upload+Download.
	if conns[0].ID != "c1" || conns[0].Host != "rr1---sn-abc.googlevideo.com" || conns[0].DestinationPort != "443" || conns[0].Network != "tcp" {
		t.Fatalf("unexpected top connection: %+v", conns[0])
	}
	if conns[0].Attribution.Source != "中转A" || conns[0].Attribution.Protocol != "vless" {
		t.Fatalf("unexpected attribution: %+v", conns[0].Attribution)
	}
	if conns[1].ID != "c2" || conns[1].DestinationIP != "149.154.167.50" || conns[1].Network != "udp" {
		t.Fatalf("unexpected second connection: %+v", conns[1])
	}

	// Domain filter should match either host or destinationIP.
	filtered, fTotal, err := col.QueryLiveConnections(context.Background(), clashapi.LiveConnectionFilter{
		Domain: "googlevideo",
	})
	if err != nil || fTotal != 1 || len(filtered) != 1 || filtered[0].ID != "c1" {
		t.Fatalf("unexpected domain filter result: total=%d len=%d err=%v", fTotal, len(filtered), err)
	}

	// Verify PollSummary.NewConnCount: 0 on baseline, 0 when only existing connections remain, >0 when a brand-new ID appears.
	var summaries []clashapi.PollSummary
	col.SetOnPollSummary(func(_ time.Time, s clashapi.PollSummary) {
		summaries = append(summaries, s)
	})

	// Verify SnapshotPendingBuckets is non-destructive.
	t0 := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	_ = col.Poll(context.Background(), t0) // baseline
	payload = strings.Replace(payload, `"download": 5000`, `"download": 7500`, 1)
	payload = strings.Replace(payload, `"downloadTotal": 9000`, `"downloadTotal": 11500`, 1)
	_ = col.Poll(context.Background(), t0.Add(2*time.Second)) // same connections -> NewConnCount must be 0
	payload = strings.Replace(payload, `"id": "c3"`, `"id": "c4"`, 1)
	_ = col.Poll(context.Background(), t0.Add(4*time.Second)) // c4 is brand new -> NewConnCount must be 1

	if len(summaries) != 3 || summaries[0].NewConnCount != 0 || summaries[1].NewConnCount != 0 || summaries[2].NewConnCount != 1 {
		t.Fatalf("unexpected NewConnCount progression: %+v", summaries)
	}

	snap := col.SnapshotPendingBuckets()
	if len(snap) == 0 {
		t.Fatalf("expected non-empty pending buckets snapshot")
	}
	// Draining afterward must still return the exact same pending delta.
	drained := col.DrainBuckets()
	if len(drained) != len(snap) {
		t.Fatalf("SnapshotPendingBuckets must not drain buckets: snap=%d drained=%d", len(snap), len(drained))
	}
}
