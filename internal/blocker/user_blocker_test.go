package blocker_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"proxy-guard/internal/blocker"
	"proxy-guard/internal/collector/clashapi"
	"proxy-guard/internal/config"
	"proxy-guard/internal/store"
)

type fakeClashControlServer struct {
	mu          sync.Mutex
	selectors   map[string]string
	connections []clashapi.Connection
	deletedIDs  []string
	server      *httptest.Server
}

func newFakeClashControlServer() *fakeClashControlServer {
	s := &fakeClashControlServer{
		selectors: map[string]string{
			"sel-u1": "direct",
			"sel-u2": "direct",
		},
		connections: []clashapi.Connection{
			{ID: "u1-vless", Upload: 1000, Download: 2000, Chains: []string{"direct", "sel-u1"}},
			{ID: "u1-hy2", Upload: 500, Download: 800, Chains: []string{"direct", "sel-u1"}},
			{ID: "u2-long", Upload: 9000, Download: 18000, Chains: []string{"direct", "sel-u2"}},
		},
	}
	s.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			_ = json.NewEncoder(w).Encode(clashapi.ConnectionsResponse{Connections: s.connections})

		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/connections/"):
			id := strings.TrimPrefix(r.URL.Path, "/connections/")
			s.deletedIDs = append(s.deletedIDs, id)
			s.connections = slices.DeleteFunc(s.connections, func(c clashapi.Connection) bool { return c.ID == id })
			w.WriteHeader(http.StatusNoContent)

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/proxies/"):
			tag := strings.TrimPrefix(r.URL.Path, "/proxies/")
			now, ok := s.selectors[tag]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"name": tag, "now": now})

		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/proxies/"):
			tag := strings.TrimPrefix(r.URL.Path, "/proxies/")
			var body struct {
				Name string `json:"name"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			s.selectors[tag] = body.Name
			w.WriteHeader(http.StatusNoContent)

		default:
			http.NotFound(w, r)
		}
	}))
	return s
}

func (s *fakeClashControlServer) addr() string {
	return strings.TrimPrefix(s.server.URL, "http://")
}

func (s *fakeClashControlServer) close() { s.server.Close() }

func TestUserBanZeroSideEffectsReconcileAndExpiry(t *testing.T) {
	srv := newFakeClashControlServer()
	defer srv.close()

	st, err := store.Open(filepath.Join(t.TempDir(), "pg.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	client := clashapi.NewClient(srv.addr(), "", nil)
	users := []config.UserConfig{{Name: "u1"}, {Name: "u2"}}
	ub := blocker.NewUserBlocker(st, client, users)

	now := time.Date(2026, 11, 27, 16, 30, 0, 0, time.UTC)
	exp := now.Add(1 * time.Hour)

	// 1. Ban u1 for 1h -> selector switches to pg-deny, only u1 connections deleted, u2 untouched
	if _, err := ub.BanUser(context.Background(), "u1", "port25 abuse", "admin:10001", &exp, now); err != nil {
		t.Fatalf("BanUser failed: %v", err)
	}

	srv.mu.Lock()
	if srv.selectors["sel-u1"] != "pg-deny" || srv.selectors["sel-u2"] != "direct" {
		t.Fatalf("unexpected selectors after ban: %+v", srv.selectors)
	}
	if len(srv.connections) != 1 || srv.connections[0].ID != "u2-long" {
		t.Fatalf("expected u2-long to remain untouched, got connections: %+v", srv.connections)
	}
	if !slices.Contains(srv.deletedIDs, "u1-vless") || !slices.Contains(srv.deletedIDs, "u1-hy2") || slices.Contains(srv.deletedIDs, "u2-long") {
		t.Fatalf("unexpected deletedIDs: %v", srv.deletedIDs)
	}
	srv.mu.Unlock()

	// 2. Simulate sing-box restart resetting sel-u1 back to direct -> ReconcileUsers restores pg-deny
	srv.mu.Lock()
	srv.selectors["sel-u1"] = "direct"
	srv.connections = append(srv.connections, clashapi.Connection{ID: "u1-reconn", Chains: []string{"direct", "sel-u1"}})
	srv.mu.Unlock()

	if err := ub.ReconcileUsers(context.Background(), now.Add(5*time.Minute)); err != nil {
		t.Fatalf("ReconcileUsers failed: %v", err)
	}
	srv.mu.Lock()
	if srv.selectors["sel-u1"] != "pg-deny" || len(srv.connections) != 1 || srv.connections[0].ID != "u2-long" {
		t.Fatalf("reconcile did not restore ban cleanly: selectors=%+v conns=%+v", srv.selectors, srv.connections)
	}
	srv.mu.Unlock()

	// 3. Advance past expiry (1h01m) -> ReconcileUsers automatically unbans back to direct & marks expired
	if err := ub.ReconcileUsers(context.Background(), now.Add(61*time.Minute)); err != nil {
		t.Fatalf("ReconcileUsers expiry failed: %v", err)
	}
	srv.mu.Lock()
	if srv.selectors["sel-u1"] != "direct" {
		t.Fatalf("expected sel-u1 restored to direct after expiry, got %q", srv.selectors["sel-u1"])
	}
	srv.mu.Unlock()

	active, err := st.ListActiveBans(context.Background(), store.BanKindUser)
	if err != nil || len(active) != 0 {
		t.Fatalf("expected 0 active user bans after expiry, got %+v (err=%v)", active, err)
	}

	// 4. Manual ban + manual revoke -> updates state to revoked and writes audit log
	if _, err := ub.BanUser(context.Background(), "u2", "manual check", "admin:10001", nil, now.Add(70*time.Minute)); err != nil {
		t.Fatalf("manual BanUser u2 failed: %v", err)
	}
	if err := ub.UnbanUser(context.Background(), "u2", "admin:10001", store.BanStateRevoked, now.Add(75*time.Minute)); err != nil {
		t.Fatalf("manual UnbanUser u2 failed: %v", err)
	}
	audits, err := st.QueryAudits(context.Background(), 20)
	if err != nil || len(audits) < 4 {
		t.Fatalf("expected >= 4 audit entries (ban, expire, ban, revoke), got %d (err=%v)", len(audits), err)
	}
}

func TestUserBlockerDisconnectFailureReportsPartialAndRetriesOnReconcile(t *testing.T) {
	var (
		mu          sync.Mutex
		selector    = "direct"
		failDelete  = true
		deletedIDs  []string
		connPresent = true
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/proxies/sel-u1":
			_ = json.NewEncoder(w).Encode(map[string]any{"now": selector})
		case r.Method == http.MethodPut && r.URL.Path == "/proxies/sel-u1":
			var body struct{ Name string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			selector = body.Name
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			var conns []clashapi.Connection
			if connPresent {
				conns = append(conns, clashapi.Connection{ID: "sticky-1", Chains: []string{"direct", "sel-u1"}})
			}
			_ = json.NewEncoder(w).Encode(clashapi.ConnectionsResponse{Connections: conns})
		case r.Method == http.MethodDelete && r.URL.Path == "/connections/sticky-1":
			if failDelete {
				http.Error(w, "temporary clash error", http.StatusInternalServerError)
				return
			}
			deletedIDs = append(deletedIDs, "sticky-1")
			connPresent = false
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()

	st, err := store.Open(filepath.Join(t.TempDir(), "pg.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	ub := blocker.NewUserBlocker(st, clashapi.NewClient(strings.TrimPrefix(srv.URL, "http://"), "", nil), []config.UserConfig{{Name: "u1"}})
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)

	// 1. BanUser switches selector to pg-deny, but DELETE fails -> must return PartialDisconnectError (not nil!)
	_, err = ub.BanUser(context.Background(), "u1", "abuse", "admin:1", nil, now)
	var partial *blocker.PartialDisconnectError
	if !errors.As(err, &partial) {
		t.Fatalf("expected PartialDisconnectError when DELETE fails, got: %v", err)
	}
	mu.Lock()
	if selector != "pg-deny" {
		t.Fatalf("expected selector switched to pg-deny despite disconnect error, got %q", selector)
	}
	failDelete = false
	mu.Unlock()

	// 2. Subsequent ReconcileUsers MUST retry disconnect even though selector is already pg-deny!
	if err := ub.ReconcileUsers(context.Background(), now.Add(5*time.Minute)); err != nil {
		t.Fatalf("expected ReconcileUsers retry to succeed, got: %v", err)
	}
	mu.Lock()
	if !slices.Equal(deletedIDs, []string{"sticky-1"}) {
		t.Fatalf("expected ReconcileUsers to retry and delete sticky-1, got %v", deletedIDs)
	}
	mu.Unlock()
}

func TestReconcileUsersContinuesPastFailedUserToFixLaterUsers(t *testing.T) {
	var (
		mu        sync.Mutex
		selectors = map[string]string{"sel-u1": "pg-deny", "sel-u2": "direct"}
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/proxies/"):
			tag := strings.TrimPrefix(r.URL.Path, "/proxies/")
			_ = json.NewEncoder(w).Encode(map[string]any{"now": selectors[tag]})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/proxies/"):
			tag := strings.TrimPrefix(r.URL.Path, "/proxies/")
			var body struct{ Name string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			selectors[tag] = body.Name
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			_ = json.NewEncoder(w).Encode(clashapi.ConnectionsResponse{
				Connections: []clashapi.Connection{
					{ID: "stuck-u1", Chains: []string{"direct", "sel-u1"}},
				},
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/connections/stuck-u1":
			http.Error(w, "persistent delete failure", http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	st, err := store.Open(filepath.Join(t.TempDir(), "pg.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	ub := blocker.NewUserBlocker(st, clashapi.NewClient(strings.TrimPrefix(srv.URL, "http://"), "", nil), []config.UserConfig{{Name: "u1"}, {Name: "u2"}})
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)

	// Ban u1 (DELETE fails -> pending kill), and record active ban for u2 directly in DB while sel-u2 is still "direct".
	_, _ = ub.BanUser(context.Background(), "u1", "abuse", "admin:1", nil, now)
	_, _ = st.InsertBan(context.Background(), store.BanRecord{
		Kind: store.BanKindUser, Target: "u2", Reason: "abuse", CreatedAt: now, State: store.BanStateActive, Actor: "admin:1",
	})

	// ReconcileUsers fails on u1's stuck disconnect, but MUST STILL reconcile u2 to pg-deny!
	if err := ub.ReconcileUsers(context.Background(), now.Add(5*time.Minute)); err == nil {
		t.Fatalf("expected error from u1 stuck disconnect")
	}
	mu.Lock()
	gotU2 := selectors["sel-u2"]
	mu.Unlock()
	if gotU2 != "pg-deny" {
		t.Fatalf("expected u2 to still be reconciled to pg-deny despite u1 error, got %q", gotU2)
	}
}
