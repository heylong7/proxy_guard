package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"proxy-guard/internal/app"
	"proxy-guard/internal/cli"
	"proxy-guard/internal/store"
)

func TestRunCLISubcommandGracefulShutdownAndFlush(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"
	var polls atomic.Int32
	polledThreeTimes := make(chan struct{}, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/proxies/") {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"now": "direct"})
			return
		}
		if r.URL.Path != "/connections" {
			http.NotFound(w, r)
			return
		}
		n := polls.Add(1)
		snap := map[string]any{
			"uploadTotal":   int64(n * 500),
			"downloadTotal": int64(n * 1000),
			"connections": []map[string]any{
				{
					"id":       "c1",
					"upload":   int64(n * 500),
					"download": int64(n * 1000),
					"chains":   []string{"direct", "sel-u1"},
					"metadata": map[string]any{"sourceIP": "10.0.0.1", "type": "vless/vless-in"},
				},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(snap)
		// Poll #3 starting guarantees Poll #2 finished decoding and applying its delta.
		if n >= 3 {
			select {
			case polledThreeTimes <- struct{}{}:
			default:
			}
		}
	}))
	defer srv.Close()

	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	cfgPath := filepath.Join(root, "config.yaml")
	controller := strings.TrimPrefix(srv.URL, "http://")

	cfgYAML := fmt.Sprintf(`
data_dir: %q
ssh_port: 8086
proxy_ports:
  - port: 443
    proto: tcp
timezone: Asia/Shanghai
billing:
  mode: in_plus_out
  reset_day: 1
singbox:
  main_config: /etc/sing-box/config.json
  conf_dir: /etc/sing-box/conf
  guard_config_output: /etc/sing-box/conf/00-pg-guard.json
  version_pin: "1.11.4"
clash_api:
  external_controller: %q
  secret: %q
  poll_interval: 20ms
relays:
  - name: 中转A
    ips: ["10.0.0.1"]
users:
  - name: u1
`, dataDir, controller, secret)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var stdout, stderr bytes.Buffer
	errCh := make(chan error, 1)
	go func() {
		errCh <- cli.Run(ctx, []string{"run", "-c", cfgPath}, cli.Deps{
			Stdout: &stdout,
			Stderr: &stderr,
			Runner: &fakeCmdRunner{},
		})
	}()

	select {
	case <-polledThreeTimes:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatalf("timed out waiting for run subcommand polls")
	}
	cancel()

	if err := <-errCh; err != nil {
		t.Fatalf("run subcommand failed: %v (stderr=%s)", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "first_start") {
		t.Fatalf("expected startup log with first_start, got: %s", stdout.String())
	}
	if strings.Contains(stderr.String(), "Clash API") {
		t.Fatalf("shutdown cancellation must not emit spurious Clash API outage alert, got stderr: %s", stderr.String())
	}

	st, err := store.Open(filepath.Join(dataDir, app.DBFileName))
	if err != nil {
		t.Fatalf("open sqlite after run: %v", err)
	}
	defer st.Close()

	rows, err := st.QueryTrafficHourly(context.Background())
	if err != nil {
		t.Fatalf("query traffic_hourly: %v", err)
	}
	if len(rows) == 0 || rows[0].Key.User != "u1" || rows[0].Delta.Up < 500 || rows[0].Delta.Down < 1000 {
		t.Fatalf("expected flushed u1 traffic on graceful shutdown, got: %+v", rows)
	}
	reason, err := st.RecordStartupAndGetLastExit(context.Background(), time.Now())
	if err != nil || reason != store.ExitReasonNormal {
		t.Fatalf("expected normal exit recorded after run shutdown, got %q (err=%v)", reason, err)
	}
}
