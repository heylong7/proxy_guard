package blocker_test

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"proxy-guard/internal/blocker"
	"proxy-guard/internal/config"
	"proxy-guard/internal/store"
)

type tcFakeRunner struct {
	mu               sync.Mutex
	calls            []string
	wanClassOutput   string
	wanFilterOutput  string
	wanQdiscOutput   string
	wanIngressOutput string
	ifbClassOutput   string
	ifbFilterOutput  string
}

func (r *tcFakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cmd := name + " " + strings.Join(args, " ")
	r.calls = append(r.calls, cmd)
	switch cmd {
	case "tc -s class show dev eth0":
		return []byte(r.wanClassOutput), nil, nil
	case "tc filter show dev eth0 parent 1:":
		return []byte(r.wanFilterOutput), nil, nil
	case "tc qdisc show dev eth0":
		return []byte(r.wanQdiscOutput), nil, nil
	case "tc filter show dev eth0 parent ffff:":
		return []byte(r.wanIngressOutput), nil, nil
	case "tc -s class show dev ifb0":
		return []byte(r.ifbClassOutput), nil, nil
	case "tc filter show dev ifb0 parent 2:":
		return []byte(r.ifbFilterOutput), nil, nil
	}
	return nil, nil, nil
}

func TestTCManagerIFBPoliceReconcileAndStatus(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "pg.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	cfg, err := config.Parse([]byte(`
wan_interface: eth0
ssh_port: 8086
proxy_ports: [{ port: 443, proto: tcp }]
timezone: Asia/Shanghai
billing: { mode: in_plus_out, reset_day: 1 }
singbox:
  main_config: /etc/sing-box/config.json
  conf_dir: /etc/sing-box/conf
  guard_config_output: /etc/sing-box/conf/00-pg-guard.json
  version_pin: "1.11.4"
clash_api: { external_controller: "127.0.0.1:9090" }
tc:
  ingress_mode: ifb
  ifb_device: ifb0
  limits:
    - ip: "5.6.7.8"
      download_mbps: 100
      upload_mbps: 50
users: [{ name: u1 }]
`))
	if err != nil {
		t.Fatalf("parse cfg: %v", err)
	}

	runner := &tcFakeRunner{}
	tm := blocker.NewTCManager(cfg, st, runner)
	ctx := context.Background()
	if err := tm.SyncFromConfig(ctx); err != nil {
		t.Fatalf("sync tc config: %v", err)
	}

	// 1. Reconcile when tc -s is empty (simulates host reboot) -> reapplies egress HTB + IFB HTB
	if err := tm.Reconcile(ctx); err != nil {
		t.Fatalf("reconcile ifb failed: %v", err)
	}
	if !slices.Contains(runner.calls, "tc class replace dev eth0 parent 1: classid 1:10 htb rate 100mbit ceil 100mbit") ||
		!slices.Contains(runner.calls, "tc filter replace dev eth0 protocol ip parent 1: prio 10 u32 match ip dst 5.6.7.8 flowid 1:10") ||
		!slices.Contains(runner.calls, "tc class replace dev ifb0 parent 2: classid 2:10 htb rate 50mbit ceil 50mbit") ||
		!slices.Contains(runner.calls, "tc filter replace dev ifb0 protocol ip parent 2: prio 10 u32 match ip src 5.6.7.8 flowid 2:10") {
		t.Fatalf("missing expected IFB tc commands, got:\n%s", strings.Join(runner.calls, "\n"))
	}

	// 2. When live WAN classes+rates+filters AND ingress/IFB classes+rates+filters all match, Reconcile only inspects (no replace).
	runner.calls = nil
	runner.wanClassOutput = "class htb 1:10 root rate 100Mbit ceil 100Mbit\n Sent 123456 bytes 100 pkt (dropped 0)"
	runner.wanFilterOutput = "filter protocol ip pref 10 u32 fh 800::800 order 2048 key ht 800 bkt 0 flowid 1:10"
	runner.wanQdiscOutput = "qdisc htb 1: root refcnt 2 r2q 10 default 999\nqdisc ingress ffff: parent ffff:fff1"
	runner.wanIngressOutput = "filter protocol all pref 49152 u32 action order 1: mirred (Egress Redirect to device ifb0)"
	runner.ifbClassOutput = "class htb 2:10 root rate 50Mbit ceil 50Mbit"
	runner.ifbFilterOutput = "filter protocol ip pref 10 u32 flowid 2:10"
	if err := tm.Reconcile(ctx); err != nil {
		t.Fatalf("steady reconcile failed: %v", err)
	}
	for _, c := range runner.calls {
		if strings.Contains(c, " replace ") {
			t.Fatalf("expected steady reconcile not to reapply when all tc state matches, got: %v", runner.calls)
		}
	}

	// 2b. Drift: WAN class exists, but rate changed to 20Mbit (or filter/IFB missing) -> Reconcile MUST reapply!
	runner.calls = nil
	runner.wanClassOutput = "class htb 1:10 root rate 20Mbit ceil 20Mbit"
	if err := tm.Reconcile(ctx); err != nil {
		t.Fatalf("reconcile on rate drift failed: %v", err)
	}
	if !slices.Contains(runner.calls, "tc class replace dev eth0 parent 1: classid 1:10 htb rate 100mbit ceil 100mbit") {
		t.Fatalf("expected Reconcile to reapply on rate drift, got: %v", runner.calls)
	}

	// 2c. Drift: IFB configured 50Mbit, live reports 150Mbit (substring trap!) -> MUST detect mismatch and reapply!
	runner.calls = nil
	runner.wanClassOutput = "class htb 1:10 root rate 100Mbit ceil 100Mbit"
	runner.ifbClassOutput = "class htb 2:10 root rate 150Mbit ceil 150Mbit"
	if err := tm.Reconcile(ctx); err != nil {
		t.Fatalf("reconcile on 50 vs 150Mbit rate mismatch failed: %v", err)
	}
	if !slices.Contains(runner.calls, "tc class replace dev ifb0 parent 2: classid 2:10 htb rate 50mbit ceil 50mbit") {
		t.Fatalf("expected Reconcile to reject 150Mbit when expecting 50Mbit, got: %v", runner.calls)
	}

	// 2d. Drift: WAN class/rate matches, but IFB filter dropped -> Reconcile MUST reapply!
	runner.calls = nil
	runner.ifbClassOutput = "class htb 2:10 root rate 50Mbit ceil 50Mbit"
	runner.ifbFilterOutput = ""
	if err := tm.Reconcile(ctx); err != nil {
		t.Fatalf("reconcile on missing IFB filter failed: %v", err)
	}
	if !slices.Contains(runner.calls, "tc filter replace dev ifb0 protocol ip parent 2: prio 10 u32 match ip src 5.6.7.8 flowid 2:10") {
		t.Fatalf("expected Reconcile to reapply when IFB filter is missing, got: %v", runner.calls)
	}

	// 3. RenderStatus includes live tc -s output
	status := tm.RenderStatus(ctx)
	if !strings.Contains(status, "5.6.7.8") || !strings.Contains(status, "100Mbit") {
		t.Fatalf("unexpected tc status: %s", status)
	}

	// 4. Switch to simplified ingress police mode + dynamic SetRateLimit for IPv6
	cfg.TC.IngressMode = config.TCIngressPolice
	runner.calls = nil
	if err := tm.SetRateLimit(ctx, "2001:db8::1", 80, 40, "admin:1", time.Now()); err != nil {
		t.Fatalf("SetRateLimit police failed: %v", err)
	}
	if !slices.Contains(runner.calls, "tc filter replace dev eth0 parent ffff: protocol ipv6 prio 10 u32 match ip6 src 2001:db8::1 police rate 40mbit burst 1m drop flowid :1") {
		t.Fatalf("expected IPv6 ingress police command, got:\n%s", strings.Join(runner.calls, "\n"))
	}
}
