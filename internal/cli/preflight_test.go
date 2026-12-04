package cli_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proxy-guard/internal/cli"
	"proxy-guard/internal/config"
	"proxy-guard/internal/singbox"
)

const validSingBoxVersionOutput = `sing-box version 1.11.4

Environment: go1.23.6 linux/amd64
Tags: with_gvisor,with_quic,with_reality_server,with_clash_api
Revision: abcdef01
CGO: disabled
`

func allToolsPresent(name string) (string, error) {
	return "/usr/sbin/" + name, nil
}

func makePreflightRunner(versionOut string) *fakeCmdRunner {
	return &fakeCmdRunner{
		handler: func(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
			if name == "sing-box" && len(args) > 0 && args[0] == "version" {
				return []byte(versionOut), nil, nil
			}
			return simulateSingBoxMerge(ctx, name, args...)
		},
	}
}

func setupPreflightEnv(t *testing.T, mainJSON, inboundJSON, extraSingBoxYAML string) (cfgPath, dataDir, inboundPath string) {
	t.Helper()
	root := t.TempDir()
	mainPath := filepath.Join(root, "config.json")
	confDir := filepath.Join(root, "conf")
	guardPath := filepath.Join(confDir, "00-pg-guard.json")
	inboundPath = filepath.Join(confDir, "10-vless-in.json")
	dataDir = filepath.Join(root, "data")
	logFile := filepath.Join(root, "access.log")

	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatalf("mkdir conf: %v", err)
	}
	if strings.Contains(mainJSON, "__LOG_FILE__") {
		mainJSON = strings.ReplaceAll(mainJSON, "__LOG_FILE__", strings.ReplaceAll(logFile, `\`, `\\`))
	}
	if err := os.WriteFile(mainPath, []byte(mainJSON), 0o600); err != nil {
		t.Fatalf("write main config: %v", err)
	}
	if inboundJSON != "" {
		if err := os.WriteFile(inboundPath, []byte(inboundJSON), 0o600); err != nil {
			t.Fatalf("write inbound config: %v", err)
		}
	}

	singboxExtra := extraSingBoxYAML
	if !strings.Contains(singboxExtra, "log_source:") {
		singboxExtra = fmt.Sprintf("  log_source: file\n  log_file: %q\n%s", logFile, singboxExtra)
	}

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
  main_config: %q
  conf_dir: %q
  guard_config_output: %q
  version_pin: "1.11.4"
%s
clash_api:
  external_controller: 127.0.0.1:9090
  secret: "0123456789abcdef0123456789abcdef"
relays:
  - name: 中转A
    ips: ["10.0.0.1"]
users:
  - name: u1
  - name: u2
`, dataDir, mainPath, confDir, guardPath, singboxExtra)

	cfgPath = filepath.Join(root, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config.yaml: %v", err)
	}
	return cfgPath, dataDir, inboundPath
}

const cleanInboundJSON = `{
  "inbounds": [
    {
      "type": "vless",
      "tag": "vless-in",
      "listen": "::",
      "listen_port": 443,
      "users": [
        { "name": "u1", "uuid": "11111111-1111-1111-1111-111111111111" },
        { "name": "u2", "uuid": "22222222-2222-2222-2222-222222222222" }
      ]
    }
  ]
}`

func TestPreflightPassesReadOnlyOnHealthyEnvironment(t *testing.T) {
	mainJSON := `{"log":{"level":"info","output":"__LOG_FILE__","timestamp":true}}`
	cfgPath, dataDir, _ := setupPreflightEnv(t, mainJSON, cleanInboundJSON, "")

	var stdout, stderr bytes.Buffer
	deps := cli.Deps{
		Stdout:   &stdout,
		Stderr:   &stderr,
		Runner:   makePreflightRunner(validSingBoxVersionOutput),
		LookPath: allToolsPresent,
	}

	if err := cli.Run(context.Background(), []string{"gen-config", "-c", cfgPath}, deps); err != nil {
		t.Fatalf("gen-config failed: %v", err)
	}
	stdout.Reset()
	if err := cli.Run(context.Background(), []string{"preflight", "-c", cfgPath}, deps); err != nil {
		t.Fatalf("expected preflight to pass, got error: %v (stdout=%s stderr=%s)", err, stdout.String(), stderr.String())
	}
	if !strings.Contains(strings.ToLower(stdout.String()), "passed") {
		t.Fatalf("expected passed message in stdout, got: %s", stdout.String())
	}
	// Preflight must stay read-only and not create data_dir before deployment.
	if _, err := os.Stat(dataDir); !os.IsNotExist(err) {
		t.Fatalf("preflight should stay read-only and not create data_dir %s", dataDir)
	}
}

func TestPreflightWarnsButDoesNotFailOnVersionPinMismatch(t *testing.T) {
	cases := []struct {
		name           string
		runningVersion string
	}{
		{"newer patch version", "1.11.9"},
		{"pre-release suffix mismatch", "1.11.4-beta.1"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mainJSON := `{"log":{"level":"info"}}`
			cfgPath, _, _ := setupPreflightEnv(t, mainJSON, cleanInboundJSON, "  log_source: journald\n")

			verOut := strings.Replace(validSingBoxVersionOutput, "1.11.4", tc.runningVersion, 1)
			var stdout, stderr bytes.Buffer
			deps := cli.Deps{
				Stdout:   &stdout,
				Stderr:   &stderr,
				Runner:   makePreflightRunner(verOut),
				LookPath: allToolsPresent,
			}

			if err := cli.Run(context.Background(), []string{"gen-config", "-c", cfgPath}, deps); err != nil {
				t.Fatalf("gen-config failed: %v", err)
			}
			stdout.Reset()
			stderr.Reset()
			if err := cli.Run(context.Background(), []string{"preflight", "-c", cfgPath}, deps); err != nil {
				t.Fatalf("version_pin mismatch should warn without blocking, got error: %v", err)
			}
			combined := stdout.String() + stderr.String()
			if !strings.Contains(combined, tc.runningVersion) || !strings.Contains(combined, "1.11.4") {
				t.Fatalf("expected version pin mismatch warning mentioning %s and 1.11.4, got: %s", tc.runningVersion, combined)
			}
		})
	}
}

func TestPreflightFailures(t *testing.T) {
	cases := []struct {
		name             string
		versionOut       string
		mainJSON         string
		inboundJSON      string
		extraSingBoxYAML string
		lookPath         func(string) (string, error)
		wantErr          string
	}{
		{
			name:        "sing-box version below 1.11",
			versionOut:  strings.Replace(validSingBoxVersionOutput, "1.11.4", "1.10.7", 1),
			mainJSON:    `{"log":{"level":"info","output":"__LOG_FILE__"}}`,
			inboundJSON: cleanInboundJSON,
			lookPath:    allToolsPresent,
			wantErr:     "1.11",
		},
		{
			name:        "missing with_clash_api build tag",
			versionOut:  strings.Replace(validSingBoxVersionOutput, ",with_clash_api", "", 1),
			mainJSON:    `{"log":{"level":"info","output":"__LOG_FILE__"}}`,
			inboundJSON: cleanInboundJSON,
			lookPath:    allToolsPresent,
			wantErr:     "with_clash_api",
		},
		{
			name:       "deprecated inbound sniff field",
			versionOut: validSingBoxVersionOutput,
			mainJSON:   `{"log":{"level":"info","output":"__LOG_FILE__"}}`,
			inboundJSON: `{
				"inbounds": [{
					"type": "vless",
					"tag": "legacy-vless",
					"sniff": true,
					"users": [{ "name": "u1" }, { "name": "u2" }]
				}]
			}`,
			lookPath: allToolsPresent,
			wantErr:  "legacy-vless",
		},
		{
			name:       "deprecated inbound domain_strategy field",
			versionOut: validSingBoxVersionOutput,
			mainJSON:   `{"log":{"level":"info","output":"__LOG_FILE__"}}`,
			inboundJSON: `{
				"inbounds": [{
					"type": "vless",
					"tag": "legacy-ds",
					"domain_strategy": "prefer_ipv4",
					"users": [{ "name": "u1" }, { "name": "u2" }]
				}]
			}`,
			lookPath: allToolsPresent,
			wantErr:  "domain_strategy",
		},
		{
			name:       "deprecated special block or dns outbound",
			versionOut: validSingBoxVersionOutput,
			mainJSON: `{
				"log":{"level":"info","output":"__LOG_FILE__"},
				"outbounds": [{ "type": "dns", "tag": "dns-out" }]
			}`,
			inboundJSON: cleanInboundJSON,
			lookPath:    allToolsPresent,
			wantErr:     "dns-out",
		},
		{
			name:        "log level not info",
			versionOut:  validSingBoxVersionOutput,
			mainJSON:    `{"log":{"level":"warn","output":"__LOG_FILE__"}}`,
			inboundJSON: cleanInboundJSON,
			lookPath:    allToolsPresent,
			wantErr:     "info",
		},
		{
			name:             "journald log_source mismatched with file log output",
			versionOut:       validSingBoxVersionOutput,
			mainJSON:         `{"log":{"level":"info","output":"/var/log/sing-box/access.log"}}`,
			inboundJSON:      cleanInboundJSON,
			extraSingBoxYAML: "  log_source: journald\n",
			lookPath:         allToolsPresent,
			wantErr:          "journald",
		},
		{
			name:        "file log_source missing timestamp true",
			versionOut:  validSingBoxVersionOutput,
			mainJSON:    `{"log":{"level":"info","output":"__LOG_FILE__"}}`,
			inboundJSON: cleanInboundJSON,
			lookPath:    allToolsPresent,
			wantErr:     "timestamp",
		},
		{
			name:        "missing conntrack binary",
			versionOut:  validSingBoxVersionOutput,
			mainJSON:    `{"log":{"level":"info","output":"__LOG_FILE__","timestamp":true}}`,
			inboundJSON: cleanInboundJSON,
			lookPath: func(name string) (string, error) {
				if name == "conntrack" {
					return "", errors.New("not found")
				}
				return "/usr/sbin/" + name, nil
			},
			wantErr: "conntrack",
		},
		{
			name:       "verify-config chained failure on shadowed guardrails",
			versionOut: validSingBoxVersionOutput,
			mainJSON: `{
				"log":{"level":"info","output":"__LOG_FILE__","timestamp":true},
				"route":{"rules":[{"inbound":["vless-in"],"outbound":"direct"}]}
			}`,
			inboundJSON: cleanInboundJSON,
			lookPath:    allToolsPresent,
			wantErr:     "sniff",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, _, _ := setupPreflightEnv(t, tc.mainJSON, tc.inboundJSON, tc.extraSingBoxYAML)
			var stdout, stderr bytes.Buffer
			deps := cli.Deps{
				Stdout:   &stdout,
				Stderr:   &stderr,
				Runner:   makePreflightRunner(tc.versionOut),
				LookPath: tc.lookPath,
			}
			if err := cli.Run(context.Background(), []string{"gen-config", "-c", cfgPath}, deps); err != nil {
				t.Fatalf("gen-config failed: %v", err)
			}
			err := cli.Run(context.Background(), []string{"preflight", "-c", cfgPath}, deps)
			if err == nil {
				t.Fatalf("expected preflight error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantErr)) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantErr, err)
			}
		})
	}
}

func TestInboundUserDriftDetectionBackupAndErrors(t *testing.T) {
	mainJSON := `{"log":{"level":"info","output":"__LOG_FILE__"}}`
	cfgPath, dataDir, inboundPath := setupPreflightEnv(t, mainJSON, cleanInboundJSON, "")
	cfg, err := config.LoadFile(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	// 1. Initial check: matches config.yaml (u1, u2), creates local backup copy
	drifts, err := singbox.SyncInboundDrift(cfg)
	if err != nil {
		t.Fatalf("initial drift sync failed: %v", err)
	}
	if len(drifts) != 0 {
		t.Fatalf("expected 0 drifts initially, got: %+v", drifts)
	}
	backupDir := filepath.Join(dataDir, "inbound-backups")
	beforeEntries, err := os.ReadDir(backupDir)
	if err != nil || len(beforeEntries) != 1 {
		t.Fatalf("expected 1 backup file initially, err=%v count=%d", err, len(beforeEntries))
	}

	// 2. Simulate 233boy `sb change` wiping users array completely -> must report all users missing!
	wipedInbound := `{"inbounds":[{"type":"vless","tag":"vless-in"}]}`
	if err := os.WriteFile(inboundPath, []byte(wipedInbound), 0o600); err != nil {
		t.Fatalf("write wiped inbound: %v", err)
	}
	drifts, err = singbox.SyncInboundDrift(cfg)
	if err != nil {
		t.Fatalf("wiped drift sync failed: %v", err)
	}
	if len(drifts) != 1 || len(drifts[0].MissingUsers) != 2 {
		t.Fatalf("expected drift reporting u1 and u2 missing when users array wiped, got: %+v", drifts)
	}

	// 3. Simulate missing u2 + extra u3 + unnamed user in periodic watcher
	driftedInbound := `{
		"inbounds": [{
			"type": "vless",
			"tag": "vless-in",
			"users": [
				{ "name": "u1", "uuid": "11111111-1111-1111-1111-111111111111" },
				{ "name": "u3", "uuid": "33333333-3333-3333-3333-333333333333" },
				{ "uuid": "44444444-4444-4444-4444-444444444444" }
			]
		}]
	}`
	if err := os.WriteFile(inboundPath, []byte(driftedInbound), 0o600); err != nil {
		t.Fatalf("write drifted inbound: %v", err)
	}

	ticks := make(chan time.Time, 2)
	var reported []singbox.DriftFinding
	var watchErrs []error
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		singbox.WatchInboundDrift(ctx, cfg, ticks, func(f singbox.DriftFinding) {
			reported = append(reported, f)
			if len(reported) == 1 {
				// Corrupt JSON before next tick to verify errors are surfaced, not swallowed.
				_ = os.WriteFile(inboundPath, []byte("{bad-json"), 0o600)
				ticks <- time.Now()
			}
		}, func(err error) {
			watchErrs = append(watchErrs, err)
			cancel()
		})
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatalf("timed out waiting for drift watcher")
	}

	if len(reported) != 1 {
		t.Fatalf("expected 1 startup drift report, got %d", len(reported))
	}
	f := reported[0]
	if f.InboundTag != "vless-in" || len(f.MissingUsers) != 1 || f.MissingUsers[0] != "u2" {
		t.Fatalf("unexpected drift finding: %+v", f)
	}
	if len(f.ExtraUsers) != 2 || f.ExtraUsers[0] != "<unnamed>" || f.ExtraUsers[1] != "u3" {
		t.Fatalf("expected ExtraUsers=[<unnamed> u3], got %v", f.ExtraUsers)
	}
	if !strings.Contains(f.AlertMessage(), "vless-in") || !strings.Contains(f.AlertMessage(), "u2") || !strings.Contains(f.AlertMessage(), "u3") {
		t.Fatalf("unexpected drift alert message: %s", f.AlertMessage())
	}
	if len(watchErrs) != 1 {
		t.Fatalf("expected malformed inbound JSON error to be surfaced, got %d errors", len(watchErrs))
	}

	// Verify original pre-drift backup snapshot was preserved alongside later snapshots.
	afterEntries, err := os.ReadDir(backupDir)
	if err != nil || len(afterEntries) < 3 {
		t.Fatalf("expected pre-drift and subsequent backups preserved, err=%v count=%d", err, len(afterEntries))
	}
}

func TestWatchInboundDriftSuppressesRepeatedIdenticalAlerts(t *testing.T) {
	cfgPath, _ := setupTestEnv(t, `{"log":{"level":"info","output":"/var/log/sing-box/access.log"}}`, "")
	cfg, err := config.LoadFile(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	cfg.DataDir = t.TempDir()

	inboundPath := filepath.Join(cfg.SingBox.ConfDir, "vless.json")
	driftedV1 := `{"inbounds":[{"type":"vless","tag":"vless-in","users":[{"uuid":"1111"}]}]}`
	matched := `{"inbounds":[{"type":"vless","tag":"vless-in","users":[{"name":"u1","uuid":"1111"},{"name":"u2","uuid":"2222"}]}]}`
	if err := os.WriteFile(inboundPath, []byte(driftedV1), 0o600); err != nil {
		t.Fatalf("write drifted inbound: %v", err)
	}

	ticks := make(chan time.Time)
	alertCh := make(chan singbox.DriftFinding, 8)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		singbox.WatchInboundDrift(ctx, cfg, ticks, func(f singbox.DriftFinding) {
			alertCh <- f
		}, nil)
	}()

	// Initial startup check reports drift once.
	select {
	case <-alertCh:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatalf("expected initial drift alert")
	}

	// Next tick with identical drift must NOT re-alert.
	ticks <- time.Now()
	// Resolve drift on next tick.
	if err := os.WriteFile(inboundPath, []byte(matched), 0o600); err != nil {
		cancel()
		t.Fatalf("write matched inbound: %v", err)
	}
	ticks <- time.Now()
	// Re-introduce drift -> must alert again.
	if err := os.WriteFile(inboundPath, []byte(driftedV1), 0o600); err != nil {
		cancel()
		t.Fatalf("rewrite drifted inbound: %v", err)
	}
	ticks <- time.Now()

	select {
	case <-alertCh:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatalf("expected second alert after drift resolved and recurred")
	}

	cancel()
	<-done
	if len(alertCh) != 0 {
		t.Fatalf("expected no duplicate alerts for identical drift, got %d extra", len(alertCh))
	}
}
