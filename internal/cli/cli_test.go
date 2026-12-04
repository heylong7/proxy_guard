package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"proxy-guard/internal/cli"
)

type fakeCmdRunner struct {
	handler func(ctx context.Context, name string, args ...string) ([]byte, []byte, error)
	calls   [][]string
}

func (f *fakeCmdRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	call := append([]string{name}, args...)
	f.calls = append(f.calls, call)
	if f.handler != nil {
		return f.handler(ctx, name, args...)
	}
	return nil, nil, nil
}

// simulateSingBoxMerge mimics sing-box merge: concatenates route.rules and outbounds
// in order [-c mainConfig, sorted *.json in -C confDir] and shallow-merges experimental.
func simulateSingBoxMerge(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	if name != "sing-box" || len(args) < 6 || args[0] != "merge" {
		return nil, []byte("unexpected command"), fmt.Errorf("unexpected cmd: %s %v", name, args)
	}
	outPath := args[1]
	var mainPath, confDir string
	for i := 2; i < len(args)-1; i++ {
		switch args[i] {
		case "-c":
			mainPath = args[i+1]
		case "-C":
			confDir = args[i+1]
		}
	}

	files := []string{mainPath}
	entries, err := os.ReadDir(confDir)
	if err != nil {
		return nil, []byte(err.Error()), err
	}
	var confFiles []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			confFiles = append(confFiles, filepath.Join(confDir, e.Name()))
		}
	}
	sort.Strings(confFiles)
	files = append(files, confFiles...)

	var allRules []any
	var routeFinal string
	var allOutbounds []any
	mergedExp := map[string]any{}
	mergedLog := map[string]any{}

	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, []byte(err.Error()), err
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, []byte(err.Error()), err
		}
		if logCfg, ok := doc["log"].(map[string]any); ok {
			for k, v := range logCfg {
				mergedLog[k] = v
			}
		}
		if route, ok := doc["route"].(map[string]any); ok {
			if fin, ok := route["final"].(string); ok && fin != "" {
				routeFinal = fin
			}
			if rules, ok := route["rules"].([]any); ok {
				allRules = append(allRules, rules...)
			}
		}
		if outbounds, ok := doc["outbounds"].([]any); ok {
			allOutbounds = append(allOutbounds, outbounds...)
		}
		if exp, ok := doc["experimental"].(map[string]any); ok {
			for k, v := range exp {
				mergedExp[k] = v
			}
		}
	}

	merged := map[string]any{
		"log":          mergedLog,
		"route":        map[string]any{"final": routeFinal, "rules": allRules},
		"outbounds":    allOutbounds,
		"experimental": mergedExp,
	}
	encoded, err := json.MarshalIndent(merged, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(outPath, encoded, 0o600); err != nil {
		return nil, nil, err
	}
	return nil, nil, nil
}

func setupTestEnv(t *testing.T, mainJSON string, extraSingBoxYAML string) (cfgPath, guardPath string) {
	t.Helper()
	root := t.TempDir()
	mainPath := filepath.Join(root, "config.json")
	confDir := filepath.Join(root, "conf")
	guardPath = filepath.Join(confDir, "00-pg-guard.json")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatalf("mkdir conf: %v", err)
	}
	if err := os.WriteFile(mainPath, []byte(mainJSON), 0o600); err != nil {
		t.Fatalf("write main config: %v", err)
	}

	cfgYAML := fmt.Sprintf(`
ssh_port: 8086
proxy_ports:
  - port: 443
    proto: tcp
  - port: 8443
    proto: udp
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
relays:
  - name: 中转A
    ips: ["10.0.0.1"]
    exclusive: false
users:
  - name: u1
  - name: u2
`, mainPath, confDir, guardPath, extraSingBoxYAML)

	cfgPath = filepath.Join(root, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config.yaml: %v", err)
	}
	return cfgPath, guardPath
}

func buildGuardJSON(t *testing.T, rules []any, outbounds []any) []byte {
	t.Helper()
	if outbounds == nil {
		outbounds = []any{
			map[string]any{"type": "direct", "tag": "direct"},
			map[string]any{"type": "socks", "tag": "pg-deny", "server": "127.0.0.1", "server_port": 1},
			map[string]any{"type": "selector", "tag": "sel-u1", "outbounds": []string{"direct", "pg-deny"}, "default": "direct", "interrupt_exist_connections": true},
			map[string]any{"type": "selector", "tag": "sel-u2", "outbounds": []string{"direct", "pg-deny"}, "default": "direct", "interrupt_exist_connections": true},
		}
	}
	doc := map[string]any{
		"route":     map[string]any{"final": "direct", "rules": rules},
		"outbounds": outbounds,
		"experimental": map[string]any{
			"clash_api":  map[string]any{"external_controller": "127.0.0.1:9090", "secret": "0123456789abcdef0123456789abcdef"},
			"cache_file": map[string]any{"enabled": true},
		},
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatalf("marshal guard json: %v", err)
	}
	return raw
}

func TestGenConfigAndVerifyConfigEndToEnd(t *testing.T) {
	cfgPath, guardPath := setupTestEnv(t, `{"log":{"level":"info"}}`, "")

	var stdout, stderr bytes.Buffer
	runner := &fakeCmdRunner{handler: simulateSingBoxMerge}
	deps := cli.Deps{Stdout: &stdout, Stderr: &stderr, Runner: runner}

	if err := cli.Run(context.Background(), []string{"gen-config", "-c", cfgPath}, deps); err != nil {
		t.Fatalf("gen-config failed: %v (stderr: %s)", err, stderr.String())
	}

	raw, err := os.ReadFile(guardPath)
	if err != nil {
		t.Fatalf("read generated guard config: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse generated guard config: %v", err)
	}

	// Verify route.final is explicitly locked to "direct" and exact rule ordering.
	routeMap := doc["route"].(map[string]any)
	if routeMap["final"] != "direct" {
		t.Fatalf("expected route.final=direct, got %v", routeMap["final"])
	}
	rules := routeMap["rules"].([]any)
	if len(rules) != 6 {
		t.Fatalf("expected 6 rules (without resolve), got %d: %s", len(rules), string(raw))
	}
	if rules[0].(map[string]any)["action"] != "sniff" {
		t.Fatalf("expected rule[0] action=sniff, got %+v", rules[0])
	}
	r1 := rules[1].(map[string]any)
	if r1["ip_is_private"] != true || r1["action"] != "reject" || r1["method"] != "drop" {
		t.Fatalf("expected rule[1] private IP drop, got %+v", r1)
	}
	r2 := rules[2].(map[string]any)
	if r2["action"] != "reject" || r2["network"] != "tcp" || len(r2["port"].([]any)) != 1 || r2["port"].([]any)[0].(float64) != 25 {
		t.Fatalf("expected rule[2] TCP port 25 reject, got %+v", r2)
	}
	r3 := rules[3].(map[string]any)
	if r3["action"] != "reject" || r3["protocol"].([]any)[0] != "bittorrent" {
		t.Fatalf("expected rule[3] bittorrent reject, got %+v", r3)
	}
	r4 := rules[4].(map[string]any)
	if r4["outbound"] != "sel-u1" || r4["auth_user"].([]any)[0] != "u1" {
		t.Fatalf("expected rule[4] auth_user u1 -> sel-u1, got %+v", r4)
	}
	r5 := rules[5].(map[string]any)
	if r5["outbound"] != "sel-u2" || r5["auth_user"].([]any)[0] != "u2" {
		t.Fatalf("expected rule[5] auth_user u2 -> sel-u2, got %+v", r5)
	}

	exp := doc["experimental"].(map[string]any)
	clash := exp["clash_api"].(map[string]any)
	if clash["external_controller"] != "127.0.0.1:9090" {
		t.Fatalf("unexpected external_controller: %v", clash["external_controller"])
	}
	if _, hasUI := clash["external_ui"]; hasUI {
		t.Fatalf("external_ui must not be set")
	}
	secret, _ := clash["secret"].(string)
	if len(secret) < 32 {
		t.Fatalf("expected generated random secret >= 32 bytes, got len=%d", len(secret))
	}
	cacheFile := exp["cache_file"].(map[string]any)
	if cacheFile["enabled"] != true {
		t.Fatalf("expected cache_file enabled=true, got %+v", cacheFile)
	}
	if _, hasStoreSelected := cacheFile["store_selected"]; hasStoreSelected {
		t.Fatalf("cache_file must not include unsupported store_selected field, got %+v", cacheFile)
	}

	stdout.Reset()
	stderr.Reset()
	if err := cli.Run(context.Background(), []string{"verify-config", "-c", cfgPath}, deps); err != nil {
		t.Fatalf("verify-config failed on valid generated config: %v", err)
	}
	if len(runner.calls) != 1 || runner.calls[0][0] != "sing-box" || runner.calls[0][1] != "merge" {
		t.Fatalf("expected sing-box merge invocation, got: %+v", runner.calls)
	}
}

func TestGenConfigSupportsOptionalResolveAndBlockOutbound(t *testing.T) {
	extra := `  enable_resolve: true
  deny_outbound:
    type: block`
	cfgPath, guardPath := setupTestEnv(t, `{"log":{"level":"info"}}`, extra)

	var stdout, stderr bytes.Buffer
	runner := &fakeCmdRunner{handler: simulateSingBoxMerge}
	deps := cli.Deps{Stdout: &stdout, Stderr: &stderr, Runner: runner}

	if err := cli.Run(context.Background(), []string{"gen-config", "-c", cfgPath}, deps); err != nil {
		t.Fatalf("gen-config failed: %v", err)
	}

	raw, err := os.ReadFile(guardPath)
	if err != nil {
		t.Fatalf("read guard config: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse guard config: %v", err)
	}

	rules := doc["route"].(map[string]any)["rules"].([]any)
	if len(rules) != 7 || rules[1].(map[string]any)["action"] != "resolve" {
		t.Fatalf("expected optional resolve rule at index 1, got %+v", rules)
	}
	outbounds := doc["outbounds"].([]any)
	deny := outbounds[1].(map[string]any)
	if deny["tag"] != "pg-deny" || deny["type"] != "block" {
		t.Fatalf("expected pg-deny block outbound, got %+v", deny)
	}

	if err := cli.Run(context.Background(), []string{"verify-config", "-c", cfgPath}, deps); err != nil {
		t.Fatalf("verify-config failed: %v", err)
	}
}

func TestGenConfigSkipsDuplicateDirectWhenMainConfigAlreadyDefinesIt(t *testing.T) {
	mainWithDirect := `{
		"log": { "output": "/var/log/sing-box/access.log", "level": "info", "timestamp": true },
		"outbounds": [{ "tag": "direct", "type": "direct" }]
	}`
	cfgPath, guardPath := setupTestEnv(t, mainWithDirect, "")

	var stdout, stderr bytes.Buffer
	runner := &fakeCmdRunner{handler: simulateSingBoxMerge}
	deps := cli.Deps{Stdout: &stdout, Stderr: &stderr, Runner: runner}

	if err := cli.Run(context.Background(), []string{"gen-config", "-c", cfgPath}, deps); err != nil {
		t.Fatalf("gen-config failed: %v", err)
	}
	raw, err := os.ReadFile(guardPath)
	if err != nil {
		t.Fatalf("read guard config: %v", err)
	}
	if strings.Contains(string(raw), `"tag": "direct"`) {
		t.Fatalf("expected gen-config to omit duplicate direct outbound when main_config defines it, got:\n%s", string(raw))
	}
	if err := cli.Run(context.Background(), []string{"verify-config", "-c", cfgPath}, deps); err != nil {
		t.Fatalf("verify-config should pass with 233boy main_config defining direct: %v", err)
	}
}

func TestVerifyConfigRejectsInvalidMergedConfigurations(t *testing.T) {
	cases := []struct {
		name             string
		mainJSON         string
		extraSingBoxYAML string
		guardRules       []any
		guardOutbounds   []any
		wantErr          string
	}{
		{
			name: "main config rule shadows guardrails before sniff",
			mainJSON: `{
				"route": {
					"rules": [{ "inbound": ["vless-in"], "outbound": "direct" }]
				}
			}`,
			guardRules: []any{
				map[string]any{"action": "sniff"},
				map[string]any{"ip_is_private": true, "action": "reject", "method": "drop"},
				map[string]any{"network": "tcp", "port": []int{25}, "action": "reject"},
				map[string]any{"protocol": []string{"bittorrent"}, "action": "reject"},
				map[string]any{"auth_user": []string{"u1"}, "outbound": "sel-u1"},
				map[string]any{"auth_user": []string{"u2"}, "outbound": "sel-u2"},
			},
			wantErr: "sniff",
		},
		{
			name:     "missing user selector sel-u2",
			mainJSON: `{"log":{"level":"info"}}`,
			guardRules: []any{
				map[string]any{"action": "sniff"},
				map[string]any{"ip_is_private": true, "action": "reject", "method": "drop"},
				map[string]any{"network": "tcp", "port": []int{25}, "action": "reject"},
				map[string]any{"protocol": []string{"bittorrent"}, "action": "reject"},
				map[string]any{"auth_user": []string{"u1"}, "outbound": "sel-u1"},
				map[string]any{"auth_user": []string{"u2"}, "outbound": "sel-u2"},
			},
			guardOutbounds: []any{
				map[string]any{"type": "direct", "tag": "direct"},
				map[string]any{"type": "socks", "tag": "pg-deny", "server": "127.0.0.1", "server_port": 1},
				map[string]any{"type": "selector", "tag": "sel-u1", "outbounds": []string{"direct", "pg-deny"}, "default": "direct", "interrupt_exist_connections": true},
			},
			wantErr: "sel-u2",
		},
		{
			name: "duplicate direct outbound tag across main and guard configs",
			mainJSON: `{
				"outbounds": [{ "type": "direct", "tag": "direct" }]
			}`,
			guardRules: []any{
				map[string]any{"action": "sniff"},
				map[string]any{"ip_is_private": true, "action": "reject", "method": "drop"},
				map[string]any{"network": "tcp", "port": []int{25}, "action": "reject"},
				map[string]any{"protocol": []string{"bittorrent"}, "action": "reject"},
				map[string]any{"auth_user": []string{"u1"}, "outbound": "sel-u1"},
				map[string]any{"auth_user": []string{"u2"}, "outbound": "sel-u2"},
			},
			wantErr: "duplicate outbound tag",
		},
		{
			name:     "auth_user before guardrails",
			mainJSON: `{"log":{"level":"info"}}`,
			guardRules: []any{
				map[string]any{"action": "sniff"},
				map[string]any{"ip_is_private": true, "action": "reject", "method": "drop"},
				map[string]any{"auth_user": []string{"u1"}, "outbound": "sel-u1"},
				map[string]any{"network": "tcp", "port": []int{25}, "action": "reject"},
				map[string]any{"protocol": []string{"bittorrent"}, "action": "reject"},
				map[string]any{"auth_user": []string{"u2"}, "outbound": "sel-u2"},
			},
			wantErr: "before",
		},
		{
			name:     "guardrail relative order violated (bittorrent before port 25)",
			mainJSON: `{"log":{"level":"info"}}`,
			guardRules: []any{
				map[string]any{"action": "sniff"},
				map[string]any{"ip_is_private": true, "action": "reject", "method": "drop"},
				map[string]any{"protocol": []string{"bittorrent"}, "action": "reject"},
				map[string]any{"network": "tcp", "port": []int{25}, "action": "reject"},
				map[string]any{"auth_user": []string{"u1"}, "outbound": "sel-u1"},
				map[string]any{"auth_user": []string{"u2"}, "outbound": "sel-u2"},
			},
			wantErr: "order",
		},
		{
			name:     "private IP rule without method drop",
			mainJSON: `{"log":{"level":"info"}}`,
			guardRules: []any{
				map[string]any{"action": "sniff"},
				map[string]any{"ip_is_private": true, "action": "reject"},
				map[string]any{"network": "tcp", "port": []int{25}, "action": "reject"},
				map[string]any{"protocol": []string{"bittorrent"}, "action": "reject"},
				map[string]any{"auth_user": []string{"u1"}, "outbound": "sel-u1"},
				map[string]any{"auth_user": []string{"u2"}, "outbound": "sel-u2"},
			},
			wantErr: "drop",
		},
		{
			name:     "port 25 rule missing tcp network filter",
			mainJSON: `{"log":{"level":"info"}}`,
			guardRules: []any{
				map[string]any{"action": "sniff"},
				map[string]any{"ip_is_private": true, "action": "reject", "method": "drop"},
				map[string]any{"port": []int{25}, "action": "reject"},
				map[string]any{"protocol": []string{"bittorrent"}, "action": "reject"},
				map[string]any{"auth_user": []string{"u1"}, "outbound": "sel-u1"},
				map[string]any{"auth_user": []string{"u2"}, "outbound": "sel-u2"},
			},
			wantErr: "network=tcp",
		},
		{
			name:             "enable_resolve true but resolve rule missing",
			mainJSON:         `{"log":{"level":"info"}}`,
			extraSingBoxYAML: "  enable_resolve: true",
			guardRules: []any{
				map[string]any{"action": "sniff"},
				map[string]any{"ip_is_private": true, "action": "reject", "method": "drop"},
				map[string]any{"network": "tcp", "port": []int{25}, "action": "reject"},
				map[string]any{"protocol": []string{"bittorrent"}, "action": "reject"},
				map[string]any{"auth_user": []string{"u1"}, "outbound": "sel-u1"},
				map[string]any{"auth_user": []string{"u2"}, "outbound": "sel-u2"},
			},
			wantErr: "resolve",
		},
		{
			name:     "terminal outbound rule between guardrails and auth_user shadows user selector",
			mainJSON: `{"log":{"level":"info"}}`,
			guardRules: []any{
				map[string]any{"action": "sniff"},
				map[string]any{"ip_is_private": true, "action": "reject", "method": "drop"},
				map[string]any{"network": "tcp", "port": []int{25}, "action": "reject"},
				map[string]any{"protocol": []string{"bittorrent"}, "action": "reject"},
				map[string]any{"network": "tcp", "outbound": "direct"},
				map[string]any{"auth_user": []string{"u1"}, "outbound": "sel-u1"},
				map[string]any{"auth_user": []string{"u2"}, "outbound": "sel-u2"},
			},
			wantErr: "shadows auth_user rule",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, guardPath := setupTestEnv(t, tc.mainJSON, tc.extraSingBoxYAML)
			raw := buildGuardJSON(t, tc.guardRules, tc.guardOutbounds)
			if err := os.WriteFile(guardPath, raw, 0o600); err != nil {
				t.Fatalf("write guard: %v", err)
			}
			var stdout, stderr bytes.Buffer
			deps := cli.Deps{
				Stdout: &stdout,
				Stderr: &stderr,
				Runner: &fakeCmdRunner{handler: simulateSingBoxMerge},
			}
			err := cli.Run(context.Background(), []string{"verify-config", "-c", cfgPath}, deps)
			if err == nil {
				t.Fatalf("expected verify-config error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantErr)) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantErr, err)
			}
		})
	}
}

func TestVerifyConfigSurfacesMergeFailure(t *testing.T) {
	cfgPath, _ := setupTestEnv(t, `{"log":{"level":"info"}}`, "")

	var stdout, stderr bytes.Buffer
	runner := &fakeCmdRunner{
		handler: func(_ context.Context, _ string, _ ...string) ([]byte, []byte, error) {
			return nil, []byte("invalid json in main config"), errors.New("exit status 1")
		},
	}
	deps := cli.Deps{Stdout: &stdout, Stderr: &stderr, Runner: runner}

	err := cli.Run(context.Background(), []string{"verify-config", "-c", cfgPath}, deps)
	if err == nil {
		t.Fatalf("expected error when sing-box merge fails, got nil")
	}
	if !strings.Contains(err.Error(), "sing-box merge") {
		t.Fatalf("expected error mentioning sing-box merge, got: %v", err)
	}
}
