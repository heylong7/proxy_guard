package config_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"proxy-guard/internal/config"
)

const validConfigYAML = `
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
  main_config: /etc/sing-box/config.json
  conf_dir: /etc/sing-box/conf
  guard_config_output: /etc/sing-box/conf/00-pg-guard.json
  version_pin: "1.11.4"
clash_api:
  external_controller: 127.0.0.1:9090
  secret: "0123456789abcdef0123456789abcdef"
telegram:
  bot_token: "123456:ABCDEF-token"
  admin_ids: [10001]
backup:
  age_recipient: "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
llm:
  base_url: "https://api.openai.com/v1"
  api_key: "sk-test-key"
  model: "gpt-4o-mini"
  allow_domains: false
thresholds:
  port25_per_min: 5
  mail_submission_per_min: 30
  private_ip_per_min: 100
  active_conn_warn: 300
  active_conn_high: 800
  single_domain_per_min: 180
  single_domain_minutes: 2
  domain_whitelist: ["cloudflare.com", "googlevideo.com"]
  traffic_15m_warn_gb: 15
  traffic_15m_high_gb: 40
  alert_dedup_minutes: 10
relays:
  - name: 中转A
    ips: ["10.0.0.1"]
    exclusive: false
  - name: 中转B
    ips: ["2001:db8::1"]
    exclusive: true
users:
  - name: u1
  - name: u2
`

func writeTempConfig(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}
	return path
}

func TestLoadFileValidConfig(t *testing.T) {
	path := writeTempConfig(t, validConfigYAML)

	cfg, err := config.LoadFile(path)
	if err != nil {
		t.Fatalf("expected valid config to load, got error: %v", err)
	}

	if cfg.SSHPort != 8086 {
		t.Fatalf("expected ssh_port 8086, got %d", cfg.SSHPort)
	}
	if len(cfg.ProxyPorts) != 2 {
		t.Fatalf("expected 2 proxy_ports, got %d", len(cfg.ProxyPorts))
	}
	if cfg.Timezone != "Asia/Shanghai" || cfg.Location() == nil {
		t.Fatalf("expected valid Asia/Shanghai location, got timezone=%q loc=%v", cfg.Timezone, cfg.Location())
	}
	if cfg.SingBox.DenyOutbound.Type != config.DenyOutboundSocks || cfg.SingBox.DenyOutbound.Server != "127.0.0.1" || cfg.SingBox.DenyOutbound.ServerPort != 1 {
		t.Fatalf("expected default deny_outbound socks 127.0.0.1:1, got %+v", cfg.SingBox.DenyOutbound)
	}
	if cfg.Thresholds.ActiveConnWarn != 300 || cfg.Thresholds.Traffic15mHighGB != 40 {
		t.Fatalf("unexpected thresholds: %+v", cfg.Thresholds)
	}
	if len(cfg.Users) != 2 || cfg.Users[0].Name != "u1" || cfg.Users[1].Name != "u2" {
		t.Fatalf("unexpected users: %+v", cfg.Users)
	}
	if cfg.LLM.AllowDomains {
		t.Fatalf("expected explicit allow_domains: false to stay false")
	}
}

func TestLLMAllowDomainsDefaultsToTrue(t *testing.T) {
	omitted := strings.Replace(validConfigYAML, "  allow_domains: false\n", "", 1)
	cfg, err := config.Parse([]byte(omitted))
	if err != nil {
		t.Fatalf("parse config with omitted allow_domains: %v", err)
	}
	if !cfg.LLM.AllowDomains {
		t.Fatalf("expected llm.allow_domains to default to true when omitted")
	}

	explicitTrue := strings.Replace(validConfigYAML, "  allow_domains: false\n", "  allow_domains: true\n", 1)
	cfgTrue, err := config.Parse([]byte(explicitTrue))
	if err != nil {
		t.Fatalf("parse config with explicit allow_domains=true: %v", err)
	}
	if !cfgTrue.LLM.AllowDomains {
		t.Fatalf("expected llm.allow_domains to be true when explicitly set")
	}
}

func TestLoadFileRejectsInvalidConfigs(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(string) string
		wantErr string
	}{
		{
			name: "ssh_port mixed into proxy_ports",
			mutate: func(s string) string {
				return strings.Replace(s, "port: 443", "port: 8086", 1)
			},
			wantErr: "ssh_port",
		},
		{
			name: "missing ssh_port",
			mutate: func(s string) string {
				return strings.Replace(s, "ssh_port: 8086", "ssh_port: 0", 1)
			},
			wantErr: "ssh_port",
		},
		{
			name: "empty proxy_ports",
			mutate: func(s string) string {
				return strings.Replace(s, "proxy_ports:\n  - port: 443\n    proto: tcp\n  - port: 8443\n    proto: udp", "proxy_ports: []", 1)
			},
			wantErr: "proxy_ports",
		},
		{
			name: "invalid proxy_port proto",
			mutate: func(s string) string {
				return strings.Replace(s, "proto: udp", "proto: icmp", 1)
			},
			wantErr: "proto",
		},
		{
			name: "invalid timezone",
			mutate: func(s string) string {
				return strings.Replace(s, "timezone: Asia/Shanghai", "timezone: Mars/Olympus", 1)
			},
			wantErr: "timezone",
		},
		{
			name: "invalid billing mode",
			mutate: func(s string) string {
				return strings.Replace(s, "mode: in_plus_out", "mode: unlimited", 1)
			},
			wantErr: "billing.mode",
		},
		{
			name: "invalid billing reset_day",
			mutate: func(s string) string {
				return strings.Replace(s, "reset_day: 1", "reset_day: 31", 1)
			},
			wantErr: "billing.reset_day",
		},
		{
			name: "missing version_pin",
			mutate: func(s string) string {
				return strings.Replace(s, `version_pin: "1.11.4"`, `version_pin: ""`, 1)
			},
			wantErr: "version_pin",
		},
		{
			name: "version_pin below 1.11",
			mutate: func(s string) string {
				return strings.Replace(s, `version_pin: "1.11.4"`, `version_pin: "1.10.9"`, 1)
			},
			wantErr: "version_pin",
		},
		{
			name: "duplicate username",
			mutate: func(s string) string {
				return strings.Replace(s, "name: u2", "name: u1", 1)
			},
			wantErr: "duplicate user",
		},
		{
			name: "unsafe username with slash",
			mutate: func(s string) string {
				return strings.Replace(s, "name: u2", "name: u2/bad", 1)
			},
			wantErr: "invalid user name",
		},
		{
			name: "empty users",
			mutate: func(s string) string {
				return strings.Replace(s, "users:\n  - name: u1\n  - name: u2", "users: []", 1)
			},
			wantErr: "users",
		},
		{
			name: "non-loopback clash_api controller",
			mutate: func(s string) string {
				return strings.Replace(s, "external_controller: 127.0.0.1:9090", "external_controller: 0.0.0.0:9090", 1)
			},
			wantErr: "loopback",
		},
		{
			name: "short clash_api secret",
			mutate: func(s string) string {
				return strings.Replace(s, `secret: "0123456789abcdef0123456789abcdef"`, `secret: "too-short"`, 1)
			},
			wantErr: "secret",
		},
		{
			name: "telegram token without admin_ids",
			mutate: func(s string) string {
				return strings.Replace(s, "admin_ids: [10001]", "admin_ids: []", 1)
			},
			wantErr: "admin_ids",
		},
		{
			name: "invalid age_recipient",
			mutate: func(s string) string {
				return strings.Replace(s, `age_recipient: "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"`, `age_recipient: "not-an-age-key"`, 1)
			},
			wantErr: "age_recipient",
		},
		{
			name: "llm configured without model",
			mutate: func(s string) string {
				return strings.Replace(s, `model: "gpt-4o-mini"`, `model: ""`, 1)
			},
			wantErr: "llm.model",
		},
		{
			name: "active_conn_high below warn",
			mutate: func(s string) string {
				return strings.Replace(s, "active_conn_high: 800", "active_conn_high: 100", 1)
			},
			wantErr: "active_conn_high",
		},
		{
			name: "duplicate relay IP across relays",
			mutate: func(s string) string {
				return strings.Replace(s, `ips: ["2001:db8::1"]`, `ips: ["10.0.0.1"]`, 1)
			},
			wantErr: "duplicate relay IP",
		},
		{
			name: "missing guard_config_output",
			mutate: func(s string) string {
				return strings.Replace(s, "guard_config_output: /etc/sing-box/conf/00-pg-guard.json", "guard_config_output: \"\"", 1)
			},
			wantErr: "guard_config_output",
		},
		{
			name: "invalid singbox log_source",
			mutate: func(s string) string {
				return strings.Replace(s, `version_pin: "1.11.4"`, "version_pin: \"1.11.4\"\n  log_source: syslog", 1)
			},
			wantErr: "log_source",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeTempConfig(t, tc.mutate(validConfigYAML))
			_, err := config.LoadFile(path)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantErr)) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantErr, err)
			}
		})
	}
}

func TestValidateFileMode(t *testing.T) {
	allowed := []fs.FileMode{0o600, 0o400}
	for _, mode := range allowed {
		if err := config.ValidateFileMode(mode); err != nil {
			t.Fatalf("expected mode %04o to be allowed, got: %v", mode, err)
		}
	}

	rejected := []fs.FileMode{0o644, 0o640, 0o604, 0o660, 0o777}
	for _, mode := range rejected {
		if err := config.ValidateFileMode(mode); err == nil {
			t.Fatalf("expected mode %04o to be rejected", mode)
		}
	}
}
