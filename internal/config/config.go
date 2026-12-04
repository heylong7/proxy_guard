package config

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"

	"gopkg.in/yaml.v3"
)

type BillingMode string
type DenyOutboundType string
type Proto string
type LogSource string
type QuotaScope string
type QuotaAction string
type TCIngressMode string

const (
	BillingModeInPlusOut BillingMode = "in_plus_out"
	BillingModeMax       BillingMode = "max(in,out)"
	BillingModeOutOnly   BillingMode = "out_only"

	DenyOutboundSocks DenyOutboundType = "socks"
	DenyOutboundBlock DenyOutboundType = "block"

	ProtoTCP Proto = "tcp"
	ProtoUDP Proto = "udp"

	LogSourceFile     LogSource = "file"
	LogSourceJournald LogSource = "journald"

	QuotaScopeTotal   QuotaScope = "total"
	QuotaScopeInbound QuotaScope = "inbound"
	QuotaScopeUser    QuotaScope = "user"

	QuotaActionNotify  QuotaAction = "notify"
	QuotaActionAutoBan QuotaAction = "auto_ban"

	TCIngressIFB    TCIngressMode = "ifb"
	TCIngressPolice TCIngressMode = "police"

	DefaultDataDir           = "/var/lib/proxy-guard"
	DefaultLogFile           = "/var/log/sing-box/access.log"
	DefaultJournalUnit       = "sing-box"
	DefaultClashPollInterval = 2 * time.Second

	MinClashAPISecretBytes = 32
)

var MinSingBoxVersion = Semver{Major: 1, Minor: 11, Patch: 0}

type Semver struct {
	Major      int
	Minor      int
	Patch      int
	PreRelease string
}

func (s Semver) String() string {
	base := fmt.Sprintf("%d.%d.%d", s.Major, s.Minor, s.Patch)
	if s.PreRelease != "" {
		return base + "-" + s.PreRelease
	}
	return base
}

func (s Semver) AtLeast(min Semver) bool {
	if s.Major != min.Major {
		return s.Major > min.Major
	}
	if s.Minor != min.Minor {
		return s.Minor > min.Minor
	}
	return s.Patch >= min.Patch
}

func ParseSemver(raw string) (Semver, error) {
	v := strings.TrimPrefix(strings.TrimSpace(raw), "v")
	if v == "" {
		return Semver{}, errors.New("version must not be empty")
	}
	core, pre, _ := strings.Cut(v, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return Semver{}, fmt.Errorf("invalid version %q: expected semantic version major.minor.patch", raw)
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	patch, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || major < 0 || minor < 0 || patch < 0 {
		return Semver{}, fmt.Errorf("invalid version %q: non-numeric version components", raw)
	}
	return Semver{Major: major, Minor: minor, Patch: patch, PreRelease: pre}, nil
}

type Config struct {
	DataDir      string           `yaml:"data_dir"`
	WANInterface string           `yaml:"wan_interface"`
	SSHPort      int              `yaml:"ssh_port"`
	ProxyPorts []ProxyPort      `yaml:"proxy_ports"`
	Timezone   string           `yaml:"timezone"`
	Billing    BillingConfig    `yaml:"billing"`
	SingBox    SingBoxConfig    `yaml:"singbox"`
	ClashAPI   ClashAPIConfig   `yaml:"clash_api"`
	Telegram   TelegramConfig   `yaml:"telegram"`
	Backup     BackupConfig     `yaml:"backup"`
	LLM        LLMConfig        `yaml:"llm"`
	Thresholds ThresholdsConfig `yaml:"thresholds"`
	Quotas     []QuotaConfig    `yaml:"quotas"`
	TC         TCConfig         `yaml:"tc"`
	Relays     []RelayConfig    `yaml:"relays"`
	Users      []UserConfig     `yaml:"users"`

	location *time.Location
}

type TCConfig struct {
	IngressMode TCIngressMode   `yaml:"ingress_mode"`
	IFBDevice   string          `yaml:"ifb_device"`
	DefaultRate string          `yaml:"default_rate"`
	Limits      []TCLimitConfig `yaml:"limits"`
}

type TCLimitConfig struct {
	IP           string `yaml:"ip"`
	DownloadMbps int    `yaml:"download_mbps"`
	UploadMbps   int    `yaml:"upload_mbps"`
}

type QuotaConfig struct {
	Scope        QuotaScope  `yaml:"scope"`
	Target       string      `yaml:"target"`
	MonthlyBytes int64       `yaml:"monthly_bytes"`
	OnFull       QuotaAction `yaml:"on_full"`
}

type ProxyPort struct {
	Port  int   `yaml:"port"`
	Proto Proto `yaml:"proto"`
}

type BillingConfig struct {
	Mode     BillingMode `yaml:"mode"`
	ResetDay int         `yaml:"reset_day"`
}

type SingBoxConfig struct {
	Binary            string             `yaml:"binary"`
	MainConfig        string             `yaml:"main_config"`
	ConfDir           string             `yaml:"conf_dir"`
	GuardConfigOutput string             `yaml:"guard_config_output"`
	VersionPin        string             `yaml:"version_pin"`
	LogSource         LogSource          `yaml:"log_source"`
	LogFile           string             `yaml:"log_file"`
	JournalUnit       string             `yaml:"journal_unit"`
	EnableResolve     bool               `yaml:"enable_resolve"`
	DenyOutbound      DenyOutboundConfig `yaml:"deny_outbound"`

	versionPinSemver Semver
}

func (s *SingBoxConfig) VersionPinSemver() Semver {
	return s.versionPinSemver
}

type DenyOutboundConfig struct {
	Type       DenyOutboundType `yaml:"type"`
	Server     string           `yaml:"server"`
	ServerPort int              `yaml:"server_port"`
}

type ClashAPIConfig struct {
	ExternalController string        `yaml:"external_controller"`
	Secret             string        `yaml:"secret"`
	PollInterval       time.Duration `yaml:"poll_interval"`
}

type TelegramConfig struct {
	BotToken string  `yaml:"bot_token"`
	AdminIDs []int64 `yaml:"admin_ids"`
}

type BackupConfig struct {
	AgeRecipient string `yaml:"age_recipient"`
}

type LLMConfig struct {
	BaseURL         string `yaml:"base_url"`
	APIKey          string `yaml:"api_key"`
	Model           string `yaml:"model"`
	ReasoningEffort string `yaml:"reasoning_effort"`
	AllowDomains    bool   `yaml:"allow_domains"`
}

type ThresholdsConfig struct {
	Port25PerMin         int      `yaml:"port25_per_min"`
	MailSubmissionPerMin int      `yaml:"mail_submission_per_min"`
	PrivateIPPerMin      int      `yaml:"private_ip_per_min"`
	ActiveConnWarn       int      `yaml:"active_conn_warn"`
	ActiveConnHigh       int      `yaml:"active_conn_high"`
	SingleDomainPerMin   int      `yaml:"single_domain_per_min"`
	SingleDomainMinutes  int      `yaml:"single_domain_minutes"`
	DomainWhitelist      []string `yaml:"domain_whitelist"`
	Traffic15mWarnGB     int      `yaml:"traffic_15m_warn_gb"`
	Traffic15mHighGB     int      `yaml:"traffic_15m_high_gb"`
	AlertDedupMinutes    int      `yaml:"alert_dedup_minutes"`
}

type RelayConfig struct {
	Name      string   `yaml:"name"`
	IPs       []string `yaml:"ips"`
	Exclusive bool     `yaml:"exclusive"`
}

type UserConfig struct {
	Name string `yaml:"name"`
}

func (c *Config) Location() *time.Location {
	return c.location
}

func LoadFile(path string) (*Config, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat config file: %w", err)
	}
	if err := checkFilePermissions(info); err != nil {
		return nil, err
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file: %w", err)
	}
	return Parse(data)
}

func Parse(data []byte) (*Config, error) {
	cfg := Config{
		LLM: LLMConfig{
			AllowDomains: true,
		},
	}
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse config yaml: %w", err)
	}
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func ValidateFileMode(mode fs.FileMode) error {
	perm := mode.Perm()
	if perm&0o077 != 0 {
		return fmt.Errorf("config file permissions %04o are too permissive; expected 0600 or stricter", perm)
	}
	return nil
}

func ValidateLoopbackController(controller string) error {
	host, portStr, err := net.SplitHostPort(controller)
	if err != nil {
		return fmt.Errorf("invalid clash_api.external_controller %q: %w", controller, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid clash_api.external_controller port %q", portStr)
	}
	if !isLoopbackHost(host) {
		return fmt.Errorf("clash_api.external_controller host %q must be a loopback address", host)
	}
	return nil
}

func (c *Config) applyDefaults() {
	if strings.TrimSpace(c.DataDir) == "" {
		c.DataDir = DefaultDataDir
	}
	if strings.TrimSpace(c.WANInterface) == "" {
		c.WANInterface = "eth0"
	}
	if c.ClashAPI.ExternalController == "" {
		c.ClashAPI.ExternalController = "127.0.0.1:9090"
	}
	if c.ClashAPI.PollInterval == 0 {
		c.ClashAPI.PollInterval = DefaultClashPollInterval
	}
	if strings.TrimSpace(c.SingBox.Binary) == "" {
		c.SingBox.Binary = "sing-box"
	}
	if c.SingBox.LogSource == "" {
		c.SingBox.LogSource = LogSourceFile
	}
	if c.SingBox.LogSource == LogSourceFile && strings.TrimSpace(c.SingBox.LogFile) == "" {
		c.SingBox.LogFile = DefaultLogFile
	}
	if c.SingBox.LogSource == LogSourceJournald && strings.TrimSpace(c.SingBox.JournalUnit) == "" {
		c.SingBox.JournalUnit = DefaultJournalUnit
	}
	if c.SingBox.DenyOutbound.Type == "" {
		c.SingBox.DenyOutbound.Type = DenyOutboundSocks
		if c.SingBox.DenyOutbound.Server == "" {
			c.SingBox.DenyOutbound.Server = "127.0.0.1"
		}
		if c.SingBox.DenyOutbound.ServerPort == 0 {
			c.SingBox.DenyOutbound.ServerPort = 1
		}
	}
	applyThresholdDefaults(&c.Thresholds)
	if c.TC.IngressMode == "" {
		c.TC.IngressMode = TCIngressIFB
	}
	if strings.TrimSpace(c.TC.IFBDevice) == "" {
		c.TC.IFBDevice = "ifb0"
	}
	if strings.TrimSpace(c.TC.DefaultRate) == "" {
		c.TC.DefaultRate = "1000mbit"
	}
}

func applyThresholdDefaults(t *ThresholdsConfig) {
	if t.Port25PerMin == 0 {
		t.Port25PerMin = 5
	}
	if t.MailSubmissionPerMin == 0 {
		t.MailSubmissionPerMin = 30
	}
	if t.PrivateIPPerMin == 0 {
		t.PrivateIPPerMin = 100
	}
	if t.ActiveConnWarn == 0 {
		t.ActiveConnWarn = 300
	}
	if t.ActiveConnHigh == 0 {
		t.ActiveConnHigh = 800
	}
	if t.SingleDomainPerMin == 0 {
		t.SingleDomainPerMin = 180
	}
	if t.SingleDomainMinutes == 0 {
		t.SingleDomainMinutes = 2
	}
	if t.Traffic15mWarnGB == 0 {
		t.Traffic15mWarnGB = 15
	}
	if t.Traffic15mHighGB == 0 {
		t.Traffic15mHighGB = 40
	}
	if t.AlertDedupMinutes == 0 {
		t.AlertDedupMinutes = 10
	}
}

func (c *Config) Validate() error {
	if err := c.validatePorts(); err != nil {
		return err
	}
	if err := c.validateTimezoneAndBilling(); err != nil {
		return err
	}
	if err := c.validateSingBox(); err != nil {
		return err
	}
	if err := c.validateClashAPI(); err != nil {
		return err
	}
	if err := c.validateSecretsAndIntegrations(); err != nil {
		return err
	}
	if err := c.validateThresholds(); err != nil {
		return err
	}
	if err := c.validateQuotas(); err != nil {
		return err
	}
	if err := c.validateTC(); err != nil {
		return err
	}
	if err := c.validateRelays(); err != nil {
		return err
	}
	if err := c.validateUsers(); err != nil {
		return err
	}
	return nil
}

func (c *Config) validatePorts() error {
	if c.SSHPort < 1 || c.SSHPort > 65535 {
		return fmt.Errorf("invalid ssh_port %d: must be between 1 and 65535", c.SSHPort)
	}
	if len(c.ProxyPorts) == 0 {
		return errors.New("proxy_ports must not be empty")
	}

	seen := make(map[ProxyPort]struct{}, len(c.ProxyPorts))
	for i, pp := range c.ProxyPorts {
		if pp.Port < 1 || pp.Port > 65535 {
			return fmt.Errorf("invalid proxy_ports entry port %d: must be between 1 and 65535", pp.Port)
		}
		if pp.Port == c.SSHPort {
			return fmt.Errorf("proxy_ports must not include ssh_port (%d)", c.SSHPort)
		}
		proto := Proto(strings.ToLower(string(pp.Proto)))
		if proto != ProtoTCP && proto != ProtoUDP {
			return fmt.Errorf("invalid proxy_ports proto %q: must be tcp or udp", pp.Proto)
		}
		c.ProxyPorts[i].Proto = proto
		key := ProxyPort{Port: pp.Port, Proto: proto}
		if _, exists := seen[key]; exists {
			return fmt.Errorf("duplicate proxy_ports entry %d/%s", pp.Port, proto)
		}
		seen[key] = struct{}{}
	}
	return nil
}

func (c *Config) validateTimezoneAndBilling() error {
	if strings.TrimSpace(c.Timezone) == "" {
		return errors.New("timezone must not be empty")
	}
	loc, err := time.LoadLocation(c.Timezone)
	if err != nil {
		return fmt.Errorf("invalid timezone %q: %w", c.Timezone, err)
	}
	c.location = loc

	switch c.Billing.Mode {
	case BillingModeInPlusOut, BillingModeMax, BillingModeOutOnly:
	default:
		return fmt.Errorf("invalid billing.mode %q: must be one of %s, %s, %s",
			c.Billing.Mode, BillingModeInPlusOut, BillingModeMax, BillingModeOutOnly)
	}

	if c.Billing.ResetDay < 1 || c.Billing.ResetDay > 28 {
		return fmt.Errorf("invalid billing.reset_day %d: must be between 1 and 28", c.Billing.ResetDay)
	}
	return nil
}

func (c *Config) validateSingBox() error {
	if strings.TrimSpace(c.SingBox.MainConfig) == "" {
		return errors.New("singbox.main_config must not be empty")
	}
	if strings.TrimSpace(c.SingBox.ConfDir) == "" {
		return errors.New("singbox.conf_dir must not be empty")
	}
	if strings.TrimSpace(c.SingBox.GuardConfigOutput) == "" {
		return errors.New("singbox.guard_config_output must not be empty")
	}
	pinVer, err := validateVersionPin(c.SingBox.VersionPin)
	if err != nil {
		return err
	}
	c.SingBox.versionPinSemver = pinVer

	switch c.SingBox.LogSource {
	case LogSourceFile:
		if strings.TrimSpace(c.SingBox.LogFile) == "" {
			return errors.New("singbox.log_file must not be empty when log_source is file")
		}
	case LogSourceJournald:
	default:
		return fmt.Errorf("invalid singbox.log_source %q: must be %s or %s",
			c.SingBox.LogSource, LogSourceFile, LogSourceJournald)
	}

	switch c.SingBox.DenyOutbound.Type {
	case DenyOutboundSocks:
		if strings.TrimSpace(c.SingBox.DenyOutbound.Server) == "" {
			return errors.New("singbox.deny_outbound.server must not be empty for socks outbound")
		}
		if c.SingBox.DenyOutbound.ServerPort < 1 || c.SingBox.DenyOutbound.ServerPort > 65535 {
			return fmt.Errorf("invalid singbox.deny_outbound.server_port %d", c.SingBox.DenyOutbound.ServerPort)
		}
	case DenyOutboundBlock:
	default:
		return fmt.Errorf("invalid singbox.deny_outbound.type %q: must be socks or block", c.SingBox.DenyOutbound.Type)
	}
	return nil
}

func validateVersionPin(raw string) (Semver, error) {
	if strings.TrimSpace(raw) == "" {
		return Semver{}, errors.New("singbox.version_pin must not be empty")
	}
	ver, err := ParseSemver(raw)
	if err != nil {
		return Semver{}, fmt.Errorf("invalid singbox.version_pin %q: %w", raw, err)
	}
	if !ver.AtLeast(MinSingBoxVersion) {
		return Semver{}, fmt.Errorf("invalid singbox.version_pin %q: sing-box version must be >= %s", raw, MinSingBoxVersion)
	}
	return ver, nil
}

func (c *Config) validateClashAPI() error {
	if err := ValidateLoopbackController(c.ClashAPI.ExternalController); err != nil {
		return err
	}
	if c.ClashAPI.Secret != "" && len(c.ClashAPI.Secret) < MinClashAPISecretBytes {
		return fmt.Errorf("clash_api.secret must be at least %d bytes when configured (got %d)",
			MinClashAPISecretBytes, len(c.ClashAPI.Secret))
	}
	if c.ClashAPI.PollInterval <= 0 {
		return fmt.Errorf("clash_api.poll_interval must be positive (got %s)", c.ClashAPI.PollInterval)
	}
	return nil
}

func (c *Config) validateSecretsAndIntegrations() error {
	if len(c.Telegram.AdminIDs) > 0 {
		seen := make(map[int64]struct{}, len(c.Telegram.AdminIDs))
		for _, id := range c.Telegram.AdminIDs {
			if id <= 0 {
				return fmt.Errorf("invalid telegram.admin_ids entry %d: must be positive", id)
			}
			if _, exists := seen[id]; exists {
				return fmt.Errorf("duplicate telegram.admin_ids entry %d", id)
			}
			seen[id] = struct{}{}
		}
	}
	if c.Telegram.BotToken != "" && len(c.Telegram.AdminIDs) == 0 {
		return errors.New("telegram.admin_ids must not be empty when telegram.bot_token is configured")
	}

	if c.Backup.AgeRecipient != "" {
		if !strings.HasPrefix(c.Backup.AgeRecipient, "age1") || strings.ContainsAny(c.Backup.AgeRecipient, " \t\r\n") {
			return fmt.Errorf("invalid backup.age_recipient %q: must be an age1 public key", c.Backup.AgeRecipient)
		}
	}

	if c.LLM.BaseURL != "" || c.LLM.APIKey != "" || c.LLM.Model != "" || c.LLM.ReasoningEffort != "" {
		u, err := url.Parse(c.LLM.BaseURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("invalid llm.base_url %q: must be a valid http/https URL", c.LLM.BaseURL)
		}
		if strings.TrimSpace(c.LLM.APIKey) == "" {
			return errors.New("llm.api_key must not be empty when llm is configured")
		}
		if strings.TrimSpace(c.LLM.Model) == "" {
			return errors.New("llm.model must not be empty when llm is configured")
		}
		if effort := strings.ToLower(strings.TrimSpace(c.LLM.ReasoningEffort)); effort != "" {
			switch effort {
			case "none", "minimal", "low", "medium", "high", "xhigh", "max":
				c.LLM.ReasoningEffort = effort
			default:
				return fmt.Errorf("invalid llm.reasoning_effort %q: must be one of none, minimal, low, medium, high, xhigh, max", c.LLM.ReasoningEffort)
			}
		}
	}
	return nil
}

func (c *Config) validateThresholds() error {
	t := c.Thresholds
	checks := []struct {
		name string
		val  int
	}{
		{"thresholds.port25_per_min", t.Port25PerMin},
		{"thresholds.mail_submission_per_min", t.MailSubmissionPerMin},
		{"thresholds.private_ip_per_min", t.PrivateIPPerMin},
		{"thresholds.active_conn_warn", t.ActiveConnWarn},
		{"thresholds.active_conn_high", t.ActiveConnHigh},
		{"thresholds.single_domain_per_min", t.SingleDomainPerMin},
		{"thresholds.single_domain_minutes", t.SingleDomainMinutes},
		{"thresholds.traffic_15m_warn_gb", t.Traffic15mWarnGB},
		{"thresholds.traffic_15m_high_gb", t.Traffic15mHighGB},
		{"thresholds.alert_dedup_minutes", t.AlertDedupMinutes},
	}
	for _, chk := range checks {
		if chk.val <= 0 {
			return fmt.Errorf("invalid %s %d: must be positive", chk.name, chk.val)
		}
	}
	if t.ActiveConnHigh < t.ActiveConnWarn {
		return fmt.Errorf("thresholds.active_conn_high (%d) must be >= active_conn_warn (%d)",
			t.ActiveConnHigh, t.ActiveConnWarn)
	}
	if t.Traffic15mHighGB < t.Traffic15mWarnGB {
		return fmt.Errorf("thresholds.traffic_15m_high_gb (%d) must be >= traffic_15m_warn_gb (%d)",
			t.Traffic15mHighGB, t.Traffic15mWarnGB)
	}
	return nil
}

func ValidateQuotaConfig(q QuotaConfig) error {
	switch q.Scope {
	case QuotaScopeTotal, QuotaScopeInbound, QuotaScopeUser:
	default:
		return fmt.Errorf("invalid quota scope %q: must be total, inbound, or user", q.Scope)
	}
	if q.Scope != QuotaScopeTotal && strings.TrimSpace(q.Target) == "" {
		return fmt.Errorf("quota target must not be empty for scope %q", q.Scope)
	}
	if q.MonthlyBytes <= 0 {
		return fmt.Errorf("invalid quota monthly_bytes %d: must be positive", q.MonthlyBytes)
	}
	switch q.OnFull {
	case QuotaActionNotify, QuotaActionAutoBan:
	default:
		return fmt.Errorf("invalid quota on_full %q: must be notify or auto_ban", q.OnFull)
	}
	return nil
}

func (c *Config) validateQuotas() error {
	for _, q := range c.Quotas {
		if err := ValidateQuotaConfig(q); err != nil {
			return err
		}
	}
	return nil
}

func (c *Config) validateTC() error {
	switch c.TC.IngressMode {
	case TCIngressIFB, TCIngressPolice:
	default:
		return fmt.Errorf("invalid tc.ingress_mode %q: must be ifb or police", c.TC.IngressMode)
	}
	for _, l := range c.TC.Limits {
		if _, err := netip.ParseAddr(strings.TrimSpace(l.IP)); err != nil {
			return fmt.Errorf("invalid tc limit IP %q: %w", l.IP, err)
		}
		if l.DownloadMbps < 0 || l.UploadMbps < 0 || (l.DownloadMbps == 0 && l.UploadMbps == 0) {
			return fmt.Errorf("invalid tc limit rates for %s: download=%d upload=%d", l.IP, l.DownloadMbps, l.UploadMbps)
		}
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr.IsLoopback()
}

func (c *Config) validateRelays() error {
	seenNames := make(map[string]struct{}, len(c.Relays))
	seenIPs := make(map[netip.Addr]string)
	for _, r := range c.Relays {
		name := strings.TrimSpace(r.Name)
		if name == "" {
			return errors.New("relay name must not be empty")
		}
		if _, exists := seenNames[name]; exists {
			return fmt.Errorf("duplicate relay name %q", name)
		}
		seenNames[name] = struct{}{}
		for _, rawIP := range r.IPs {
			addr, err := netip.ParseAddr(rawIP)
			if err != nil {
				return fmt.Errorf("invalid relay IP %q in relay %q: %w", rawIP, name, err)
			}
			addr = addr.Unmap()
			if owner, exists := seenIPs[addr]; exists {
				return fmt.Errorf("duplicate relay IP %s (assigned to %q and %q)", addr, owner, name)
			}
			seenIPs[addr] = name
		}
	}
	return nil
}

func (c *Config) validateUsers() error {
	if len(c.Users) == 0 {
		return errors.New("users must not be empty")
	}
	seen := make(map[string]struct{}, len(c.Users))
	for _, u := range c.Users {
		if !isValidUserName(u.Name) {
			return fmt.Errorf("invalid user name %q: must be non-empty and contain only letters, digits, '-', '_', or '.'", u.Name)
		}
		if _, exists := seen[u.Name]; exists {
			return fmt.Errorf("duplicate user %q", u.Name)
		}
		seen[u.Name] = struct{}{}
	}
	return nil
}

func isValidUserName(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		isLetter := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
		isDigit := r >= '0' && r <= '9'
		isAllowedPunct := r == '-' || r == '_' || r == '.'
		if !isLetter && !isDigit && !isAllowedPunct {
			return false
		}
	}
	return true
}
