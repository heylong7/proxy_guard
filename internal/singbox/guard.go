package singbox

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"proxy-guard/internal/config"
)

const (
	DirectOutboundTag    = "direct"
	DenyOutboundTag      = "pg-deny"
	SelectorPrefix       = "sel-"
	outboundTypeSelector = "selector"

	actionSniff        = "sniff"
	actionResolve      = "resolve"
	actionReject       = "reject"
	methodDrop         = "drop"
	networkTCP         = "tcp"
	protocolBitTorrent = "bittorrent"
	portSMTP           = 25
)

func SelectorTag(user string) string {
	return SelectorPrefix + user
}

type cacheFileConfig struct {
	Enabled bool `json:"enabled"`
}

type guardDocument struct {
	Route        guardRoute        `json:"route"`
	Outbounds    []guardOutbound   `json:"outbounds"`
	Experimental guardExperimental `json:"experimental"`
}

type guardRoute struct {
	Final string      `json:"final"`
	Rules []guardRule `json:"rules"`
}

type guardRule struct {
	Action      string   `json:"action,omitempty"`
	IPisPrivate bool     `json:"ip_is_private,omitempty"`
	Method      string   `json:"method,omitempty"`
	Network     string   `json:"network,omitempty"`
	Port        []int    `json:"port,omitempty"`
	Protocol    []string `json:"protocol,omitempty"`
	AuthUser    []string `json:"auth_user,omitempty"`
	Outbound    string   `json:"outbound,omitempty"`
}

type guardOutbound struct {
	Type                      string   `json:"type"`
	Tag                       string   `json:"tag"`
	Server                    string   `json:"server,omitempty"`
	ServerPort                int      `json:"server_port,omitempty"`
	Outbounds                 []string `json:"outbounds,omitempty"`
	Default                   string   `json:"default,omitempty"`
	InterruptExistConnections bool     `json:"interrupt_exist_connections,omitempty"`
}

type guardExperimental struct {
	ClashAPI  guardClashAPI   `json:"clash_api"`
	CacheFile cacheFileConfig `json:"cache_file"`
}

type guardClashAPI struct {
	ExternalController string `json:"external_controller"`
	Secret             string `json:"secret"`
}

// GenerateGuardConfig builds the sing-box 00-pg-guard.json payload from cfg.
// It returns the formatted JSON bytes, the Clash API secret used, and whether
// the secret was freshly generated.
func GenerateGuardConfig(cfg *config.Config) ([]byte, string, bool, error) {
	secret := cfg.ClashAPI.Secret
	generatedSecret := false
	if secret == "" {
		raw := make([]byte, config.MinClashAPISecretBytes)
		if _, err := rand.Read(raw); err != nil {
			return nil, "", false, fmt.Errorf("generate random clash_api secret: %w", err)
		}
		secret = hex.EncodeToString(raw)
		generatedSecret = true
	}

	rules := make([]guardRule, 0, 5+len(cfg.Users))
	rules = append(rules, guardRule{Action: actionSniff})
	if cfg.SingBox.EnableResolve {
		rules = append(rules, guardRule{Action: actionResolve})
	}
	rules = append(rules,
		guardRule{IPisPrivate: true, Action: actionReject, Method: methodDrop},
		guardRule{Network: networkTCP, Port: []int{portSMTP}, Action: actionReject},
		guardRule{Protocol: []string{protocolBitTorrent}, Action: actionReject},
	)
	for _, u := range cfg.Users {
		rules = append(rules, guardRule{
			AuthUser: []string{u.Name},
			Outbound: SelectorTag(u.Name),
		})
	}

	outbounds := make([]guardOutbound, 0, 2+len(cfg.Users))
	if !mainConfigHasOutboundTag(cfg.SingBox.MainConfig, DirectOutboundTag) {
		outbounds = append(outbounds, guardOutbound{
			Type: DirectOutboundTag,
			Tag:  DirectOutboundTag,
		})
	}
	if cfg.SingBox.DenyOutbound.Type == config.DenyOutboundBlock {
		outbounds = append(outbounds, guardOutbound{
			Type: string(config.DenyOutboundBlock),
			Tag:  DenyOutboundTag,
		})
	} else {
		outbounds = append(outbounds, guardOutbound{
			Type:       string(config.DenyOutboundSocks),
			Tag:        DenyOutboundTag,
			Server:     cfg.SingBox.DenyOutbound.Server,
			ServerPort: cfg.SingBox.DenyOutbound.ServerPort,
		})
	}
	for _, u := range cfg.Users {
		outbounds = append(outbounds, guardOutbound{
			Type:                      outboundTypeSelector,
			Tag:                       SelectorTag(u.Name),
			Outbounds:                 []string{DirectOutboundTag, DenyOutboundTag},
			Default:                   DirectOutboundTag,
			InterruptExistConnections: true,
		})
	}

	doc := guardDocument{
		Route:     guardRoute{Final: DirectOutboundTag, Rules: rules},
		Outbounds: outbounds,
		Experimental: guardExperimental{
			ClashAPI: guardClashAPI{
				ExternalController: cfg.ClashAPI.ExternalController,
				Secret:             secret,
			},
			CacheFile: cacheFileConfig{
				Enabled: true,
			},
		},
	}

	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, "", false, fmt.Errorf("marshal guard config: %w", err)
	}
	data = append(data, '\n')
	return data, secret, generatedSecret, nil
}

func WriteGuardConfig(cfg *config.Config) (secret string, generated bool, err error) {
	data, secret, generated, err := GenerateGuardConfig(cfg)
	if err != nil {
		return "", false, err
	}

	outPath := cfg.SingBox.GuardConfigOutput
	if err := os.MkdirAll(filepath.Dir(outPath), 0o750); err != nil {
		return "", false, fmt.Errorf("create guard config directory: %w", err)
	}
	if err := os.WriteFile(outPath, data, 0o600); err != nil {
		return "", false, fmt.Errorf("write guard config: %w", err)
	}
	return secret, generated, nil
}

func mainConfigHasOutboundTag(mainConfigPath, tag string) bool {
	if mainConfigPath == "" {
		return false
	}
	raw, err := os.ReadFile(mainConfigPath)
	if err != nil {
		return false
	}
	var doc struct {
		Outbounds []struct {
			Tag string `json:"tag"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return false
	}
	for _, ob := range doc.Outbounds {
		if ob.Tag == tag {
			return true
		}
	}
	return false
}
