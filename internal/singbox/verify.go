package singbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"proxy-guard/internal/config"
	"proxy-guard/internal/sys"
)

type mergedDocument struct {
	Route        mergedRoute        `json:"route"`
	Outbounds    []guardOutbound    `json:"outbounds"`
	Experimental mergedExperimental `json:"experimental"`
}

type mergedRoute struct {
	Final string       `json:"final"`
	Rules []mergedRule `json:"rules"`
}

type mergedRule struct {
	Action      string            `json:"action"`
	IPisPrivate bool              `json:"ip_is_private"`
	Method      string            `json:"method"`
	Network     flexSlice[string] `json:"network"`
	Port        flexSlice[int]    `json:"port"`
	Protocol    flexSlice[string] `json:"protocol"`
	AuthUser    flexSlice[string] `json:"auth_user"`
	Outbound    string            `json:"outbound"`
}

type mergedExperimental struct {
	ClashAPI  mergedClashAPI  `json:"clash_api"`
	CacheFile cacheFileConfig `json:"cache_file"`
}

type mergedClashAPI struct {
	ExternalController string `json:"external_controller"`
	ExternalUI         string `json:"external_ui"`
	Secret             string `json:"secret"`
}

type flexSlice[T any] []T

func (f *flexSlice[T]) UnmarshalJSON(data []byte) error {
	var many []T
	if err := json.Unmarshal(data, &many); err == nil {
		*f = many
		return nil
	}
	var single T
	if err := json.Unmarshal(data, &single); err == nil {
		*f = []T{single}
		return nil
	}
	return fmt.Errorf("expected single value or slice, got %s", string(data))
}

// VerifyMerged invokes `sing-box merge` via runner and validates the resulting
// rule ordering, selector definitions, and Clash API security invariants.
func VerifyMerged(ctx context.Context, cfg *config.Config, runner sys.CommandRunner) error {
	raw, err := runSingBoxMerge(ctx, cfg, runner)
	if err != nil {
		return err
	}
	return ValidateMergedConfig(raw, cfg)
}

func runSingBoxMerge(ctx context.Context, cfg *config.Config, runner sys.CommandRunner) ([]byte, error) {
	tmpFile, err := os.CreateTemp("", "pg-merged-*.json")
	if err != nil {
		return nil, fmt.Errorf("create temp merged config path: %w", err)
	}
	tmpPath := tmpFile.Name()
	_ = tmpFile.Close()
	defer os.Remove(tmpPath)

	_, stderr, err := runner.Run(
		ctx,
		cfg.SingBox.Binary,
		"merge", tmpPath,
		"-c", cfg.SingBox.MainConfig,
		"-C", cfg.SingBox.ConfDir,
	)
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if msg != "" {
			return nil, fmt.Errorf("sing-box merge failed: %w: %s", err, msg)
		}
		return nil, fmt.Errorf("sing-box merge failed: %w", err)
	}

	raw, err := os.ReadFile(tmpPath)
	if err != nil {
		return nil, fmt.Errorf("read merged config: %w", err)
	}
	return raw, nil
}

func ValidateMergedConfig(raw []byte, cfg *config.Config) error {
	var doc mergedDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("parse merged sing-box config: %w", err)
	}
	if err := validateMergedRules(doc.Route.Rules, cfg); err != nil {
		return err
	}
	if doc.Route.Final != DirectOutboundTag {
		return fmt.Errorf("merged route.final must be %q (got %q) so unmatched traffic cannot fall into %q",
			DirectOutboundTag, doc.Route.Final, DenyOutboundTag)
	}
	if err := validateMergedOutbounds(doc.Outbounds, cfg.Users); err != nil {
		return err
	}
	if err := validateMergedExperimental(doc.Experimental); err != nil {
		return err
	}
	return nil
}

func validateMergedRules(rules []mergedRule, cfg *config.Config) error {
	if len(rules) == 0 {
		return errors.New("merged route.rules is empty")
	}
	if rules[0].Action != actionSniff {
		return fmt.Errorf("first merged route rule must have action=%s (got action=%q outbound=%q); main config may have prepended rules that shadow guardrails",
			actionSniff, rules[0].Action, rules[0].Outbound)
	}

	resolveIdx := -1
	privateDropIdx := -1
	port25Idx := -1
	btIdx := -1
	firstTerminalIdx := -1
	firstAuthUserIdx := -1
	userRuleIdx := make(map[string]int, len(cfg.Users))

	for i, r := range rules {
		if r.Action == actionResolve && resolveIdx == -1 {
			resolveIdx = i
		}
		if r.IPisPrivate && r.Action == actionReject {
			if r.Method != methodDrop {
				return fmt.Errorf("private IP guardrail rule at index %d must specify method=%s (got %q)", i, methodDrop, r.Method)
			}
			if privateDropIdx == -1 {
				privateDropIdx = i
			}
		}
		if r.Action == actionReject && slices.Contains(r.Port, portSMTP) && port25Idx == -1 {
			if !slices.Contains(r.Network, networkTCP) {
				return fmt.Errorf("port 25 guardrail rule at index %d must specify network=%s (got %v)", i, networkTCP, []string(r.Network))
			}
			port25Idx = i
		}
		if r.Action == actionReject && slices.Contains(r.Protocol, protocolBitTorrent) && btIdx == -1 {
			btIdx = i
		}
		if r.Outbound != "" && firstTerminalIdx == -1 {
			firstTerminalIdx = i
		}
		if len(r.AuthUser) > 0 {
			if firstAuthUserIdx == -1 {
				firstAuthUserIdx = i
			}
			for _, u := range r.AuthUser {
				if r.Outbound == SelectorTag(u) {
					if _, exists := userRuleIdx[u]; !exists {
						userRuleIdx[u] = i
					}
				}
			}
		}
	}

	if privateDropIdx == -1 {
		return errors.New("missing private IP reject rule with method=drop")
	}
	if port25Idx == -1 {
		return errors.New("missing TCP port 25 reject guardrail rule")
	}
	if btIdx == -1 {
		return errors.New("missing bittorrent reject guardrail rule")
	}

	if cfg.SingBox.EnableResolve {
		if resolveIdx == -1 || resolveIdx > privateDropIdx {
			return fmt.Errorf("enable_resolve is true: resolve rule (index %d) must appear after sniff and before private IP drop rule (index %d)",
				resolveIdx, privateDropIdx)
		}
	}

	if !(privateDropIdx < port25Idx && port25Idx < btIdx) {
		return fmt.Errorf("guardrail rules out of required order (sniff -> private drop -> TCP port 25 -> bittorrent): got private=%d, port25=%d, bittorrent=%d",
			privateDropIdx, port25Idx, btIdx)
	}

	if firstAuthUserIdx != -1 && firstAuthUserIdx < btIdx {
		return fmt.Errorf("guardrail rules must appear before all auth_user rules (auth_user at index %d, last guardrail at index %d)",
			firstAuthUserIdx, btIdx)
	}
	if firstTerminalIdx != -1 && firstTerminalIdx < btIdx {
		return fmt.Errorf("guardrail rules must appear before any terminal outbound rule (outbound rule at index %d, last guardrail at index %d)",
			firstTerminalIdx, btIdx)
	}

	for _, u := range cfg.Users {
		idx, ok := userRuleIdx[u.Name]
		if !ok {
			return fmt.Errorf("missing auth_user routing rule for user %q -> %s", u.Name, SelectorTag(u.Name))
		}
		if idx <= btIdx {
			return fmt.Errorf("auth_user rule for user %q (index %d) must appear after all guardrails (last guardrail at index %d)",
				u.Name, idx, btIdx)
		}
		// Ensure no earlier terminal outbound rule intercepts this user's traffic
		// before their auth_user -> sel-<user> rule is reached.
		for i := 0; i < idx; i++ {
			r := rules[i]
			if r.Outbound == "" {
				continue
			}
			if len(r.AuthUser) == 0 {
				return fmt.Errorf("terminal outbound rule at index %d (outbound=%q) shadows auth_user rule for user %q at index %d",
					i, r.Outbound, u.Name, idx)
			}
			if slices.Contains(r.AuthUser, u.Name) && r.Outbound != SelectorTag(u.Name) {
				return fmt.Errorf("earlier auth_user rule at index %d redirects user %q to %q instead of %q",
					i, u.Name, r.Outbound, SelectorTag(u.Name))
			}
		}
	}
	return nil
}

func validateMergedOutbounds(outbounds []guardOutbound, users []config.UserConfig) error {
	byTag := make(map[string]guardOutbound, len(outbounds))
	for _, ob := range outbounds {
		if ob.Tag == "" {
			continue
		}
		if _, exists := byTag[ob.Tag]; exists {
			return fmt.Errorf("duplicate outbound tag %q in merged sing-box config", ob.Tag)
		}
		byTag[ob.Tag] = ob
	}

	if _, ok := byTag[DirectOutboundTag]; !ok {
		return fmt.Errorf("missing %q outbound", DirectOutboundTag)
	}
	if _, ok := byTag[DenyOutboundTag]; !ok {
		return fmt.Errorf("missing %q outbound", DenyOutboundTag)
	}

	for _, u := range users {
		tag := SelectorTag(u.Name)
		sel, ok := byTag[tag]
		if !ok {
			return fmt.Errorf("missing selector outbound %q for user %q", tag, u.Name)
		}
		if sel.Type != outboundTypeSelector {
			return fmt.Errorf("outbound %q must have type=%s (got %q)", tag, outboundTypeSelector, sel.Type)
		}
		if sel.Default != DirectOutboundTag {
			return fmt.Errorf("selector %q must default to %q (got %q)", tag, DirectOutboundTag, sel.Default)
		}
		if !sel.InterruptExistConnections {
			return fmt.Errorf("selector %q must enable interrupt_exist_connections", tag)
		}
		if !slices.Contains(sel.Outbounds, DirectOutboundTag) || !slices.Contains(sel.Outbounds, DenyOutboundTag) {
			return fmt.Errorf("selector %q must include both %q and %q outbounds", tag, DirectOutboundTag, DenyOutboundTag)
		}
	}
	return nil
}

func validateMergedExperimental(exp mergedExperimental) error {
	if exp.ClashAPI.ExternalUI != "" {
		return errors.New("experimental.clash_api.external_ui must not be enabled")
	}
	if err := config.ValidateLoopbackController(exp.ClashAPI.ExternalController); err != nil {
		return fmt.Errorf("merged %w", err)
	}
	if len(exp.ClashAPI.Secret) < config.MinClashAPISecretBytes {
		return fmt.Errorf("merged experimental.clash_api.secret must be at least %d bytes (got %d)",
			config.MinClashAPISecretBytes, len(exp.ClashAPI.Secret))
	}
	if !exp.CacheFile.Enabled {
		return errors.New("experimental.cache_file must have enabled=true")
	}
	return nil
}
