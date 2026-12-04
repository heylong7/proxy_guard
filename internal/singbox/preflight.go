package singbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"proxy-guard/internal/config"
	"proxy-guard/internal/sys"
)

const requiredClashAPITag = "with_clash_api"

var requiredSystemTools = []string{"ufw", "conntrack", "tc"}

type PreflightResult struct {
	SingBoxVersion string
	Warnings       []string
}

type mergedLogConfig struct {
	Disabled  bool   `json:"disabled"`
	Level     string `json:"level"`
	Output    string `json:"output"`
	Timestamp bool   `json:"timestamp"`
}

type loadedConfigFile struct {
	Path string
	Raw  []byte
}

func RunPreflight(ctx context.Context, cfg *config.Config, runner sys.CommandRunner, lookPath func(string) (string, error)) (*PreflightResult, error) {
	result := &PreflightResult{}

	ver, tags, err := checkSingBoxVersion(ctx, cfg.SingBox.Binary, runner)
	if err != nil {
		return nil, err
	}
	result.SingBoxVersion = ver.String()
	if !ver.AtLeast(config.MinSingBoxVersion) {
		return nil, fmt.Errorf("sing-box version %s is unsupported: require >= %s", ver, config.MinSingBoxVersion)
	}
	if !slices.Contains(tags, requiredClashAPITag) {
		return nil, fmt.Errorf("sing-box build tags %v missing required tag %q", tags, requiredClashAPITag)
	}
	pinVer := cfg.SingBox.VersionPinSemver()
	if ver != pinVer {
		result.Warnings = append(result.Warnings,
			fmt.Sprintf("sing-box version mismatch: running %s, config version_pin is %s", ver, pinVer))
	}

	if err := checkRequiredTools(lookPath); err != nil {
		return nil, err
	}

	files, err := loadSingBoxConfigFiles(cfg)
	if err != nil {
		return nil, err
	}
	if err := scanDeprecatedFields(files); err != nil {
		return nil, err
	}

	mergedRaw, err := runSingBoxMerge(ctx, cfg, runner)
	if err != nil {
		return nil, err
	}
	if err := validateMergedLog(mergedRaw, cfg); err != nil {
		return nil, err
	}
	if err := ValidateMergedConfig(mergedRaw, cfg); err != nil {
		return nil, err
	}

	return result, nil
}

func checkSingBoxVersion(ctx context.Context, binary string, runner sys.CommandRunner) (config.Semver, []string, error) {
	stdout, stderr, err := runner.Run(ctx, binary, "version")
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if msg != "" {
			return config.Semver{}, nil, fmt.Errorf("sing-box version failed: %w: %s", err, msg)
		}
		return config.Semver{}, nil, fmt.Errorf("sing-box version failed: %w", err)
	}

	var rawVersion string
	var tags []string
	for _, line := range strings.Split(string(stdout), "\n") {
		line = strings.TrimSpace(line)
		if after, ok := strings.CutPrefix(line, "sing-box version "); ok {
			fields := strings.Fields(after)
			if len(fields) > 0 {
				rawVersion = fields[0]
			}
		} else if after, ok := strings.CutPrefix(line, "Tags:"); ok {
			for _, t := range strings.Split(after, ",") {
				t = strings.TrimSpace(t)
				if t != "" {
					tags = append(tags, t)
				}
			}
		}
	}
	if rawVersion == "" {
		return config.Semver{}, nil, fmt.Errorf("unable to parse sing-box version from output: %q", strings.TrimSpace(string(stdout)))
	}
	ver, err := config.ParseSemver(rawVersion)
	if err != nil {
		return config.Semver{}, nil, fmt.Errorf("parse sing-box version %q: %w", rawVersion, err)
	}
	return ver, tags, nil
}

func checkRequiredTools(lookPath func(string) (string, error)) error {
	var missing []string
	for _, tool := range requiredSystemTools {
		if _, err := lookPath(tool); err != nil {
			missing = append(missing, tool)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing required system tools: %s", strings.Join(missing, ", "))
	}
	return nil
}

func loadSingBoxConfigFiles(cfg *config.Config) ([]loadedConfigFile, error) {
	paths := []string{cfg.SingBox.MainConfig}
	entries, err := os.ReadDir(cfg.SingBox.ConfDir)
	if err != nil {
		return nil, fmt.Errorf("read sing-box conf_dir %q: %w", cfg.SingBox.ConfDir, err)
	}
	var confFiles []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			confFiles = append(confFiles, filepath.Join(cfg.SingBox.ConfDir, e.Name()))
		}
	}
	sort.Strings(confFiles)
	paths = append(paths, confFiles...)

	loaded := make([]loadedConfigFile, 0, len(paths))
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read sing-box config %q: %w", path, err)
		}
		loaded = append(loaded, loadedConfigFile{Path: path, Raw: raw})
	}
	return loaded, nil
}

func scanDeprecatedFields(files []loadedConfigFile) error {
	var findings []string
	for _, f := range files {
		var doc struct {
			Inbounds  []map[string]any `json:"inbounds"`
			Outbounds []map[string]any `json:"outbounds"`
		}
		if err := json.Unmarshal(f.Raw, &doc); err != nil {
			return fmt.Errorf("parse sing-box config %q: %w", f.Path, err)
		}

		base := filepath.Base(f.Path)
		for i, inb := range doc.Inbounds {
			tag, _ := inb["tag"].(string)
			if tag == "" {
				tag = fmt.Sprintf("inbound[%d]", i)
			}
			for key := range inb {
				if strings.HasPrefix(key, "sniff") || key == "domain_strategy" {
					findings = append(findings, fmt.Sprintf("%s inbound %q uses deprecated field %q", base, tag, key))
				}
			}
		}
		for i, ob := range doc.Outbounds {
			tag, _ := ob["tag"].(string)
			if tag == "" {
				tag = fmt.Sprintf("outbound[%d]", i)
			}
			obType, _ := ob["type"].(string)
			if obType == "block" || obType == "dns" {
				findings = append(findings, fmt.Sprintf("%s outbound %q uses deprecated special outbound type %q", base, tag, obType))
			}
		}
	}

	if len(findings) > 0 {
		sort.Strings(findings)
		return fmt.Errorf("found deprecated sing-box 1.13 fields/outbounds: %s", strings.Join(findings, "; "))
	}
	return nil
}

func validateMergedLog(mergedRaw []byte, cfg *config.Config) error {
	var doc struct {
		Log mergedLogConfig `json:"log"`
	}
	if err := json.Unmarshal(mergedRaw, &doc); err != nil {
		return fmt.Errorf("parse merged sing-box log config: %w", err)
	}
	if doc.Log.Disabled {
		return errors.New("sing-box logging is disabled; info logging is required")
	}
	if !strings.EqualFold(doc.Log.Level, "info") {
		return fmt.Errorf("sing-box log.level must be \"info\" (got %q)", doc.Log.Level)
	}

	switch cfg.SingBox.LogSource {
	case config.LogSourceFile:
		if strings.TrimSpace(doc.Log.Output) == "" {
			return fmt.Errorf("singbox.log_source is file (%s) but sing-box log.output is empty", cfg.SingBox.LogFile)
		}
		if filepath.Clean(doc.Log.Output) != filepath.Clean(cfg.SingBox.LogFile) {
			return fmt.Errorf("sing-box log.output (%q) does not match config singbox.log_file (%q)", doc.Log.Output, cfg.SingBox.LogFile)
		}
		if !doc.Log.Timestamp {
			return errors.New("singbox.log_source is file but sing-box log.timestamp is not true; enable \"timestamp\": true in sing-box log config")
		}
	case config.LogSourceJournald:
		if strings.TrimSpace(doc.Log.Output) != "" {
			return fmt.Errorf("singbox.log_source is journald but sing-box log.output is set to %q", doc.Log.Output)
		}
	default:
		return fmt.Errorf("unsupported singbox.log_source %q", cfg.SingBox.LogSource)
	}
	return nil
}
