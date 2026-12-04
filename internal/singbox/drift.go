package singbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"proxy-guard/internal/config"
)

const (
	DefaultDriftCheckInterval = 10 * time.Minute
	unnamedUserPlaceholder    = "<unnamed>"
)

type DriftFinding struct {
	InboundTag   string
	SourceFile   string
	ExpectedHash string
	ActualHash   string
	MissingUsers []string
	ExtraUsers   []string
}

func (f DriftFinding) AlertMessage() string {
	var details []string
	if len(f.MissingUsers) > 0 {
		details = append(details, "缺少 "+strings.Join(f.MissingUsers, ", "))
	}
	if len(f.ExtraUsers) > 0 {
		details = append(details, "多出 "+strings.Join(f.ExtraUsers, ", "))
	}
	return fmt.Sprintf("入站 %s 用户列表与配置不一致：%s", f.InboundTag, strings.Join(details, "；"))
}

// SyncInboundDrift hashes users[].name across all sing-box inbounds, preserves
// content-addressed local backup copies under <data_dir>/inbound-backups, and
// returns drift findings whenever an inbound's user set diverges from config.yaml.
func SyncInboundDrift(cfg *config.Config) ([]DriftFinding, error) {
	files, err := loadSingBoxConfigFiles(cfg)
	if err != nil {
		return nil, err
	}

	expectedNames := make([]string, 0, len(cfg.Users))
	expectedSet := make(map[string]struct{}, len(cfg.Users))
	for _, u := range cfg.Users {
		expectedNames = append(expectedNames, u.Name)
		expectedSet[u.Name] = struct{}{}
	}
	expectedHash := hashUserNames(expectedNames)

	backupDir := filepath.Join(cfg.DataDir, "inbound-backups")
	var findings []DriftFinding

	for _, f := range files {
		var doc struct {
			Inbounds []struct {
				Tag   string `json:"tag"`
				Users []struct {
					Name string `json:"name"`
				} `json:"users"`
			} `json:"inbounds"`
		}
		if err := json.Unmarshal(f.Raw, &doc); err != nil {
			return nil, fmt.Errorf("parse sing-box config %q: %w", f.Path, err)
		}
		if len(doc.Inbounds) == 0 {
			continue
		}

		if err := saveInboundBackup(backupDir, f.Path, f.Raw); err != nil {
			return nil, err
		}

		for i, inb := range doc.Inbounds {
			tag := inb.Tag
			if tag == "" {
				tag = fmt.Sprintf("%s#inbound[%d]", filepath.Base(f.Path), i)
			}

			actualSet := make(map[string]struct{}, len(inb.Users))
			actualNames := make([]string, 0, len(inb.Users))
			for _, u := range inb.Users {
				name := u.Name
				if name == "" {
					name = unnamedUserPlaceholder
				}
				if _, seen := actualSet[name]; !seen {
					actualSet[name] = struct{}{}
					actualNames = append(actualNames, name)
				}
			}

			actualHash := hashUserNames(actualNames)
			if actualHash == expectedHash {
				continue
			}

			var missing, extra []string
			for name := range expectedSet {
				if _, ok := actualSet[name]; !ok {
					missing = append(missing, name)
				}
			}
			for name := range actualSet {
				if _, ok := expectedSet[name]; !ok {
					extra = append(extra, name)
				}
			}
			sort.Strings(missing)
			sort.Strings(extra)

			findings = append(findings, DriftFinding{
				InboundTag:   tag,
				SourceFile:   f.Path,
				ExpectedHash: expectedHash,
				ActualHash:   actualHash,
				MissingUsers: missing,
				ExtraUsers:   extra,
			})
		}
	}

	return findings, nil
}

// WatchInboundDrift checks inbound user drift immediately at startup and on every
// tick (defaulting to a 10-minute ticker when ticks is nil) until ctx is canceled.
func WatchInboundDrift(
	ctx context.Context,
	cfg *config.Config,
	ticks <-chan time.Time,
	onDrift func(DriftFinding),
	onError func(error),
) {
	if ticks == nil {
		ticker := time.NewTicker(DefaultDriftCheckInterval)
		defer ticker.Stop()
		ticks = ticker.C
	}

	lastAlertedHash := make(map[string]string)

	checkOnce := func() {
		drifts, err := SyncInboundDrift(cfg)
		if err != nil {
			if onError != nil {
				onError(err)
			}
			return
		}
		current := make(map[string]string, len(drifts))
		for _, f := range drifts {
			current[f.InboundTag] = f.ActualHash
			if lastAlertedHash[f.InboundTag] == f.ActualHash {
				continue
			}
			lastAlertedHash[f.InboundTag] = f.ActualHash
			if onDrift != nil {
				onDrift(f)
			}
		}
		for tag := range lastAlertedHash {
			if _, stillDrifted := current[tag]; !stillDrifted {
				delete(lastAlertedHash, tag)
			}
		}
	}

	checkOnce()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticks:
			checkOnce()
		}
	}
}

func hashUserNames(names []string) string {
	sorted := append([]string(nil), names...)
	sort.Strings(sorted)
	sum := sha256.Sum256([]byte(strings.Join(sorted, "\n")))
	return hex.EncodeToString(sum[:])
}

func saveInboundBackup(backupDir, sourcePath string, raw []byte) error {
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return fmt.Errorf("create inbound backup dir: %w", err)
	}
	sum := sha256.Sum256(raw)
	shortHash := hex.EncodeToString(sum[:4])
	base := strings.TrimSuffix(filepath.Base(sourcePath), filepath.Ext(sourcePath))
	dst := filepath.Join(backupDir, fmt.Sprintf("%s.%s.json", base, shortHash))
	if _, err := os.Stat(dst); err == nil {
		return nil
	}
	if err := os.WriteFile(dst, raw, 0o600); err != nil {
		return fmt.Errorf("write inbound backup copy %q: %w", dst, err)
	}
	return nil
}
