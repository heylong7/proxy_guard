package backup_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"proxy-guard/internal/backup"
	"proxy-guard/internal/config"
	"proxy-guard/internal/identity"
	"proxy-guard/internal/store"
)

func TestBackupRefusesWithoutAgeRecipientAndRoundTripsEncryptedArchive(t *testing.T) {
	root := t.TempDir()
	mainCfgPath := filepath.Join(root, "config.json")
	confDir := filepath.Join(root, "conf")
	_ = os.MkdirAll(confDir, 0o700)
	_ = os.WriteFile(mainCfgPath, []byte(`{"log":{"level":"info"}}`), 0o600)
	_ = os.WriteFile(filepath.Join(confDir, "10-vless.json"), []byte(`{"inbounds":[{"tag":"vless-in"}]}`), 0o600)

	st, err := store.Open(filepath.Join(root, "proxy-guard.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	_ = st.FlushTrafficHourly(ctx, map[store.TrafficBucketKey]store.TrafficDelta{
		{Hour: "2026-11-27T16", Attribution: identity.Attribution{Source: "中转A", InboundTag: "vless-in", Protocol: "vless", User: "u1"}}: {Up: 1234, Down: 5678},
	})

	// 1. Refuse when backup.age_recipient is empty
	cfgNoKey, err := config.Parse([]byte(`
ssh_port: 8086
proxy_ports: [{ port: 443, proto: tcp }]
timezone: Asia/Shanghai
billing: { mode: in_plus_out, reset_day: 1 }
singbox:
  main_config: "` + filepath.ToSlash(mainCfgPath) + `"
  conf_dir: "` + filepath.ToSlash(confDir) + `"
  guard_config_output: "` + filepath.ToSlash(filepath.Join(confDir, "00-pg-guard.json")) + `"
  version_pin: "1.11.4"
clash_api: { external_controller: "127.0.0.1:9090" }
users: [{ name: u1 }]
`))
	if err != nil {
		t.Fatalf("parse cfgNoKey: %v", err)
	}
	if _, _, err := backup.CreateEncryptedArchive(ctx, cfgNoKey, st, time.Now()); err == nil {
		t.Fatalf("expected backup to refuse when age_recipient is missing")
	}

	// 2. Generate real age keypair -> create encrypted backup -> decrypt and verify SQLite + sing-box configs
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatalf("generate age key: %v", err)
	}
	cfgNoKey.Backup.AgeRecipient = id.Recipient().String()

	now := time.Date(2026, 11, 27, 17, 5, 0, 0, cfgNoKey.Location())
	fname, ciphertext, err := backup.CreateEncryptedArchive(ctx, cfgNoKey, st, now)
	if err != nil {
		t.Fatalf("CreateEncryptedArchive failed: %v", err)
	}
	if !strings.HasSuffix(fname, ".tar.gz.age") {
		t.Fatalf("unexpected backup filename: %q", fname)
	}
	if bytes.Contains(ciphertext, []byte("vless-in")) {
		t.Fatalf("ciphertext must not contain plaintext config contents")
	}

	// Decrypt with private key
	decReader, err := age.Decrypt(bytes.NewReader(ciphertext), id)
	if err != nil {
		t.Fatalf("age decrypt failed: %v", err)
	}
	gzReader, err := gzip.NewReader(decReader)
	if err != nil {
		t.Fatalf("gzip reader failed: %v", err)
	}
	defer gzReader.Close()

	tr := tar.NewReader(gzReader)
	extracted := make(map[string][]byte)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read tar entry: %v", err)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("read tar body %s: %v", hdr.Name, err)
		}
		extracted[hdr.Name] = data
	}

	if string(extracted["sing-box/conf/10-vless.json"]) != `{"inbounds":[{"tag":"vless-in"}]}` {
		t.Fatalf("missing or corrupted sing-box conf file in archive: %+v", extracted)
	}
	dbBytes, ok := extracted["proxy-guard.db"]
	if !ok || len(dbBytes) == 0 {
		t.Fatalf("missing proxy-guard.db in archive")
	}

	// Open extracted SQLite snapshot and verify data integrity
	restoredPath := filepath.Join(t.TempDir(), "restored.db")
	if err := os.WriteFile(restoredPath, dbBytes, 0o600); err != nil {
		t.Fatalf("write restored db: %v", err)
	}
	restoredStore, err := store.Open(restoredPath)
	if err != nil {
		t.Fatalf("open restored sqlite: %v", err)
	}
	defer restoredStore.Close()

	rows, err := restoredStore.QueryTrafficHourly(ctx)
	if err != nil || len(rows) != 1 || rows[0].Delta.Up != 1234 || rows[0].Delta.Down != 5678 {
		t.Fatalf("restored SQLite data mismatch: rows=%+v err=%v", rows, err)
	}

	// 3. Backup must fail (never silently omit sing-box configs) when main_config or conf_dir is missing.
	cfgMissingMain := *cfgNoKey
	cfgMissingMain.SingBox.MainConfig = filepath.Join(root, "does-not-exist.json")
	if _, _, err := backup.CreateEncryptedArchive(ctx, &cfgMissingMain, st, now); err == nil {
		t.Fatalf("expected backup to fail when sing-box main_config is missing")
	}

	cfgMissingConf := *cfgNoKey
	cfgMissingConf.SingBox.ConfDir = filepath.Join(root, "missing-conf-dir")
	if _, _, err := backup.CreateEncryptedArchive(ctx, &cfgMissingConf, st, now); err == nil {
		t.Fatalf("expected backup to fail when sing-box conf_dir is missing")
	}
}
