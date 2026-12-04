package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"

	"proxy-guard/internal/config"
	"proxy-guard/internal/store"
)

// CreateEncryptedArchive snapshots SQLite via VACUUM INTO, bundles it with the
// sing-box configuration files into a tar.gz stream, and encrypts the stream
// directly to cfg.Backup.AgeRecipient using age. Refuses execution if no public
// key is configured.
func CreateEncryptedArchive(ctx context.Context, cfg *config.Config, st *store.Store, now time.Time) (filename string, ciphertext []byte, err error) {
	recipientStr := strings.TrimSpace(cfg.Backup.AgeRecipient)
	if recipientStr == "" {
		return "", nil, errors.New("refusing backup: backup.age_recipient public key is not configured")
	}
	recipient, err := age.ParseX25519Recipient(recipientStr)
	if err != nil {
		return "", nil, fmt.Errorf("refusing backup: invalid backup.age_recipient: %w", err)
	}

	tmpDir, err := os.MkdirTemp("", "pg-backup-*")
	if err != nil {
		return "", nil, fmt.Errorf("create backup temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	snapPath := filepath.Join(tmpDir, "proxy-guard.db")
	if err := st.VacuumInto(ctx, snapPath); err != nil {
		return "", nil, fmt.Errorf("sqlite VACUUM INTO snapshot: %w", err)
	}

	var encrypted bytes.Buffer
	ageWriter, err := age.Encrypt(&encrypted, recipient)
	if err != nil {
		return "", nil, fmt.Errorf("init age encryption: %w", err)
	}
	gzWriter := gzip.NewWriter(ageWriter)
	tarWriter := tar.NewWriter(gzWriter)

	if err := addFileToTar(tarWriter, snapPath, "proxy-guard.db"); err != nil {
		return "", nil, err
	}
	if strings.TrimSpace(cfg.SingBox.MainConfig) == "" {
		return "", nil, errors.New("refusing backup: singbox.main_config path is empty")
	}
	if err := addFileToTar(tarWriter, cfg.SingBox.MainConfig, filepath.ToSlash(filepath.Join("sing-box", filepath.Base(cfg.SingBox.MainConfig)))); err != nil {
		return "", nil, fmt.Errorf("backup sing-box main_config: %w", err)
	}
	if strings.TrimSpace(cfg.SingBox.ConfDir) == "" {
		return "", nil, errors.New("refusing backup: singbox.conf_dir path is empty")
	}
	entries, err := os.ReadDir(cfg.SingBox.ConfDir)
	if err != nil {
		return "", nil, fmt.Errorf("backup sing-box conf_dir %q: %w", cfg.SingBox.ConfDir, err)
	}
	confFilesAdded := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		full := filepath.Join(cfg.SingBox.ConfDir, e.Name())
		rel := filepath.ToSlash(filepath.Join("sing-box", "conf", e.Name()))
		if err := addFileToTar(tarWriter, full, rel); err != nil {
			return "", nil, fmt.Errorf("backup sing-box conf file %q: %w", full, err)
		}
		confFilesAdded++
	}
	if confFilesAdded == 0 {
		return "", nil, fmt.Errorf("refusing backup: sing-box conf_dir %q contains no configuration files", cfg.SingBox.ConfDir)
	}

	if err := tarWriter.Close(); err != nil {
		return "", nil, fmt.Errorf("close tar archive: %w", err)
	}
	if err := gzWriter.Close(); err != nil {
		return "", nil, fmt.Errorf("close gzip stream: %w", err)
	}
	if err := ageWriter.Close(); err != nil {
		return "", nil, fmt.Errorf("finalize age ciphertext: %w", err)
	}

	ts := now.In(cfg.Location()).Format("20060102-150405")
	filename = fmt.Sprintf("proxy-guard-backup-%s.tar.gz.age", ts)
	return filename, encrypted.Bytes(), nil
}

func addFileToTar(tw *tar.Writer, srcPath, archiveName string) error {
	info, err := os.Stat(srcPath)
	if err != nil {
		return fmt.Errorf("stat %q: %w", srcPath, err)
	}
	if !info.Mode().IsRegular() {
		return nil
	}
	f, err := os.Open(srcPath)
	if err != nil {
		return fmt.Errorf("open %q: %w", srcPath, err)
	}
	defer f.Close()

	hdr := &tar.Header{
		Name:    archiveName,
		Mode:    0o600,
		Size:    info.Size(),
		ModTime: info.ModTime(),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return fmt.Errorf("write tar header %q: %w", archiveName, err)
	}
	if _, err := io.Copy(tw, f); err != nil {
		return fmt.Errorf("write tar body %q: %w", archiveName, err)
	}
	return nil
}
