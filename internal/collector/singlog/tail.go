package singlog

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
)

// FileTailer tails a log file from EOF, surviving logrotate file replacements
// (detected via os.SameFile) and copytruncate shrinkages without pinning rotated FDs.
type FileTailer struct {
	path         string
	pollInterval time.Duration
}

func NewFileTailer(path string, pollInterval time.Duration) *FileTailer {
	if pollInterval <= 0 {
		pollInterval = 200 * time.Millisecond
	}
	return &FileTailer{path: path, pollInterval: pollInterval}
}

func (t *FileTailer) Run(ctx context.Context, onLine func(string)) error {
	var (
		lastInfo os.FileInfo
		offset   int64
		buf      string
	)

	// Start at EOF of existing file so historical lines are not replayed.
	if st, err := os.Stat(t.path); err == nil {
		lastInfo = st
		offset = st.Size()
	}

	ticker := time.NewTicker(t.pollInterval)
	defer ticker.Stop()

	readNew := func() {
		f, err := os.Open(t.path)
		if err != nil {
			return
		}
		defer f.Close()

		st, err := f.Stat()
		if err != nil {
			return
		}

		// Detect logrotate file replacement (inode/file-index changed) or copytruncate.
		if lastInfo != nil {
			if !os.SameFile(lastInfo, st) || st.Size() < offset {
				offset = 0
				buf = ""
			}
		}
		lastInfo = st

		if st.Size() <= offset {
			return
		}
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return
		}

		data, err := io.ReadAll(f)
		if err != nil && !errors.Is(err, io.EOF) {
			return
		}
		if len(data) == 0 {
			return
		}
		offset += int64(len(data))
		buf += string(data)

		for {
			idx := strings.IndexByte(buf, '\n')
			if idx < 0 {
				break
			}
			line := strings.TrimRight(buf[:idx], "\r")
			buf = buf[idx+1:]
			if line != "" && onLine != nil {
				onLine(line)
			}
		}
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			readNew()
		}
	}
}

// JournaldTailer streams lines from systemd journald via journalctl.
type JournaldTailer struct {
	unit string
}

func NewJournaldTailer(unit string) *JournaldTailer {
	if unit == "" {
		unit = "sing-box"
	}
	return &JournaldTailer{unit: unit}
}

func (j *JournaldTailer) Run(ctx context.Context, onLine func(string)) error {
	for {
		if ctx.Err() != nil {
			return nil
		}
		_ = j.runOnce(ctx, onLine)
		if ctx.Err() != nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(2 * time.Second):
		}
	}
}

func (j *JournaldTailer) runOnce(ctx context.Context, onLine func(string)) error {
	cmd := exec.CommandContext(ctx, "journalctl", "-u", j.unit, "-f", "-n", "0", "-o", "cat")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}

	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		if onLine != nil {
			onLine(scanner.Text())
		}
	}
	waitErr := cmd.Wait()
	if ctx.Err() != nil || errors.Is(waitErr, context.Canceled) {
		return nil
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return waitErr
}
