package logquery

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"proxy-guard/internal/collector/singlog"
	"proxy-guard/internal/config"
	"proxy-guard/internal/identity"
)

const (
	MaxScanWindow    = 24 * time.Hour
	MaxScanBytes     = 64 * 1024 * 1024 // 64 MiB
	legacyTailMax    = 4 * 1024 * 1024  // 4 MiB tail fallback for untimestamped logs
	DefaultSiteLimit = 20
	MaxSiteLimit     = 50
	DefaultLogLines  = 100
	MaxLogLines      = 150

	SourceSingBox    = "sing-box"
	SourceProxyGuard = "proxy-guard"
	SourceSSHD       = "sshd"

	RedactedIPText     = "[redacted-ip]"
	RedactedTargetText = "[redacted-target]"
)

// JournalReader streams log lines for one or more systemd units within [from, to].
type JournalReader interface {
	Stream(ctx context.Context, units []string, from, to time.Time, maxBytes int64, onLine func(string) bool) (truncated bool, err error)
}

type execJournalReader struct{}

func (execJournalReader) Stream(ctx context.Context, units []string, from, to time.Time, maxBytes int64, onLine func(string) bool) (bool, error) {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	args := make([]string, 0, len(units)*2+7)
	for _, u := range units {
		args = append(args, "-u", u)
	}
	args = append(args,
		"--since", from.UTC().Format("2006-01-02 15:04:05 UTC"),
		"--until", to.UTC().Format("2006-01-02 15:04:05 UTC"),
		"--no-pager",
		"-o", "short-iso",
	)

	cmd := exec.CommandContext(runCtx, "journalctl", args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return false, err
	}
	if err := cmd.Start(); err != nil {
		return false, err
	}

	var readBytes int64
	truncated := false
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		readBytes += int64(len(line) + 1)
		if maxBytes > 0 && readBytes > maxBytes {
			truncated = true
			cancel()
			break
		}
		if !onLine(line) {
			cancel()
			break
		}
	}
	waitErr := cmd.Wait()
	if truncated || errors.Is(runCtx.Err(), context.Canceled) {
		if ctx.Err() != nil {
			return truncated, ctx.Err()
		}
		return truncated, nil
	}
	if err := scanner.Err(); err != nil {
		return truncated, err
	}
	return truncated, waitErr
}

type Scanner struct {
	cfg          *config.Config
	resolver     *identity.RelayResolver
	knownUsers   []string
	journal      JournalReader
	maxScanBytes int64
	relayIPMap   map[string]string
}

func NewScanner(cfg *config.Config, resolver *identity.RelayResolver, journal JournalReader) *Scanner {
	if journal == nil {
		journal = execJournalReader{}
	}
	knownUsers := make([]string, 0, len(cfg.Users))
	for _, u := range cfg.Users {
		knownUsers = append(knownUsers, u.Name)
	}
	relayIPMap := make(map[string]string)
	for _, r := range cfg.Relays {
		for _, ip := range r.IPs {
			trimmed := strings.TrimSpace(ip)
			if trimmed != "" {
				relayIPMap[trimmed] = r.Name
			}
		}
	}
	return &Scanner{
		cfg:          cfg,
		resolver:     resolver,
		knownUsers:   knownUsers,
		journal:      journal,
		maxScanBytes: MaxScanBytes,
		relayIPMap:   relayIPMap,
	}
}

func (s *Scanner) SetMaxScanBytes(n int64) {
	if n > 0 {
		s.maxScanBytes = n
	}
}

type ConnSitesRequest struct {
	From   time.Time
	To     time.Time
	User   string
	Source string
	Domain string
	Port   int
	Limit  int
}

type SiteStat struct {
	User             string   `json:"user"`
	Source           string   `json:"source"`
	Site             string   `json:"site"`
	Port             int      `json:"port"`
	ConnCount        int      `json:"conn_count"`
	RejectCount      int      `json:"reject_count,omitempty"`
	FirstSeen        string   `json:"first_seen"`
	LastSeen         string   `json:"last_seen"`
	SampleSubdomains []string `json:"sample_subdomains,omitempty"`
}

type ConnSitesResult struct {
	From              string     `json:"from"`
	To                string     `json:"to"`
	TotalConnections  int        `json:"total_connections"`
	TotalRejects      int        `json:"total_rejects"`
	Sites             []SiteStat `json:"sites"`
	Truncated         bool       `json:"truncated,omitempty"`
	TimestampsMissing bool       `json:"timestamps_missing,omitempty"`
	Note              string     `json:"note,omitempty"`
}

type SearchLogsRequest struct {
	Source  string
	From    time.Time
	To      time.Time
	Keyword string
	Limit   int
}

type SearchLogsResult struct {
	Source            string   `json:"source"`
	From              string   `json:"from"`
	To                string   `json:"to"`
	Lines             []string `json:"lines"`
	MatchedCount      int      `json:"matched_count"`
	Truncated         bool     `json:"truncated,omitempty"`
	TimestampsMissing bool     `json:"timestamps_missing,omitempty"`
	Note              string   `json:"note,omitempty"`
}

type siteAggKey struct {
	user   string
	source string
	site   string
	port   int
}

type siteAggVal struct {
	connCount   int
	rejectCount int
	firstSeen   time.Time
	lastSeen    time.Time
	subCounts   map[string]int
}

func (s *Scanner) QueryConnSites(ctx context.Context, req ConnSitesRequest) (ConnSitesResult, error) {
	loc := s.location()
	from, to, clamped := normalizeWindow(req.From, req.To, loc)
	limit := clampInt(req.Limit, DefaultSiteLimit, MaxSiteLimit)

	userFilter := strings.TrimSpace(req.User)
	srcFilter := strings.TrimSpace(req.Source)
	domFilter := strings.ToLower(strings.TrimSpace(req.Domain))
	if domFilter != "" && !s.cfg.LLM.AllowDomains {
		return ConnSitesResult{}, errors.New("domain filter is not permitted when llm.allow_domains is false")
	}

	parser := singlog.NewParser(s.resolver, s.knownUsers...)
	agg := make(map[siteAggKey]*siteAggVal)
	connLastKey := make(map[string]siteAggKey)

	var totalConns, totalRejects int

	meta, err := s.streamSingBox(ctx, from, to, true, func(line string, ts time.Time, inWindow bool) bool {
		ev, ok := parser.ParseLine(line, ts)
		if !ok {
			return true
		}
		if !inWindow {
			return true
		}

		safeSource := SanitizeSource(ev.Attribution.Source, s.resolver)
		if userFilter != "" && !strings.EqualFold(ev.Attribution.User, userFilter) {
			return true
		}
		if srcFilter != "" && !strings.EqualFold(safeSource, srcFilter) && !strings.EqualFold(ev.Attribution.Source, srcFilter) {
			return true
		}

		switch ev.Kind {
		case singlog.EventNewConnection:
			if req.Port > 0 && ev.TargetPort != req.Port {
				return true
			}
			hostLower := strings.ToLower(strings.TrimSpace(ev.TargetHost))
			if domFilter != "" && !strings.Contains(hostLower, domFilter) {
				return true
			}

			site := formatSiteKey(hostLower, domFilter != "", s.cfg.LLM.AllowDomains)
			k := siteAggKey{
				user:   ev.Attribution.User,
				source: safeSource,
				site:   site,
				port:   ev.TargetPort,
			}
			v := agg[k]
			if v == nil {
				v = &siteAggVal{
					firstSeen: ts,
					lastSeen:  ts,
					subCounts: make(map[string]int),
				}
				agg[k] = v
			}
			v.connCount++
			if ts.Before(v.firstSeen) {
				v.firstSeen = ts
			}
			if ts.After(v.lastSeen) {
				v.lastSeen = ts
			}
			if s.cfg.LLM.AllowDomains && hostLower != "" && hostLower != site {
				v.subCounts[hostLower]++
			}
			if ev.ConnID != "" {
				connLastKey[ev.ConnID] = k
			}
			totalConns++

		case singlog.EventRejectBT:
			totalRejects++
			if ev.ConnID != "" {
				if k, exists := connLastKey[ev.ConnID]; exists {
					if v := agg[k]; v != nil {
						v.rejectCount++
					}
				}
			}
		}
		return true
	})
	if err != nil {
		return ConnSitesResult{}, err
	}

	stats := make([]SiteStat, 0, len(agg))
	for k, v := range agg {
		stats = append(stats, SiteStat{
			User:             k.user,
			Source:           k.source,
			Site:             k.site,
			Port:             k.port,
			ConnCount:        v.connCount,
			RejectCount:      v.rejectCount,
			FirstSeen:        v.firstSeen.In(loc).Format(time.RFC3339),
			LastSeen:         v.lastSeen.In(loc).Format(time.RFC3339),
			SampleSubdomains: topSubdomains(v.subCounts, 3),
		})
	}

	sort.Slice(stats, func(i, j int) bool {
		if stats[i].ConnCount != stats[j].ConnCount {
			return stats[i].ConnCount > stats[j].ConnCount
		}
		if stats[i].RejectCount != stats[j].RejectCount {
			return stats[i].RejectCount > stats[j].RejectCount
		}
		return stats[i].Site < stats[j].Site
	})
	if len(stats) > limit {
		stats = stats[:limit]
	}

	res := ConnSitesResult{
		From:              from.In(loc).Format(time.RFC3339),
		To:                to.In(loc).Format(time.RFC3339),
		TotalConnections:  totalConns,
		TotalRejects:      totalRejects,
		Sites:             stats,
		Truncated:         clamped || meta.truncated,
		TimestampsMissing: meta.timestampsMissing,
	}
	res.Note = buildScanNote(clamped, meta)
	return res, nil
}

func (s *Scanner) SearchLogs(ctx context.Context, req SearchLogsRequest) (SearchLogsResult, error) {
	loc := s.location()
	from, to, clamped := normalizeWindow(req.From, req.To, loc)
	limit := clampInt(req.Limit, DefaultLogLines, MaxLogLines)
	kw := strings.ToLower(strings.TrimSpace(req.Keyword))

	var (
		ring         = make([]string, 0, limit)
		matchedCount int
		meta         streamMeta
		err          error
	)
	pushLine := func(sanitized string) {
		if kw != "" && !strings.Contains(strings.ToLower(sanitized), kw) {
			return
		}
		matchedCount++
		if len(ring) < limit {
			ring = append(ring, sanitized)
		} else {
			copy(ring, ring[1:])
			ring[limit-1] = sanitized
		}
	}

	switch strings.ToLower(strings.TrimSpace(req.Source)) {
	case SourceSingBox:
		meta, err = s.streamSingBox(ctx, from, to, false, func(line string, _ time.Time, inWindow bool) bool {
			if !inWindow {
				return true
			}
			pushLine(s.sanitizeSingBoxLine(line))
			return true
		})

	case SourceProxyGuard:
		var trunc bool
		trunc, err = s.journal.Stream(ctx, []string{"proxy-guard"}, from, to, s.maxScanBytes, func(line string) bool {
			pushLine(s.sanitizeProxyGuardLine(line))
			return true
		})
		meta.truncated = trunc

	case SourceSSHD:
		var trunc bool
		trunc, err = s.journal.Stream(ctx, []string{"ssh", "sshd"}, from, to, s.maxScanBytes, func(line string) bool {
			pushLine(sanitizeSSHDLine(line))
			return true
		})
		meta.truncated = trunc

	default:
		return SearchLogsResult{}, fmt.Errorf("disallowed log source %q: allowed sources are sing-box, proxy-guard, sshd", req.Source)
	}

	if err != nil {
		return SearchLogsResult{}, err
	}

	truncated := clamped || meta.truncated || matchedCount > limit
	return SearchLogsResult{
		Source:            req.Source,
		From:              from.In(loc).Format(time.RFC3339),
		To:                to.In(loc).Format(time.RFC3339),
		Lines:             ring,
		MatchedCount:      matchedCount,
		Truncated:         truncated,
		TimestampsMissing: meta.timestampsMissing,
		Note:              buildScanNote(clamped, meta),
	}, nil
}

type streamMeta struct {
	truncated         bool
	timestampsMissing bool
}

func (s *Scanner) streamSingBox(ctx context.Context, from, to time.Time, needConnWarmup bool, cb func(line string, ts time.Time, inWindow bool) bool) (streamMeta, error) {
	loc := s.location()
	warmupFrom := from
	if needConnWarmup {
		warmupFrom = from.Add(-2 * time.Minute)
	}

	if s.cfg.SingBox.LogSource == config.LogSourceJournald {
		unit := s.cfg.SingBox.JournalUnit
		if unit == "" {
			unit = config.DefaultJournalUnit
		}
		trunc, err := s.journal.Stream(ctx, []string{unit}, warmupFrom, to, s.maxScanBytes, func(line string) bool {
			ts, ok := parseLineTimestamp(line, loc)
			if !ok {
				ts = to
			}
			inWin := !ts.Before(from) && !ts.After(to)
			return cb(line, ts, inWin)
		})
		return streamMeta{truncated: trunc}, err
	}

	return s.streamSingBoxFiles(ctx, warmupFrom, from, to, cb)
}

type logFileCandidate struct {
	path    string
	seq     int // 0 for active file, 1 for .1, 2 for .2.gz, ...
	isGzip  bool
	firstTS time.Time
	hasTS   bool
}

func (s *Scanner) streamSingBoxFiles(ctx context.Context, warmupFrom, from, to time.Time, cb func(line string, ts time.Time, inWindow bool) bool) (streamMeta, error) {
	loc := s.location()
	candidates, err := discoverLogFiles(s.cfg.SingBox.LogFile)
	if err != nil {
		return streamMeta{}, err
	}
	if len(candidates) == 0 {
		return streamMeta{}, nil
	}

	anyTimestamp := false
	for i := range candidates {
		ts, ok := peekFirstTimestamp(candidates[i].path, candidates[i].isGzip, loc)
		candidates[i].firstTS = ts
		candidates[i].hasTS = ok
		if ok {
			anyTimestamp = true
		}
	}

	// Legacy fallback when sing-box file has no wall-clock timestamps at all.
	if !anyTimestamp {
		tailBytes := min(s.maxScanBytes, int64(legacyTailMax))
		lines, trunc, err := readFileTailLines(s.cfg.SingBox.LogFile, tailBytes)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return streamMeta{timestampsMissing: true}, nil
			}
			return streamMeta{}, err
		}
		for _, line := range lines {
			if ctx.Err() != nil {
				return streamMeta{truncated: trunc, timestampsMissing: true}, ctx.Err()
			}
			if !cb(line, to, true) {
				break
			}
		}
		return streamMeta{truncated: trunc, timestampsMissing: true}, nil
	}

	var scannedBytes int64
	meta := streamMeta{}

	for i, cand := range candidates {
		if ctx.Err() != nil {
			return meta, ctx.Err()
		}
		if !cand.hasTS {
			// Older rotated file lacks timestamps while newer files have them: skip to avoid misattributing old lines into current window.
			meta.timestampsMissing = true
			continue
		}
		if cand.firstTS.After(to) {
			break
		}
		if i+1 < len(candidates) && candidates[i+1].hasTS && candidates[i+1].firstTS.Before(warmupFrom) {
			continue
		}

		stop, err := scanSingleFile(ctx, cand.path, cand.isGzip, s.maxScanBytes, &scannedBytes, func(line string) bool {
			ts, ok := parseLineTimestamp(line, loc)
			if !ok {
				meta.timestampsMissing = true
				return true
			}
			if ts.Before(warmupFrom) {
				return true
			}
			if ts.After(to) {
				return false
			}
			inWin := !ts.Before(from) && !ts.After(to)
			return cb(line, ts, inWin)
		})
		if err != nil {
			return meta, err
		}
		if scannedBytes > s.maxScanBytes {
			meta.truncated = true
			break
		}
		if stop {
			break
		}
	}
	return meta, nil
}

func discoverLogFiles(activePath string) ([]logFileCandidate, error) {
	dir := filepath.Dir(activePath)
	base := filepath.Base(activePath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read log directory %q: %w", dir, err)
	}

	var out []logFileCandidate
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if name == base {
			out = append(out, logFileCandidate{path: filepath.Join(dir, name), seq: 0})
			continue
		}
		prefix := base + "."
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		rest := strings.TrimPrefix(name, prefix)
		isGz := false
		if strings.HasSuffix(rest, ".gz") {
			isGz = true
			rest = strings.TrimSuffix(rest, ".gz")
		}
		seq, err := strconv.Atoi(rest)
		if err != nil || seq <= 0 {
			continue
		}
		out = append(out, logFileCandidate{
			path:   filepath.Join(dir, name),
			seq:    seq,
			isGzip: isGz,
		})
	}

	// Sort oldest to newest: higher seq first, active file (seq=0) last.
	sort.Slice(out, func(i, j int) bool {
		if out[i].seq != out[j].seq {
			return out[i].seq > out[j].seq
		}
		return out[i].isGzip && !out[j].isGzip
	})
	return out, nil
}

func openMaybeGzip(path string, isGzip bool) (io.ReadCloser, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if !isGzip {
		return f, nil
	}
	gr, err := gzip.NewReader(f)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &gzipReadCloser{Reader: gr, file: f}, nil
}

type gzipReadCloser struct {
	*gzip.Reader
	file *os.File
}

func (g *gzipReadCloser) Close() error {
	err1 := g.Reader.Close()
	err2 := g.file.Close()
	if err1 != nil {
		return err1
	}
	return err2
}

func peekFirstTimestamp(path string, isGzip bool, loc *time.Location) (time.Time, bool) {
	rc, err := openMaybeGzip(path, isGzip)
	if err != nil {
		return time.Time{}, false
	}
	defer rc.Close()

	sc := bufio.NewScanner(rc)
	sc.Buffer(make([]byte, 32*1024), 512*1024)
	for i := 0; i < 32 && sc.Scan(); i++ {
		if ts, ok := parseLineTimestamp(sc.Text(), loc); ok {
			return ts, true
		}
	}
	return time.Time{}, false
}

func scanSingleFile(ctx context.Context, path string, isGzip bool, maxBytes int64, scanned *int64, onLine func(string) bool) (stopAll bool, err error) {
	rc, err := openMaybeGzip(path, isGzip)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	defer rc.Close()

	sc := bufio.NewScanner(rc)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		if ctx.Err() != nil {
			return true, ctx.Err()
		}
		line := sc.Text()
		*scanned += int64(len(line) + 1)
		if maxBytes > 0 && *scanned > maxBytes {
			return true, nil
		}
		if !onLine(line) {
			return true, nil
		}
	}
	if err := sc.Err(); err != nil {
		return false, err
	}
	return false, nil
}

func readFileTailLines(path string, maxBytes int64) ([]string, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	truncated := false
	if maxBytes > 0 && st.Size() > maxBytes {
		truncated = true
		if _, err := f.Seek(st.Size()-maxBytes, io.SeekStart); err != nil {
			return nil, false, err
		}
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, false, err
	}
	content := string(raw)
	if truncated {
		// Drop partial first line after mid-file seek.
		if idx := strings.IndexByte(content, '\n'); idx >= 0 {
			content = content[idx+1:]
		}
	}
	lines := strings.Split(strings.TrimRight(content, "\r\n"), "\n")
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		l = strings.TrimRight(l, "\r")
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out, truncated, nil
}

// parseLineTimestamp parses standard sing-box timestamp:true, journalctl short-iso,
// RFC3339, and Go log timestamp prefixes.
func parseLineTimestamp(line string, loc *time.Location) (time.Time, bool) {
	s := strings.TrimSpace(line)
	if len(s) < 19 {
		return time.Time{}, false
	}
	// Format 1: sing-box timestamp:true -> "+0800 2026-12-03 10:30:15 ..."
	if (s[0] == '+' || s[0] == '-') && len(s) >= 25 && s[5] == ' ' {
		if ts, err := time.Parse("-0700 2006-01-02 15:04:05", s[:25]); err == nil {
			return ts, true
		}
	}
	// Format 2: journalctl -o short-iso / RFC3339 -> first whitespace-delimited token
	firstField := s
	if idx := strings.IndexByte(s, ' '); idx > 0 {
		firstField = s[:idx]
	}
	if len(firstField) >= 20 && firstField[10] == 'T' {
		for _, layout := range []string{
			time.RFC3339Nano,
			time.RFC3339,
			"2006-01-02T15:04:05-0700",
		} {
			if ts, err := time.Parse(layout, firstField); err == nil {
				return ts, true
			}
		}
	}
	// Format 3: "2026-12-03 10:30:15 ..." or "2026/12/03 10:30:15 ..."
	if len(s) >= 19 {
		for _, layout := range []string{"2006-01-02 15:04:05", "2006/01/02 15:04:05"} {
			if ts, err := time.ParseInLocation(layout, s[:19], loc); err == nil {
				return ts, true
			}
		}
	}
	return time.Time{}, false
}

// SanitizeSource maps raw IPs through RelayResolver and redacts unmapped IP literals.
func SanitizeSource(src string, resolver *identity.RelayResolver) string {
	trimmed := strings.TrimSpace(src)
	if trimmed == "" || trimmed == identity.Wildcard {
		return trimmed
	}
	if resolver != nil {
		trimmed = resolver.ResolveSource(trimmed)
	}
	if _, err := netip.ParseAddr(strings.Trim(trimmed, "[]")); err == nil {
		return RedactedIPText
	}
	return trimmed
}

var (
	singFromAddrRe   = regexp.MustCompile(`((?:inbound|outbound) (?:packet )?connection from )(\S+)`)
	singToAddrRe     = regexp.MustCompile(`((?:(?:inbound|outbound)\s+)?(?:packet\s+)?connection to )(\S+)`)
	singDialAddrRe   = regexp.MustCompile(`(dial\s+(?:tcp|udp)\d?\s+)(\S+)`)
	singLookupHostRe = regexp.MustCompile(`(lookup\s+)(\S+)`)
	singComponentRe  = regexp.MustCompile(`^((?:[+-]\d{4}\s+\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+)?(?:[A-Z]+\s+)?(?:\[\d+\s+[^\]]+\]\s+)?(?:(?:inbound|outbound)/[^/\[\s:]+\[[^\]]+\]|router|dns|tls):\s*)(.*)$`)
	domainTokenRe    = regexp.MustCompile(`\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}(?::\d+)?\b`)
	urlTokenRe       = regexp.MustCompile(`https?://\S+`)
	ipv4LiteralRe    = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	ipv6LiteralRe    = regexp.MustCompile(`\[?[0-9a-fA-F:]{2,}:[0-9a-fA-F:]+\]?`)
	sshAcceptedRe    = regexp.MustCompile(`(Accepted\s+\S+\s+for\s+\S+\s+from\s+)(\S+)`)
	genericFromIP    = regexp.MustCompile(`\b(from\s+)(\[?[0-9a-fA-F:.]+\]?(?::\d+)?)`)
)

// SanitizeQuotedText redacts raw IPv4/IPv6 literals (mapping configured relay IPs
// to their labels and other IPs to [redacted-ip]) and, when allowDomains is false,
// also scrubs destination domain names and URLs from quoted admin reply text.
func SanitizeQuotedText(text string, resolver *identity.RelayResolver, allowDomains bool) string {
	out := ipv4LiteralRe.ReplaceAllStringFunc(text, func(tok string) string {
		if _, err := netip.ParseAddr(tok); err == nil {
			return SanitizeSource(tok, resolver)
		}
		return tok
	})
	out = ipv6LiteralRe.ReplaceAllStringFunc(out, func(tok string) string {
		trimmed := strings.Trim(tok, "[]")
		if strings.Count(trimmed, ":") < 2 {
			return tok
		}
		if _, err := netip.ParseAddr(trimmed); err == nil {
			return SanitizeSource(trimmed, resolver)
		}
		return tok
	})
	if !allowDomains {
		out = scrubDomainsFromText(out)
	}
	return out
}

func redactHostPortToken(tok string) string {
	trimmed := strings.TrimRight(tok, ":,;.)]")
	suffix := tok[len(trimmed):]
	_, port, err := net.SplitHostPort(trimmed)
	if err == nil && port != "" {
		return RedactedTargetText + ":" + port + suffix
	}
	return RedactedTargetText + suffix
}

func scrubDomainsFromText(s string) string {
	out := urlTokenRe.ReplaceAllString(s, RedactedTargetText)
	out = singToAddrRe.ReplaceAllStringFunc(out, func(m string) string {
		sub := singToAddrRe.FindStringSubmatch(m)
		if len(sub) != 3 {
			return m
		}
		return sub[1] + redactHostPortToken(sub[2])
	})
	out = singDialAddrRe.ReplaceAllStringFunc(out, func(m string) string {
		sub := singDialAddrRe.FindStringSubmatch(m)
		if len(sub) != 3 {
			return m
		}
		return sub[1] + redactHostPortToken(sub[2])
	})
	out = singLookupHostRe.ReplaceAllStringFunc(out, func(m string) string {
		sub := singLookupHostRe.FindStringSubmatch(m)
		if len(sub) != 3 {
			return m
		}
		return sub[1] + redactHostPortToken(sub[2])
	})
	out = domainTokenRe.ReplaceAllStringFunc(out, func(tok string) string {
		lower := strings.ToLower(tok)
		// Preserve local config/log filenames such as VLESS-REALITY-30259.json or access.log.
		if strings.HasSuffix(lower, ".json") || strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml") ||
			strings.HasSuffix(lower, ".log") || strings.HasSuffix(lower, ".db") {
			return tok
		}
		return redactHostPortToken(tok)
	})
	return out
}

func (s *Scanner) sanitizeSingBoxLine(line string) string {
	out := singFromAddrRe.ReplaceAllStringFunc(line, func(m string) string {
		sub := singFromAddrRe.FindStringSubmatch(m)
		if len(sub) != 3 {
			return m
		}
		host := stripHostPort(sub[2])
		return sub[1] + SanitizeSource(host, s.resolver)
	})
	out = s.replaceConfiguredRelayIPs(out)
	if !s.cfg.LLM.AllowDomains {
		if m := singComponentRe.FindStringSubmatch(out); len(m) == 3 {
			prefix, body := m[1], m[2]
			body = scrubDomainsFromText(body)
			out = prefix + body
		} else {
			scrubbed := scrubDomainsFromText(out)
			// Fail closed: if an unrecognized line format cannot be parsed cleanly
			// and still contains URL/host-like tokens, suppress its raw body.
			if domainTokenRe.MatchString(scrubbed) || urlTokenRe.MatchString(scrubbed) {
				return "[redacted-line]"
			}
			out = scrubbed
		}
	}
	return out
}

func (s *Scanner) sanitizeProxyGuardLine(line string) string {
	out := s.replaceConfiguredRelayIPs(line)
	out = genericFromIP.ReplaceAllStringFunc(out, func(m string) string {
		sub := genericFromIP.FindStringSubmatch(m)
		if len(sub) != 3 {
			return m
		}
		host := stripHostPort(sub[2])
		if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
			return sub[1] + SanitizeSource(host, s.resolver)
		}
		return m
	})
	return out
}

func (s *Scanner) replaceConfiguredRelayIPs(line string) string {
	out := line
	for ip, label := range s.relayIPMap {
		out = replaceIPToken(out, ip, label)
	}
	return out
}

func replaceIPToken(line, ip, replacement string) string {
	if ip == "" || !strings.Contains(line, ip) {
		return line
	}
	isV6 := strings.Contains(ip, ":")
	var b strings.Builder
	start := 0
	for {
		idx := strings.Index(line[start:], ip)
		if idx < 0 {
			b.WriteString(line[start:])
			break
		}
		abs := start + idx
		end := abs + len(ip)
		leftOK := abs == 0 || !isIPTokenChar(line[abs-1], isV6)
		rightOK := end == len(line) || !isIPTokenChar(line[end], isV6)
		b.WriteString(line[start:abs])
		if leftOK && rightOK {
			b.WriteString(replacement)
		} else {
			b.WriteString(ip)
		}
		start = end
	}
	return b.String()
}

func isIPTokenChar(c byte, isV6 bool) bool {
	if (c >= '0' && c <= '9') || c == '.' {
		return true
	}
	if isV6 && ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == ':') {
		return true
	}
	return false
}

func sanitizeSSHDLine(line string) string {
	return sshAcceptedRe.ReplaceAllString(line, "${1}"+RedactedIPText)
}

func (s *Scanner) location() *time.Location {
	if s.cfg != nil && s.cfg.Location() != nil {
		return s.cfg.Location()
	}
	return time.UTC
}

func normalizeWindow(from, to time.Time, loc *time.Location) (time.Time, time.Time, bool) {
	if to.IsZero() {
		to = time.Now().In(loc)
	}
	if from.IsZero() {
		from = to.Add(-1 * time.Hour)
	}
	if from.After(to) {
		from, to = to, from
	}
	clamped := false
	if to.Sub(from) > MaxScanWindow {
		from = to.Add(-MaxScanWindow)
		clamped = true
	}
	return from, to, clamped
}

func clampInt(val, def, maxVal int) int {
	if val <= 0 {
		return def
	}
	if val > maxVal {
		return maxVal
	}
	return val
}

func stripHostPort(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err == nil {
		return host
	}
	return strings.Trim(addr, "[]")
}

func formatSiteKey(hostLower string, keepExact, allowDomains bool) string {
	if !allowDomains {
		return RedactedTargetText
	}
	if hostLower == "" {
		return "(unknown)"
	}
	if keepExact {
		return hostLower
	}
	trimmed := strings.Trim(hostLower, "[]")
	if _, err := netip.ParseAddr(trimmed); err == nil {
		return trimmed
	}
	h := strings.TrimSuffix(trimmed, ".")
	parts := strings.Split(h, ".")
	if len(parts) < 2 {
		return h
	}
	return parts[len(parts)-2] + "." + parts[len(parts)-1]
}

func topSubdomains(counts map[string]int, n int) []string {
	if len(counts) == 0 {
		return nil
	}
	type pair struct {
		sub string
		cnt int
	}
	list := make([]pair, 0, len(counts))
	for sub, cnt := range counts {
		list = append(list, pair{sub: sub, cnt: cnt})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].cnt != list[j].cnt {
			return list[i].cnt > list[j].cnt
		}
		return list[i].sub < list[j].sub
	})
	if len(list) > n {
		list = list[:n]
	}
	out := make([]string, len(list))
	for i, p := range list {
		out[i] = p.sub
	}
	return out
}

func buildScanNote(clamped bool, meta streamMeta) string {
	var notes []string
	if clamped {
		notes = append(notes, "时间窗口超过 24 小时上限，已自动裁剪为最近 24 小时")
	}
	if meta.timestampsMissing {
		notes = append(notes, "日志文件缺少墙钟时间戳，已降级读取文件末尾记录（无法按精确时间窗过滤）")
	}
	if meta.truncated {
		notes = append(notes, "已触及单次扫描字节或行数上限，请缩小时间窗口或增加过滤条件")
	}
	return strings.Join(notes, "；")
}
