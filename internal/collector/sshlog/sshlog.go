package sshlog

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"proxy-guard/internal/detector"
	"proxy-guard/internal/identity"
)

const FailureAggregateWindow = 5 * time.Minute

var (
	acceptedRe = regexp.MustCompile(`Accepted\s+\S+\s+for\s+(\S+)\s+from\s+(\S+)`)
	failedRe   = regexp.MustCompile(`(?:Failed\s+\S+\s+for\s+(?:invalid\s+user\s+)?(\S+)|Invalid\s+user\s+(\S+))\s+from\s+(\S+)`)
)

type Monitor struct {
	sshPort int

	mu             sync.Mutex
	failWindowFrom time.Time
	failCount      int
	failIPs        map[string]int
}

func NewMonitor(sshPort int) *Monitor {
	return &Monitor{
		sshPort: sshPort,
		failIPs: make(map[string]int),
	}
}

// HandleLine parses a single sshd journal line.
// Successful logins immediately produce an alert (never with block buttons).
// Failed logins accumulate and flush via FlushFailures every 5 minutes.
func (m *Monitor) HandleLine(line string, now time.Time) (detector.Alert, bool) {
	if match := acceptedRe.FindStringSubmatch(line); len(match) == 3 {
		user, srcIP := match[1], match[2]
		msg := fmt.Sprintf("落地机 SSH(%d) 成功登录：%s，来源 %s", m.sshPort, user, srcIP)
		return detector.Alert{
			Rule: detector.RuleSSHLogin,
			Time: now,
			Attribution: identity.Attribution{
				Source:     srcIP,
				InboundTag: fmt.Sprintf("sshd:%d", m.sshPort),
				Protocol:   "ssh",
				User:       user,
			},
			Message:  msg,
			Snapshot: detector.AlertSnapshot{Count: 1, TargetPort: m.sshPort, Level: "success"},
		}, true
	}

	if match := failedRe.FindStringSubmatch(line); len(match) == 4 {
		srcIP := match[3]
		m.mu.Lock()
		if m.failCount == 0 {
			m.failWindowFrom = now
		}
		m.failCount++
		m.failIPs[srcIP]++
		m.mu.Unlock()
	}
	return detector.Alert{}, false
}

func (m *Monitor) FlushFailures(now time.Time) (detector.Alert, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.failCount == 0 || now.Sub(m.failWindowFrom) < FailureAggregateWindow {
		return detector.Alert{}, false
	}

	ips := make([]string, 0, len(m.failIPs))
	for ip, cnt := range m.failIPs {
		ips = append(ips, fmt.Sprintf("%s(%d)", ip, cnt))
	}
	sort.Strings(ips)

	count := m.failCount
	m.failCount = 0
	m.failIPs = make(map[string]int)
	m.failWindowFrom = time.Time{}

	msg := fmt.Sprintf("落地机 SSH(%d) 近 5 分钟失败登录 %d 次，来源：%s", m.sshPort, count, strings.Join(ips, ", "))
	return detector.Alert{
		Rule: detector.RuleSSHLogin,
		Time: now,
		Attribution: identity.Attribution{
			Source:     identity.Wildcard,
			InboundTag: fmt.Sprintf("sshd:%d", m.sshPort),
			Protocol:   "ssh",
			User:       identity.Wildcard,
		},
		Message:  msg,
		Snapshot: detector.AlertSnapshot{Count: count, TargetPort: m.sshPort, Level: "failure"},
	}, true
}

// JournaldRunner streams sshd journal lines via journalctl.
type JournaldRunner struct{}

func (JournaldRunner) Run(ctx context.Context, onLine func(string)) error {
	cmd := exec.CommandContext(ctx, "journalctl", "-u", "ssh", "-u", "sshd", "-f", "-n", "0", "-o", "cat")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		if onLine != nil {
			onLine(scanner.Text())
		}
	}
	waitErr := cmd.Wait()
	if ctx.Err() != nil || errors.Is(waitErr, context.Canceled) {
		return nil
	}
	return waitErr
}
