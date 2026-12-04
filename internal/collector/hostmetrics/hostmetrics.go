package hostmetrics

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	gnet "github.com/shirou/gopsutil/v4/net"

	"proxy-guard/internal/config"
)

type HostStats struct {
	CPUPercent      float64
	MemUsedPercent  float64
	MemUsedBytes    uint64
	MemTotalBytes   uint64
	DiskUsedPercent float64
	DiskUsedBytes   uint64
	DiskTotalBytes  uint64
	Load1           float64
}

type NICCounter struct {
	RX uint64
	TX uint64
}

type Provider interface {
	ReadHostStats(ctx context.Context) (HostStats, error)
	ReadNICCounter(ctx context.Context, iface string) (NICCounter, error)
}

type GopsutilProvider struct{}

func (GopsutilProvider) ReadHostStats(ctx context.Context) (HostStats, error) {
	var out HostStats
	if pcts, err := cpu.PercentWithContext(ctx, 0, false); err == nil && len(pcts) > 0 {
		out.CPUPercent = pcts[0]
	}
	if vm, err := mem.VirtualMemoryWithContext(ctx); err == nil && vm != nil {
		out.MemUsedPercent = vm.UsedPercent
		out.MemUsedBytes = vm.Used
		out.MemTotalBytes = vm.Total
	}
	if du, err := disk.UsageWithContext(ctx, "/"); err == nil && du != nil {
		out.DiskUsedPercent = du.UsedPercent
		out.DiskUsedBytes = du.Used
		out.DiskTotalBytes = du.Total
	}
	if la, err := load.AvgWithContext(ctx); err == nil && la != nil {
		out.Load1 = la.Load1
	}
	return out, nil
}

func (GopsutilProvider) ReadNICCounter(ctx context.Context, iface string) (NICCounter, error) {
	counters, err := gnet.IOCountersWithContext(ctx, true)
	if err != nil {
		return NICCounter{}, err
	}
	for _, c := range counters {
		if c.Name == iface {
			return NICCounter{RX: c.BytesRecv, TX: c.BytesSent}, nil
		}
	}
	return NICCounter{}, fmt.Errorf("network interface %q not found", iface)
}

type NICTracker struct {
	mu          sync.Mutex
	hasBaseline bool
	prevRX      uint64
	prevTX      uint64
}

func NewNICTracker() *NICTracker {
	return &NICTracker{}
}

// RecordSample computes positive rx/tx byte deltas from cumulative NIC counters.
// Counter wrap-around or reboot (cur < prev) resets baseline safely without negative deltas.
func (t *NICTracker) RecordSample(cur NICCounter) (rxDelta, txDelta int64) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if !t.hasBaseline {
		t.hasBaseline = true
		t.prevRX = cur.RX
		t.prevTX = cur.TX
		return 0, 0
	}

	if cur.RX >= t.prevRX {
		rxDelta = int64(cur.RX - t.prevRX)
	}
	if cur.TX >= t.prevTX {
		txDelta = int64(cur.TX - t.prevTX)
	}
	t.prevRX = cur.RX
	t.prevTX = cur.TX
	return rxDelta, txDelta
}

// BillingCycleBounds returns the current billing cycle ID ("YYYY-MM"), its start
// timestamp, and the next reset timestamp at 00:00 in loc.
func BillingCycleBounds(now time.Time, resetDay int, loc *time.Location) (cycleID string, start, nextReset time.Time) {
	if loc == nil {
		loc = time.UTC
	}
	if resetDay < 1 || resetDay > 28 {
		resetDay = 1
	}
	local := now.In(loc)
	year, month, day := local.Date()
	if day >= resetDay {
		start = time.Date(year, month, resetDay, 0, 0, 0, 0, loc)
		nextReset = time.Date(year, month+1, resetDay, 0, 0, 0, 0, loc)
	} else {
		start = time.Date(year, month-1, resetDay, 0, 0, 0, 0, loc)
		nextReset = time.Date(year, month, resetDay, 0, 0, 0, 0, loc)
	}
	cycleID = start.Format("2006-01")
	return cycleID, start, nextReset
}

func BilledBytes(rx, tx int64, mode config.BillingMode) int64 {
	switch mode {
	case config.BillingModeMax:
		return max(rx, tx)
	case config.BillingModeOutOnly:
		return tx
	default:
		return rx + tx
	}
}
