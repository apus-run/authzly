// Package soak defines the metrics shared by the cluster test and its offline report.
package soak

import (
	"fmt"
	"strings"
	"time"
)

// Sample is collected between windows, after all writers have been accounted for.
type Sample struct {
	Window, Readers                        int
	Requests, Decisions, Probes            int
	Elapsed, WallInterval, P95, P99, Drain time.Duration
	RSSKiB                                 [3]int
	Clients                                int
	AuditRows, AuditBytes, WALBytes        int64
}

// Rate includes gaps between samples. A monotonic clock can pause during
// host sleep. Older logs lack WallInterval and use the timed request window.
func (s Sample) Rate() float64 {
	return float64(s.Requests) / max(s.Elapsed, s.WallInterval).Seconds()
}

// Limits are optional. Zero disables an individual gate.
type Limits struct {
	MaxP99     time.Duration
	MaxRSSMiB  int
	MinRPS     int
	MinDiskMiB int
}

// CheckRSS enforces the per-process safety limit, including burst windows.
func (b Limits) CheckRSS(s Sample) error {
	for i, v := range s.RSSKiB {
		if b.MaxRSSMiB > 0 && (v-1)/1024 >= b.MaxRSSMiB {
			return fmt.Errorf("node %d RSS %d KiB exceeds %d MiB", i, v, b.MaxRSSMiB)
		}
	}
	return nil
}

// CheckRate checks the pacing and latency of one steady-state window.
func (b Limits) CheckRate(s Sample) error {
	if s.Window == 0 {
		return nil
	}
	if b.MaxP99 > 0 && s.P99 > b.MaxP99 {
		return fmt.Errorf("p99 %s exceeds %s", s.P99, b.MaxP99)
	}
	if rate := s.Rate(); rate < float64(b.MinRPS) {
		return fmt.Errorf("%.2f req/s below %d", rate, b.MinRPS)
	}
	return nil
}

// CheckStorage rejects memory filesystems and relaxed durability. A device
// path alone cannot prove that two volumes have independent physical backing.
func CheckStorage(device, fsync, fullPages, commit string) error {
	if !strings.HasPrefix(device, "/dev/") || device == "/dev/shm" || strings.HasPrefix(device, "/dev/ram") || strings.HasPrefix(device, "/dev/zram") {
		return fmt.Errorf("expected a disk-backed PostgreSQL data directory, got %q", device)
	}
	const enabled = "on"
	if fsync != enabled || fullPages != enabled || commit != enabled {
		return fmt.Errorf("require fsync, full_page_writes and synchronous_commit on")
	}
	return nil
}
