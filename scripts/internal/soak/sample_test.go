package soak

import (
	"errors"
	"testing"
	"time"
)

func TestLimits(t *testing.T) {
	t.Parallel()
	limits := Limits{MaxP99: time.Second, MaxRSSMiB: 1, MinRPS: 10}
	for _, tc := range []struct {
		name                  string
		window, requests, rss int
		p99                   time.Duration
		fail                  bool
	}{
		{"exact", 1, 20, 1024, time.Second, false},
		{"peak on one process", 1, 20, 1025, time.Second, true},
		{"burst checks RSS", 0, 1, 1025, 2 * time.Second, true},
		{"burst ignores paced limits", 0, 1, 1024, 2 * time.Second, false},
		{"slow", 1, 20, 1024, time.Second + 1, true},
		{"underloaded", 1, 19, 1024, time.Second, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := Sample{Window: tc.window, Requests: tc.requests, Elapsed: 2 * time.Second, RSSKiB: [3]int{1024, tc.rss, 1024}, P99: tc.p99}
			if err := errors.Join(limits.CheckRSS(s), limits.CheckRate(s)); (err != nil) != tc.fail {
				t.Fatalf("unexpected result %v", err)
			}
			if err := errors.Join((Limits{}).CheckRSS(s), (Limits{}).CheckRate(s)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRateIncludesHostSleep(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		interval time.Duration
		want     float64
	}{
		{"old sample", 0, 60},
		{"clock adjustment", -time.Minute, 60},
		{"short interval", time.Second, 60},
		{"sleep", time.Hour, 0.5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := Sample{Window: 1, Requests: 1800, Elapsed: 30 * time.Second, WallInterval: tc.interval}
			if s.Rate() != tc.want {
				t.Fatalf("rate %f, want %f", s.Rate(), tc.want)
			}
			err := (Limits{MinRPS: 48}).CheckRate(s)
			if (err != nil) != (tc.want < 48) {
				t.Fatalf("unexpected gate result %v", err)
			}
		})
	}
}

func TestCheckStorage(t *testing.T) {
	t.Parallel()
	for _, device := range []string{"tmpfs", "overlay", "/dev/shm", "/dev/ram0", "/dev/zram1", ""} {
		if CheckStorage(device, "on", "on", "on") == nil {
			t.Errorf("accepted %q", device)
		}
	}
	for _, device := range []string{"/dev/disk3s5", "/dev/nvme0n1p1", "/dev/mapper/data"} {
		if err := CheckStorage(device, "on", "on", "on"); err != nil {
			t.Error(err)
		}
		for i := range 3 {
			settings := [3]string{"on", "on", "on"}
			settings[i] = "off"
			if CheckStorage(device, settings[0], settings[1], settings[2]) == nil {
				t.Errorf("accepted %v", settings)
			}
		}
	}
}
