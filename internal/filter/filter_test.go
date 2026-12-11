package filter

import (
	"net/netip"
	"strings"
	"testing"
)

func TestParseValid(t *testing.T) {
	tests := []struct {
		name      string
		pid       uint64
		srcIP     string
		dstIP     string
		srcPort   uint64
		dstPort   uint64
		allEvents bool
		wantSrc   netip.Addr
		wantDst   netip.Addr
	}{
		{
			name: "no filters",
		},
		{
			name:    "ipv4 all filters",
			pid:     1234,
			srcIP:   "10.0.0.1",
			dstIP:   "192.168.1.50",
			srcPort: 45678,
			dstPort: 443,
			wantSrc: netip.MustParseAddr("10.0.0.1"),
			wantDst: netip.MustParseAddr("192.168.1.50"),
		},
		{
			name:      "ipv6 filters with all events",
			srcIP:     "2001:db8::1",
			dstIP:     "::1",
			dstPort:   8080,
			allEvents: true,
			wantSrc:   netip.MustParseAddr("2001:db8::1"),
			wantDst:   netip.MustParseAddr("::1"),
		},
		{
			name:    "ipv4-mapped ipv6 unmapped to ipv4",
			srcIP:   "::ffff:127.0.0.1",
			wantSrc: netip.MustParseAddr("127.0.0.1"),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse(tc.pid, tc.srcIP, tc.dstIP, tc.srcPort, tc.dstPort, tc.allEvents)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cfg.PID != uint32(tc.pid) {
				t.Errorf("PID = %d, want %d", cfg.PID, tc.pid)
			}
			if cfg.SrcPort != uint16(tc.srcPort) {
				t.Errorf("SrcPort = %d, want %d", cfg.SrcPort, tc.srcPort)
			}
			if cfg.DstPort != uint16(tc.dstPort) {
				t.Errorf("DstPort = %d, want %d", cfg.DstPort, tc.dstPort)
			}
			if cfg.SrcIP != tc.wantSrc {
				t.Errorf("SrcIP = %v, want %v", cfg.SrcIP, tc.wantSrc)
			}
			if cfg.DstIP != tc.wantDst {
				t.Errorf("DstIP = %v, want %v", cfg.DstIP, tc.wantDst)
			}
			if cfg.AllEvents != tc.allEvents {
				t.Errorf("AllEvents = %v, want %v", cfg.AllEvents, tc.allEvents)
			}
		})
	}
}

func TestParseInvalid(t *testing.T) {
	tests := []struct {
		name    string
		pid     uint64
		srcIP   string
		dstIP   string
		srcPort uint64
		dstPort uint64
	}{
		{name: "bad src ip", srcIP: "999.0.0.1"},
		{name: "bad dst ip", dstIP: "not-an-ip"},
		{name: "src port overflow", srcPort: 65536},
		{name: "dst port overflow", dstPort: 70000},
		{name: "pid overflow", pid: 1 << 33},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse(tc.pid, tc.srcIP, tc.dstIP, tc.srcPort, tc.dstPort, false); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestConfigString(t *testing.T) {
	cfg, _ := Parse(42, "127.0.0.1", "", 0, 443, false)
	s := cfg.String()
	for _, want := range []string{"pid=42", "src_ip=127.0.0.1", "dst_port=443", "window-changes-only"} {
		if !strings.Contains(s, want) {
			t.Errorf("Config.String() = %q, missing %q", s, want)
		}
	}
}
