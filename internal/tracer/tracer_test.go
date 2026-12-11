//go:build linux

package tracer

import (
	"net/netip"
	"testing"
	"time"

	"github.com/pahedu/net_tools/tcp_tools/internal/filter"
)

func TestToBPFFilterConfig(t *testing.T) {
	cfg := filter.Config{
		PID:       987,
		SrcIP:     netip.MustParseAddr("192.168.10.5"),
		DstIP:     netip.MustParseAddr("2001:db8::1"),
		SrcPort:   12345,
		DstPort:   443,
		AllEvents: true,
	}

	got := toBPFFilterConfig(cfg)
	if got.Pid != 987 || got.SrcPort != 12345 || got.DstPort != 443 || got.AllEvents != 1 {
		t.Fatalf("unexpected scalar fields: %+v", got)
	}
	if got.SrcIpVer != 4 || got.SrcIp[0] != 192 || got.SrcIp[1] != 168 || got.SrcIp[2] != 10 || got.SrcIp[3] != 5 {
		t.Fatalf("unexpected src ip: ver=%d bytes=%v", got.SrcIpVer, got.SrcIp[:4])
	}
	if got.DstIpVer != 6 || got.DstIp[0] != 0x20 || got.DstIp[1] != 0x01 || got.DstIp[15] != 0x01 {
		t.Fatalf("unexpected dst ip: ver=%d bytes=%v", got.DstIpVer, got.DstIp)
	}
}

func TestDecodeEventIPv4Mapped(t *testing.T) {
	boot := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var raw tcpwinTcpWinEvent
	raw.TsNs = uint64(5 * time.Second)
	raw.Pid = 100
	raw.Family = afInet6
	raw.EventType = 1
	raw.CaState = 3
	raw.SrcPort = 8080
	raw.DstPort = 54321
	raw.SndCwnd = 20
	raw.RcvWnd = 65536
	copy(raw.Comm[:], "nginx\x00extra")
	// ::ffff:127.0.0.1
	raw.SrcIp = [16]uint8{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1}
	raw.DstIp = [16]uint8{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 2}

	ev := decodeEvent(raw, boot)
	if ev.Family != "ipv4" || ev.SrcIP != "127.0.0.1" || ev.DstIP != "10.0.0.2" {
		t.Fatalf("unexpected decoded addrs: family=%s src=%s dst=%s", ev.Family, ev.SrcIP, ev.DstIP)
	}
	if ev.Comm != "nginx" || ev.EventType != "rcv_estab" || ev.CAState != "RECOVERY" {
		t.Fatalf("unexpected decoded metadata: comm=%q event=%q ca=%q", ev.Comm, ev.EventType, ev.CAState)
	}
	if !ev.Timestamp.Equal(boot.Add(5 * time.Second)) {
		t.Fatalf("unexpected timestamp: %v", ev.Timestamp)
	}
}

func TestLoadCollectionSpec(t *testing.T) {
	spec, err := loadTcpwin()
	if err != nil {
		t.Fatalf("loadTcpwin embedded BPF spec failed: %v", err)
	}
	if _, ok := spec.Maps["events"]; !ok {
		t.Fatalf("expected 'events' ringbuf map in BPF spec")
	}
	if _, ok := spec.Maps["filter_map"]; !ok {
		t.Fatalf("expected 'filter_map' map in BPF spec")
	}
	if _, ok := spec.Programs["kprobe_tcp_rcv_established"]; !ok {
		t.Fatalf("expected 'kprobe_tcp_rcv_established' program in BPF spec")
	}
}
