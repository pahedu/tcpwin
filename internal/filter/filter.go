package filter

import (
	"fmt"
	"math"
	"net/netip"
	"strings"
)

// Config holds validated user-supplied filters for TCP window tracing.
// Zero values mean "unfiltered" (match anything).
type Config struct {
	PID       uint32
	SrcIP     netip.Addr
	DstIP     netip.Addr
	SrcPort   uint16
	DstPort   uint16
	AllEvents bool
}

// Parse validates raw CLI flag values and returns a Config.
func Parse(pid uint64, srcIP, dstIP string, srcPort, dstPort uint64, allEvents bool) (Config, error) {
	var cfg Config
	cfg.AllEvents = allEvents

	if pid > math.MaxUint32 {
		return cfg, fmt.Errorf("invalid pid %d: exceeds uint32 range", pid)
	}
	cfg.PID = uint32(pid)

	if srcPort > math.MaxUint16 {
		return cfg, fmt.Errorf("invalid src-port %d: must be between 0 and 65535", srcPort)
	}
	cfg.SrcPort = uint16(srcPort)

	if dstPort > math.MaxUint16 {
		return cfg, fmt.Errorf("invalid dst-port %d: must be between 0 and 65535", dstPort)
	}
	cfg.DstPort = uint16(dstPort)

	if srcIP != "" {
		addr, err := parseIP(srcIP)
		if err != nil {
			return cfg, fmt.Errorf("invalid src-ip %q: %w", srcIP, err)
		}
		cfg.SrcIP = addr
	}

	if dstIP != "" {
		addr, err := parseIP(dstIP)
		if err != nil {
			return cfg, fmt.Errorf("invalid dst-ip %q: %w", dstIP, err)
		}
		cfg.DstIP = addr
	}

	return cfg, nil
}

func parseIP(raw string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return netip.Addr{}, err
	}
	// Normalize IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1 -> 127.0.0.1).
	return addr.Unmap(), nil
}

// String returns a concise human-readable summary of active filters.
func (c Config) String() string {
	var parts []string
	if c.PID != 0 {
		parts = append(parts, fmt.Sprintf("pid=%d", c.PID))
	}
	if c.SrcIP.IsValid() {
		parts = append(parts, fmt.Sprintf("src_ip=%s", c.SrcIP.String()))
	}
	if c.SrcPort != 0 {
		parts = append(parts, fmt.Sprintf("src_port=%d", c.SrcPort))
	}
	if c.DstIP.IsValid() {
		parts = append(parts, fmt.Sprintf("dst_ip=%s", c.DstIP.String()))
	}
	if c.DstPort != 0 {
		parts = append(parts, fmt.Sprintf("dst_port=%d", c.DstPort))
	}
	if len(parts) == 0 {
		parts = append(parts, "none (all TCP traffic)")
	}
	if c.AllEvents {
		parts = append(parts, "mode=all-events")
	} else {
		parts = append(parts, "mode=window-changes-only")
	}
	return strings.Join(parts, ", ")
}
