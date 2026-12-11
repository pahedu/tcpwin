//go:build linux

package tracer

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/pahedu/net_tools/tcp_tools/internal/filter"
	"github.com/pahedu/net_tools/tcp_tools/internal/output"
)

const (
	afInet  = 2
	afInet6 = 10
)

// Tracer manages the lifecycle of the eBPF programs, maps, and ringbuf reader.
type Tracer struct {
	objs     tcpwinObjects
	links    []link.Link
	reader   *ringbuf.Reader
	bootTime time.Time
	logger   *log.Logger
}

// New loads the eBPF program, configures kernel-side filters, and attaches probes.
func New(cfg filter.Config, logger *log.Logger) (*Tracer, error) {
	if logger == nil {
		logger = log.Default()
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock rlimit: %w", err)
	}

	var objs tcpwinObjects
	if err := loadTcpwinObjects(&objs, nil); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("load eBPF objects (verifier error): %+v", ve)
		}
		return nil, fmt.Errorf("load eBPF objects: %w", err)
	}

	t := &Tracer{
		objs:     objs,
		bootTime: computeBootTime(),
		logger:   logger,
	}

	// Write filter configuration before attaching any probes.
	bpfCfg := toBPFFilterConfig(cfg)
	var key uint32 = 0
	if err := t.objs.FilterMap.Put(key, bpfCfg); err != nil {
		_ = t.Close()
		return nil, fmt.Errorf("configure filter_map: %w", err)
	}

	if err := t.attachProbes(); err != nil {
		_ = t.Close()
		return nil, err
	}

	rd, err := ringbuf.NewReader(t.objs.Events)
	if err != nil {
		_ = t.Close()
		return nil, fmt.Errorf("open ringbuf reader: %w", err)
	}
	t.reader = rd

	return t, nil
}

func (t *Tracer) attachProbes() error {
	attachKprobe := func(symbol string, prog *ebpf.Program, optional bool) error {
		l, err := link.Kprobe(symbol, prog, nil)
		if err != nil {
			if optional {
				t.logger.Printf("warning: optional kprobe %s not attached: %v", symbol, err)
				return nil
			}
			return fmt.Errorf("attach kprobe %s: %w", symbol, err)
		}
		t.links = append(t.links, l)
		return nil
	}

	attachKretprobe := func(symbol string, prog *ebpf.Program, optional bool) error {
		l, err := link.Kretprobe(symbol, prog, nil)
		if err != nil {
			if optional {
				t.logger.Printf("warning: optional kretprobe %s not attached: %v", symbol, err)
				return nil
			}
			return fmt.Errorf("attach kretprobe %s: %w", symbol, err)
		}
		t.links = append(t.links, l)
		return nil
	}

	// Process-context PID mapping probes
	if err := attachKprobe("tcp_v4_connect", t.objs.KprobeTcpV4Connect, false); err != nil {
		return err
	}
	if err := attachKprobe("tcp_v6_connect", t.objs.KprobeTcpV6Connect, true); err != nil {
		return err
	}
	if err := attachKretprobe("inet_csk_accept", t.objs.KretprobeInetCskAccept, false); err != nil {
		return err
	}

	// Window monitoring probes
	if err := attachKprobe("tcp_rcv_established", t.objs.KprobeTcpRcvEstablished, false); err != nil {
		return err
	}
	if l, err := link.Kprobe("__tcp_transmit_skb", t.objs.KprobeTcpTransmitSkb, nil); err == nil {
		t.links = append(t.links, l)
	} else if l2, err2 := link.Kprobe("tcp_transmit_skb", t.objs.KprobeTcpTransmitSkb, nil); err2 == nil {
		t.links = append(t.links, l2)
	} else {
		t.logger.Printf("warning: optional transmit kprobe (__tcp_transmit_skb/tcp_transmit_skb) not attached: %v", err)
	}
	if err := attachKprobe("tcp_sendmsg", t.objs.KprobeTcpSendmsg, false); err != nil {
		return err
	}
	if err := attachKprobe("tcp_recvmsg", t.objs.KprobeTcpRecvmsg, false); err != nil {
		return err
	}
	if err := attachKprobe("tcp_enter_cwr", t.objs.KprobeTcpEnterCwr, true); err != nil {
		return err
	}
	if err := attachKprobe("tcp_enter_loss", t.objs.KprobeTcpEnterLoss, true); err != nil {
		return err
	}

	// Cleanup probe
	if err := attachKprobe("tcp_close", t.objs.KprobeTcpClose, false); err != nil {
		return err
	}

	return nil
}

// Run consumes events from the eBPF ring buffer until ctx is cancelled.
func (t *Tracer) Run(ctx context.Context, onEvent func(output.Event) error) error {
	go func() {
		<-ctx.Done()
		_ = t.reader.Close()
	}()

	var raw tcpwinTcpWinEvent
	for {
		rec, err := t.reader.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("read ringbuf: %w", err)
		}

		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &raw); err != nil {
			t.logger.Printf("warning: decode ringbuf sample: %v", err)
			continue
		}

		ev := decodeEvent(raw, t.bootTime)
		if err := onEvent(ev); err != nil {
			return err
		}
	}
}

// Close detaches all probes and releases eBPF resources.
func (t *Tracer) Close() error {
	var firstErr error
	if t.reader != nil {
		if err := t.reader.Close(); err != nil && !errors.Is(err, ringbuf.ErrClosed) && firstErr == nil {
			firstErr = err
		}
	}
	for _, l := range t.links {
		if err := l.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	t.links = nil
	if err := t.objs.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

func toBPFFilterConfig(cfg filter.Config) tcpwinFilterConfig {
	var out tcpwinFilterConfig
	out.Pid = cfg.PID
	out.SrcPort = cfg.SrcPort
	out.DstPort = cfg.DstPort
	if cfg.AllEvents {
		out.AllEvents = 1
	}

	if cfg.SrcIP.IsValid() {
		if cfg.SrcIP.Is4() {
			out.SrcIpVer = 4
			b := cfg.SrcIP.As4()
			copy(out.SrcIp[:4], b[:])
		} else {
			out.SrcIpVer = 6
			b := cfg.SrcIP.As16()
			copy(out.SrcIp[:], b[:])
		}
	}

	if cfg.DstIP.IsValid() {
		if cfg.DstIP.Is4() {
			out.DstIpVer = 4
			b := cfg.DstIP.As4()
			copy(out.DstIp[:4], b[:])
		} else {
			out.DstIpVer = 6
			b := cfg.DstIP.As16()
			copy(out.DstIp[:], b[:])
		}
	}

	return out
}

func decodeEvent(raw tcpwinTcpWinEvent, bootTime time.Time) output.Event {
	family, srcIP, dstIP := decodeAddrs(raw.Family, raw.SrcIp, raw.DstIp)
	return output.Event{
		Timestamp:   bootTime.Add(time.Duration(raw.TsNs)).UTC(),
		KtimeNs:     raw.TsNs,
		EventType:   eventTypeName(raw.EventType),
		PID:         raw.Pid,
		Comm:        cString(raw.Comm[:]),
		Family:      family,
		SrcIP:       srcIP,
		SrcPort:     raw.SrcPort,
		DstIP:       dstIP,
		DstPort:     raw.DstPort,
		SndCwnd:     raw.SndCwnd,
		SndSsthresh: raw.SndSsthresh,
		CAState:     caStateName(raw.CaState),
		SndWnd:      raw.SndWnd,
		RcvWnd:      raw.RcvWnd,
		RcvSsthresh: raw.RcvSsthresh,
		PacketsOut:  raw.PacketsOut,
		SRTTUs:      raw.SrttUs,
		MSS:         raw.MssCache,
		SkRcvBuf:    raw.SkRcvbuf,
		SkSndBuf:    raw.SkSndbuf,
	}
}

func decodeAddrs(family uint8, srcRaw, dstRaw [16]uint8) (string, string, string) {
	if family == afInet {
		s := netip.AddrFrom4([4]byte{srcRaw[0], srcRaw[1], srcRaw[2], srcRaw[3]})
		d := netip.AddrFrom4([4]byte{dstRaw[0], dstRaw[1], dstRaw[2], dstRaw[3]})
		return "ipv4", s.String(), d.String()
	}
	if family == afInet6 {
		s := netip.AddrFrom16(srcRaw).Unmap()
		d := netip.AddrFrom16(dstRaw).Unmap()
		if s.Is4() && d.Is4() {
			return "ipv4", s.String(), d.String()
		}
		return "ipv6", s.String(), d.String()
	}
	return fmt.Sprintf("unknown(%d)", family), "", ""
}

func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

func eventTypeName(t uint8) string {
	switch t {
	case 1:
		return "rcv_estab"
	case 2:
		return "xmit"
	case 3:
		return "send"
	case 4:
		return "recv"
	case 5:
		return "cwr"
	case 6:
		return "loss"
	default:
		return fmt.Sprintf("unknown(%d)", t)
	}
}

func caStateName(s uint8) string {
	switch s {
	case 0:
		return "OPEN"
	case 1:
		return "DISORDER"
	case 2:
		return "CWR"
	case 3:
		return "RECOVERY"
	case 4:
		return "LOSS"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", s)
	}
}

func computeBootTime() time.Time {
	now := time.Now().UTC()
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return now
	}
	return now.Add(-time.Duration(ts.Nano()))
}
