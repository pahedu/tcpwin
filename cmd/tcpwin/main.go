//go:build linux

package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/pahedu/net_tools/tcp_tools/internal/filter"
	"github.com/pahedu/net_tools/tcp_tools/internal/output"
	"github.com/pahedu/net_tools/tcp_tools/internal/tracer"
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	var (
		pid           uint64
		srcIP         string
		dstIP         string
		srcPort       uint64
		dstPort       uint64
		outputPath    string
		allEvents     bool
		duration      time.Duration
		flushInterval time.Duration
		showVersion   bool
	)

	flag.Uint64Var(&pid, "pid", 0, "Filter by process ID (0 = any)")
	flag.StringVar(&srcIP, "src-ip", "", "Filter by local/source IPv4 or IPv6 address")
	flag.StringVar(&dstIP, "dst-ip", "", "Filter by remote/destination IPv4 or IPv6 address")
	flag.Uint64Var(&srcPort, "src-port", 0, "Filter by local/source TCP port (0 = any)")
	flag.Uint64Var(&dstPort, "dst-port", 0, "Filter by remote/destination TCP port (0 = any)")
	flag.StringVar(&outputPath, "output", "tcp_window_changes.csv", "Output CSV file path ('-' for stdout)")
	flag.StringVar(&outputPath, "o", "tcp_window_changes.csv", "Alias for -output")
	flag.BoolVar(&allEvents, "all-events", false, "Emit every TCP probe event instead of only window changes")
	flag.DurationVar(&duration, "duration", 0, "Optional capture duration (e.g. 30s, 5m; 0 = run until Ctrl+C)")
	flag.DurationVar(&flushInterval, "flush-interval", time.Second, "Interval for flushing CSV output to disk")
	flag.BoolVar(&showVersion, "version", false, "Print version information and exit")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "tcpwin - eBPF TCP window change analyzer\n\n")
		fmt.Fprintf(os.Stderr, "Usage: %s [flags]\n\nFlags:\n", os.Args[0])
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExamples:\n")
		fmt.Fprintf(os.Stderr, "  sudo %s -output windows.csv\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  sudo %s -pid 1234 -dst-port 443 -o https.csv\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  sudo %s -src-ip 10.0.0.5 -dst-ip 10.0.0.9 -dst-port 5201 -duration 30s\n", os.Args[0])
	}

	flag.Parse()

	if showVersion {
		fmt.Printf("tcpwin %s (commit=%s, built=%s, %s/%s)\n", version, commit, date, runtime.GOOS, runtime.GOARCH)
		return
	}

	logger := log.New(os.Stderr, "tcpwin: ", log.LstdFlags)

	cfg, err := filter.Parse(pid, srcIP, dstIP, srcPort, dstPort, allEvents)
	if err != nil {
		logger.Fatalf("invalid filter: %v", err)
	}

	if flushInterval <= 0 {
		flushInterval = time.Second
	}

	csvWriter, err := output.NewCSVWriter(outputPath)
	if err != nil {
		logger.Fatalf("open csv output: %v", err)
	}
	defer func() {
		if err := csvWriter.Close(); err != nil {
			logger.Printf("warning: close csv output: %v", err)
		}
	}()

	tr, err := tracer.New(cfg, logger)
	if err != nil {
		logger.Fatalf("start eBPF tracer (requires root or CAP_BPF+CAP_PERFMON): %v", err)
	}
	defer func() {
		if err := tr.Close(); err != nil {
			logger.Printf("warning: close tracer: %v", err)
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, duration)
		defer cancel()
	}

	logger.Printf("tracing started | filters: %s | output: %s", cfg.String(), outputPath)

	lastFlush := time.Now()
	err = tr.Run(ctx, func(ev output.Event) error {
		if err := csvWriter.Write(ev); err != nil {
			return fmt.Errorf("write csv row: %w", err)
		}
		if time.Since(lastFlush) >= flushInterval {
			if err := csvWriter.Flush(); err != nil {
				return fmt.Errorf("flush csv: %w", err)
			}
			lastFlush = time.Now()
		}
		return nil
	})
	if err != nil {
		logger.Fatalf("tracer error: %v", err)
	}

	if err := csvWriter.Flush(); err != nil {
		logger.Printf("warning: final csv flush: %v", err)
	}
	logger.Printf("stopped | wrote %d events to %s", csvWriter.Count(), outputPath)
}
