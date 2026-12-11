package output

import (
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"
)

// Event is a decoded TCP window observation ready for export.
type Event struct {
	Timestamp   time.Time
	KtimeNs     uint64
	EventType   string
	PID         uint32
	Comm        string
	Family      string
	SrcIP       string
	SrcPort     uint16
	DstIP       string
	DstPort     uint16
	SndCwnd     uint32
	SndSsthresh uint32
	CAState     string
	SndWnd      uint32
	RcvWnd      uint32
	RcvSsthresh uint32
	PacketsOut  uint32
	SRTTUs      uint32
	MSS         uint32
	SkRcvBuf    int32
	SkSndBuf    int32
}

// CSVHeader defines the column order written to the CSV output.
var CSVHeader = []string{
	"timestamp",
	"ktime_ns",
	"event",
	"pid",
	"comm",
	"family",
	"src_ip",
	"src_port",
	"dst_ip",
	"dst_port",
	"snd_cwnd",
	"snd_ssthresh",
	"ca_state",
	"snd_wnd",
	"rcv_wnd",
	"rcv_ssthresh",
	"packets_out",
	"srtt_us",
	"mss",
	"sk_rcvbuf",
	"sk_sndbuf",
}

// CSVWriter streams TCP window events as CSV rows.
type CSVWriter struct {
	writer *csv.Writer
	closer io.Closer
	count  uint64
}

// NewCSVWriter creates a CSVWriter writing to path (or stdout if path == "-").
func NewCSVWriter(path string) (*CSVWriter, error) {
	if path == "-" {
		return NewCSVWriterFromIO(os.Stdout, nil)
	}
	f, err := os.Create(path)
	if err != nil {
		return nil, fmt.Errorf("create output file %q: %w", path, err)
	}
	cw, err := NewCSVWriterFromIO(f, f)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return cw, nil
}

// NewCSVWriterFromIO creates a CSVWriter backed by an arbitrary io.Writer.
func NewCSVWriterFromIO(w io.Writer, closer io.Closer) (*CSVWriter, error) {
	cw := &CSVWriter{
		writer: csv.NewWriter(w),
		closer: closer,
	}
	if err := cw.writer.Write(CSVHeader); err != nil {
		return nil, fmt.Errorf("write csv header: %w", err)
	}
	cw.writer.Flush()
	if err := cw.writer.Error(); err != nil {
		return nil, fmt.Errorf("flush csv header: %w", err)
	}
	return cw, nil
}

// Write appends one event as a CSV row.
func (c *CSVWriter) Write(ev Event) error {
	row := []string{
		ev.Timestamp.UTC().Format(time.RFC3339Nano),
		strconv.FormatUint(ev.KtimeNs, 10),
		ev.EventType,
		strconv.FormatUint(uint64(ev.PID), 10),
		ev.Comm,
		ev.Family,
		ev.SrcIP,
		strconv.FormatUint(uint64(ev.SrcPort), 10),
		ev.DstIP,
		strconv.FormatUint(uint64(ev.DstPort), 10),
		strconv.FormatUint(uint64(ev.SndCwnd), 10),
		strconv.FormatUint(uint64(ev.SndSsthresh), 10),
		ev.CAState,
		strconv.FormatUint(uint64(ev.SndWnd), 10),
		strconv.FormatUint(uint64(ev.RcvWnd), 10),
		strconv.FormatUint(uint64(ev.RcvSsthresh), 10),
		strconv.FormatUint(uint64(ev.PacketsOut), 10),
		strconv.FormatUint(uint64(ev.SRTTUs), 10),
		strconv.FormatUint(uint64(ev.MSS), 10),
		strconv.FormatInt(int64(ev.SkRcvBuf), 10),
		strconv.FormatInt(int64(ev.SkSndBuf), 10),
	}
	if err := c.writer.Write(row); err != nil {
		return err
	}
	c.count++
	return nil
}

// Flush flushes buffered CSV rows to the underlying writer.
func (c *CSVWriter) Flush() error {
	c.writer.Flush()
	return c.writer.Error()
}

// Count returns the number of data rows written.
func (c *CSVWriter) Count() uint64 {
	return c.count
}

// Close flushes pending data and closes the underlying file if owned.
func (c *CSVWriter) Close() error {
	flushErr := c.Flush()
	var closeErr error
	if c.closer != nil {
		closeErr = c.closer.Close()
	}
	if flushErr != nil {
		return flushErr
	}
	return closeErr
}
