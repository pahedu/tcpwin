package output

import (
	"bytes"
	"encoding/csv"
	"testing"
	"time"
)

func TestCSVWriter(t *testing.T) {
	var buf bytes.Buffer
	cw, err := NewCSVWriterFromIO(&buf, nil)
	if err != nil {
		t.Fatalf("NewCSVWriterFromIO: %v", err)
	}

	ts := time.Date(2026, 12, 10, 12, 0, 0, 123456789, time.UTC)
	ev := Event{
		Timestamp:   ts,
		KtimeNs:     987654321,
		EventType:   "rcv_estab",
		PID:         4242,
		Comm:        "curl",
		Family:      "ipv4",
		SrcIP:       "10.0.0.5",
		SrcPort:     54321,
		DstIP:       "93.184.216.34",
		DstPort:     443,
		SndCwnd:     10,
		SndSsthresh: 2147483647,
		CAState:     "OPEN",
		SndWnd:      65535,
		RcvWnd:      131072,
		RcvSsthresh: 64088,
		PacketsOut:  3,
		SRTTUs:      12500,
		MSS:         1448,
		SkRcvBuf:    262144,
		SkSndBuf:    131072,
	}

	if err := cw.Write(ev); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := cw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if cw.Count() != 1 {
		t.Fatalf("Count = %d, want 1", cw.Count())
	}

	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("got %d rows, want 2", len(rows))
	}
	if len(rows[0]) != len(CSVHeader) {
		t.Fatalf("header cols = %d, want %d", len(rows[0]), len(CSVHeader))
	}
	if rows[1][0] != "2026-12-10T12:00:00.123456789Z" {
		t.Errorf("timestamp = %q", rows[1][0])
	}
	if rows[1][2] != "rcv_estab" || rows[1][3] != "4242" || rows[1][4] != "curl" {
		t.Errorf("unexpected metadata cols: %v", rows[1][2:5])
	}
	if rows[1][10] != "10" || rows[1][12] != "OPEN" || rows[1][13] != "65535" || rows[1][14] != "131072" {
		t.Errorf("unexpected window cols: %v", rows[1][10:16])
	}
}
