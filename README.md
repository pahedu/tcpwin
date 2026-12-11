# tcpwin — eBPF TCP Window Change Analyzer

`tcpwin` is a standalone, single-binary eBPF CO-RE (Compile Once – Run Everywhere) tool written in Go (`cilium/ebpf`) and C that traces Linux TCP congestion and flow-control window changes and exports them to CSV.

## Features

- **Portable single static binary** (`CGO_ENABLED=0`) with eBPF CO-RE bytecode embedded — no clang, LLVM, or kernel headers required on the target machine.
- **Cross-architecture support**: builds cleanly for `linux/amd64` and `linux/arm64`.
- **Both congestion & flow-control windows**: tracks `snd_cwnd`, `snd_ssthresh`, `ca_state`, `snd_wnd`, `rcv_wnd`, `rcv_ssthresh`, `packets_out`, `srtt_us`, `mss`, `sk_rcvbuf`, and `sk_sndbuf`.
- **Accurate PID tracking**: maps sockets to owning processes (`pid`, `comm`) from process-context hooks (`tcp_v4_connect`, `tcp_v6_connect`, `inet_csk_accept`, `tcp_sendmsg`, `tcp_recvmsg`) so PID filtering works even for softirq RX events.
- **Kernel-side filtering**: filter by any combination of PID, source IP (IPv4/IPv6), destination IP (IPv4/IPv6), source port, and destination port.
- **Change-only deduplication**: by default, only emits rows when a socket's window metrics or CA state change (use `-all-events` to record every probe event).

## Requirements

- **Runtime**: Linux kernel **5.8+** with BTF enabled (`/sys/kernel/btf/vmlinux`) and `root` or `CAP_BPF` + `CAP_PERFMON` (eBPF is a Linux kernel subsystem; on macOS/Windows, run inside a Linux VM/Lima/WSL2 or Docker Linux container).
- **Build from source**: Go 1.22+, `clang`, and `make` (no `libbpf-dev` or `bpftool` needed).

## Quick Start

### Build locally

```bash
make build          # Build static binary for current host arch -> bin/tcpwin
make build-all      # Cross-build bin/tcpwin-linux-amd64 & bin/tcpwin-linux-arm64
make test           # Run unit tests
```

### Usage examples

```bash
# Trace all TCP window changes to tcp_window_changes.csv
sudo ./bin/tcpwin

# Filter by PID and destination port
sudo ./bin/tcpwin -pid 1234 -dst-port 443 -o https_windows.csv

# Filter by full 4-tuple (IPv4 or IPv6) for 30 seconds
sudo ./bin/tcpwin \
  -src-ip 10.0.0.5 -src-port 54321 \
  -dst-ip 10.0.0.9 -dst-port 5201 \
  -duration 30s \
  -output iperf_windows.csv

# Stream CSV directly to stdout, capturing every probe event (no deduplication)
sudo ./bin/tcpwin -dst-port 443 -all-events -output -
```

### Flags

| Flag | Default | Description |
| --- | --- | --- |
| `-pid` | `0` | Filter by process ID (`0` = any) |
| `-src-ip` | `""` | Filter by local/source IPv4 or IPv6 address |
| `-dst-ip` | `""` | Filter by remote/destination IPv4 or IPv6 address |
| `-src-port` | `0` | Filter by local/source TCP port (`0` = any) |
| `-dst-port` | `0` | Filter by remote/destination TCP port (`0` = any) |
| `-output`, `-o` | `tcp_window_changes.csv` | Output CSV file path (`-` for stdout) |
| `-all-events` | `false` | Emit every TCP probe event instead of only window changes |
| `-duration` | `0` | Auto-stop after duration (e.g. `30s`, `5m`; `0` = until Ctrl+C) |
| `-flush-interval` | `1s` | Interval for flushing CSV data to disk |
| `-version` | `false` | Print version/build info and exit |

## CSV Columns

| Column | Description |
| --- | --- |
| `timestamp` | UTC wall-clock timestamp (RFC3339Nano) |
| `ktime_ns` | Kernel monotonic timestamp (`bpf_ktime_get_ns`) |
| `event` | Probe source (`rcv_estab`, `xmit`, `send`, `recv`, `cwr`, `loss`) |
| `pid` | Owning process ID (`0` if socket predates tracing and hasn't done send/recv yet) |
| `comm` | Process command name |
| `family` | `ipv4` or `ipv6` |
| `src_ip`, `src_port` | Local socket IP and port |
| `dst_ip`, `dst_port` | Remote peer IP and port |
| `snd_cwnd` | Congestion window (in MSS segments) |
| `snd_ssthresh` | Slow-start threshold (in MSS segments) |
| `ca_state` | Congestion avoidance state (`OPEN`, `DISORDER`, `CWR`, `RECOVERY`, `LOSS`) |
| `snd_wnd` | Peer-advertised receive window / send window (bytes) |
| `rcv_wnd` | Local advertised receive window (bytes) |
| `rcv_ssthresh` | Receive window clamp / current receive ssthresh (bytes) |
| `packets_out` | Packets currently in flight |
| `srtt_us` | Smoothed RTT in microseconds |
| `mss` | Current MSS (`mss_cache`, bytes) |
| `sk_rcvbuf` | Socket receive buffer size (bytes) |
| `sk_sndbuf` | Socket send buffer size (bytes) |

## Docker

Build the container image:

```bash
make docker
```

Run the container (needs host PID/network visibility, BTF/debugfs access, and BPF capabilities):

```bash
# Write CSV to ./tcp_window_changes.csv on the host
docker run --rm -it \
  --privileged \
  --pid=host \
  --net=host \
  -v /sys/kernel/btf:/sys/kernel/btf:ro \
  -v /sys/kernel/debug:/sys/kernel/debug:ro \
  -v "$(pwd):/output" \
  tcpwin:latest -dst-port 443 -duration 30s -output /output/https.csv
```

Or with minimal Linux capabilities instead of `--privileged` (Linux 5.8+):

```bash
docker run --rm -it \
  --cap-drop=ALL \
  --cap-add=BPF \
  --cap-add=PERFMON \
  --cap-add=SYS_RESOURCE \
  --pid=host \
  --net=host \
  -v /sys/kernel/btf:/sys/kernel/btf:ro \
  -v /sys/kernel/debug:/sys/kernel/debug:ro \
  -v "$(pwd):/output" \
  tcpwin:latest -output /output/tcp_window_changes.csv
```

## GitHub Actions CI/CD

The workflow in [`.github/workflows/tcpwin.yml`](../.github/workflows/tcpwin.yml) automatically:
1. Compiles eBPF objects and runs unit tests (`make test`).
2. Cross-builds `linux/amd64` and `linux/arm64` static binaries + `SHA256SUMS` (`make build-all`).
3. Builds a multi-arch (`linux/amd64`, `linux/arm64`) Docker image (and pushes to `ghcr.io` on pushes to `main` or `v*` tags).
4. Publishes GitHub Releases with attached binaries when a `v*` tag is pushed.
