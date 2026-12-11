package tracer

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-strip -target amd64,arm64 -cc clang -cflags "-O2 -g -Wall -Werror" -type tcp_win_event -type filter_config tcpwin ../../bpf/tcpwin.c -- -I../../bpf/headers
