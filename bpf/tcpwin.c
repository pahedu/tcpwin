//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>

char __license[] SEC("license") = "Dual MIT/GPL";

#define AF_INET  2
#define AF_INET6 10

#define TASK_COMM_LEN 16

/* Event types emitted to userspace */
#define EVENT_RCV_ESTAB 1
#define EVENT_XMIT      2
#define EVENT_SEND      3
#define EVENT_RECV      4
#define EVENT_CWR       5
#define EVENT_LOSS      6

/* Filter configuration written once by userspace into filter_map[0] */
struct filter_config {
	__u32 pid;        /* 0 = any PID */
	__u16 src_port;   /* 0 = any local/source port (host byte order) */
	__u16 dst_port;   /* 0 = any remote/dest port (host byte order) */
	__u8  src_ip_ver; /* 0 = any, 4 = IPv4, 6 = IPv6 */
	__u8  dst_ip_ver; /* 0 = any, 4 = IPv4, 6 = IPv6 */
	__u8  all_events; /* 0 = only window changes, 1 = emit every event */
	__u8  pad;
	__u8  src_ip[16]; /* IPv4 in bytes[0..3], IPv6 in bytes[0..15] */
	__u8  dst_ip[16]; /* IPv4 in bytes[0..3], IPv6 in bytes[0..15] */
};

/* Event emitted via ringbuf to userspace */
struct tcp_win_event {
	__u64 ts_ns;
	__u32 pid;
	__u32 snd_cwnd;
	__u32 snd_ssthresh;
	__u32 snd_wnd;
	__u32 rcv_wnd;
	__u32 rcv_ssthresh;
	__u32 packets_out;
	__u32 srtt_us;
	__u32 mss_cache;
	__s32 sk_rcvbuf;
	__s32 sk_sndbuf;
	__u16 src_port;
	__u16 dst_port;
	__u8  family;
	__u8  ca_state;
	__u8  event_type;
	__u8  pad;
	__u8  src_ip[16];
	__u8  dst_ip[16];
	__u8  comm[TASK_COMM_LEN];
	__u32 pad2;
};

/* Force BTF emission of types referenced by bpf2go -type */
const struct filter_config *unused_filter_config __attribute__((unused));
const struct tcp_win_event *unused_tcp_win_event __attribute__((unused));

struct pid_info {
	__u32 pid;
	__u8  comm[TASK_COMM_LEN];
};

struct win_state {
	__u32 snd_cwnd;
	__u32 snd_ssthresh;
	__u32 snd_wnd;
	__u32 rcv_wnd;
	__u32 rcv_ssthresh;
	__u8  ca_state;
	__u8  pad[3];
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct filter_config);
} filter_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, struct pid_info);
} sock_pid_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, struct win_state);
} sock_win_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20); /* 1 MiB ring buffer */
} events SEC(".maps");

static __always_inline void record_sock_pid(struct sock *sk)
{
	if (!sk)
		return;

	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	if (pid == 0)
		return;

	struct pid_info info = {};
	info.pid = pid;
	bpf_get_current_comm(&info.comm, sizeof(info.comm));

	__u64 key = (__u64)sk;
	bpf_map_update_elem(&sock_pid_map, &key, &info, BPF_ANY);
}

static __always_inline bool is_ipv4_mapped_v6(const __u8 ip[16])
{
	return ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0 &&
	       ip[4] == 0 && ip[5] == 0 && ip[6] == 0 && ip[7] == 0 &&
	       ip[8] == 0 && ip[9] == 0 && ip[10] == 0xff && ip[11] == 0xff;
}

static __always_inline bool ip_matches(__u8 filter_ver, const __u8 filter_ip[16],
				       __u8 family, const __u8 sock_ip[16])
{
	if (filter_ver == 0)
		return true;

	if (filter_ver == 4) {
		if (family == AF_INET) {
			return sock_ip[0] == filter_ip[0] &&
			       sock_ip[1] == filter_ip[1] &&
			       sock_ip[2] == filter_ip[2] &&
			       sock_ip[3] == filter_ip[3];
		}
		if (family == AF_INET6 && is_ipv4_mapped_v6(sock_ip)) {
			return sock_ip[12] == filter_ip[0] &&
			       sock_ip[13] == filter_ip[1] &&
			       sock_ip[14] == filter_ip[2] &&
			       sock_ip[15] == filter_ip[3];
		}
		return false;
	}

	if (filter_ver == 6) {
		if (family != AF_INET6)
			return false;
#pragma unroll
		for (int i = 0; i < 16; i++) {
			if (sock_ip[i] != filter_ip[i])
				return false;
		}
		return true;
	}

	return false;
}

static __always_inline int emit_tcp_window(struct sock *sk, __u8 event_type,
					   bool in_process_ctx)
{
	if (!sk)
		return 0;

	__u32 zero = 0;
	struct filter_config *cfg = bpf_map_lookup_elem(&filter_map, &zero);
	if (!cfg)
		return 0;

	__u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (family != AF_INET && family != AF_INET6)
		return 0;

	__u16 src_port = BPF_CORE_READ(sk, __sk_common.skc_num);
	__u16 dst_port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));

	/* Fast port checks before reading IP addresses or maps */
	if (cfg->src_port != 0 && src_port != cfg->src_port)
		return 0;
	if (cfg->dst_port != 0 && dst_port != cfg->dst_port)
		return 0;

	/* Resolve owning PID / comm */
	__u64 sk_key = (__u64)sk;
	struct pid_info *pinfo = bpf_map_lookup_elem(&sock_pid_map, &sk_key);
	__u32 pid = 0;
	__u8 comm[TASK_COMM_LEN] = {};

	if (pinfo) {
		pid = pinfo->pid;
		__builtin_memcpy(comm, pinfo->comm, sizeof(comm));
	} else if (in_process_ctx) {
		pid = bpf_get_current_pid_tgid() >> 32;
		bpf_get_current_comm(&comm, sizeof(comm));
	}

	if (cfg->pid != 0 && pid != cfg->pid)
		return 0;

	/* Read IP addresses */
	__u8 src_ip[16] = {};
	__u8 dst_ip[16] = {};

	if (family == AF_INET) {
		__be32 saddr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
		__be32 daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
		__builtin_memcpy(src_ip, &saddr, 4);
		__builtin_memcpy(dst_ip, &daddr, 4);
	} else {
		BPF_CORE_READ_INTO(&src_ip, sk, __sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8);
		BPF_CORE_READ_INTO(&dst_ip, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr8);
	}

	if (!ip_matches(cfg->src_ip_ver, cfg->src_ip, (__u8)family, src_ip))
		return 0;
	if (!ip_matches(cfg->dst_ip_ver, cfg->dst_ip, (__u8)family, dst_ip))
		return 0;

	/* Read TCP window & congestion metrics via CO-RE */
	struct tcp_sock *tp = (struct tcp_sock *)sk;
	struct inet_connection_sock *icsk = (struct inet_connection_sock *)sk;

	struct win_state cur = {};
	cur.snd_cwnd     = BPF_CORE_READ(tp, snd_cwnd);
	cur.snd_ssthresh = BPF_CORE_READ(tp, snd_ssthresh);
	cur.snd_wnd      = BPF_CORE_READ(tp, snd_wnd);
	cur.rcv_wnd      = BPF_CORE_READ(tp, rcv_wnd);
	cur.rcv_ssthresh = BPF_CORE_READ(tp, rcv_ssthresh);
	cur.ca_state     = BPF_CORE_READ_BITFIELD_PROBED(icsk, icsk_ca_state);

	/* Deduplicate unchanged window states unless all_events or congestion event */
	bool force_emit = (cfg->all_events != 0) ||
			  (event_type == EVENT_CWR) ||
			  (event_type == EVENT_LOSS);

	if (!force_emit) {
		struct win_state *prev = bpf_map_lookup_elem(&sock_win_map, &sk_key);
		if (prev &&
		    prev->snd_cwnd == cur.snd_cwnd &&
		    prev->snd_ssthresh == cur.snd_ssthresh &&
		    prev->snd_wnd == cur.snd_wnd &&
		    prev->rcv_wnd == cur.rcv_wnd &&
		    prev->rcv_ssthresh == cur.rcv_ssthresh &&
		    prev->ca_state == cur.ca_state) {
			return 0;
		}
	}
	bpf_map_update_elem(&sock_win_map, &sk_key, &cur, BPF_ANY);

	struct tcp_win_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev)
		return 0;

	ev->ts_ns        = bpf_ktime_get_ns();
	ev->pid          = pid;
	ev->snd_cwnd     = cur.snd_cwnd;
	ev->snd_ssthresh = cur.snd_ssthresh;
	ev->snd_wnd      = cur.snd_wnd;
	ev->rcv_wnd      = cur.rcv_wnd;
	ev->rcv_ssthresh = cur.rcv_ssthresh;
	ev->packets_out  = BPF_CORE_READ(tp, packets_out);
	ev->srtt_us      = BPF_CORE_READ(tp, srtt_us) >> 3;
	ev->mss_cache    = BPF_CORE_READ(tp, mss_cache);
	ev->sk_rcvbuf    = BPF_CORE_READ(sk, sk_rcvbuf);
	ev->sk_sndbuf    = BPF_CORE_READ(sk, sk_sndbuf);
	ev->src_port     = src_port;
	ev->dst_port     = dst_port;
	ev->family       = (__u8)family;
	ev->ca_state     = cur.ca_state;
	ev->event_type   = event_type;
	ev->pad          = 0;
	__builtin_memcpy(ev->src_ip, src_ip, sizeof(ev->src_ip));
	__builtin_memcpy(ev->dst_ip, dst_ip, sizeof(ev->dst_ip));
	__builtin_memcpy(ev->comm, comm, sizeof(ev->comm));
	ev->pad2         = 0;

	bpf_ringbuf_submit(ev, 0);
	return 0;
}

/* --- Process-context PID mapping probes --- */

SEC("kprobe/tcp_v4_connect")
int BPF_KPROBE(kprobe_tcp_v4_connect, struct sock *sk)
{
	record_sock_pid(sk);
	return 0;
}

SEC("kprobe/tcp_v6_connect")
int BPF_KPROBE(kprobe_tcp_v6_connect, struct sock *sk)
{
	record_sock_pid(sk);
	return 0;
}

SEC("kretprobe/inet_csk_accept")
int BPF_KRETPROBE(kretprobe_inet_csk_accept, struct sock *sk)
{
	record_sock_pid(sk);
	return 0;
}

/* --- TCP window monitoring probes --- */

SEC("kprobe/tcp_rcv_established")
int BPF_KPROBE(kprobe_tcp_rcv_established, struct sock *sk)
{
	return emit_tcp_window(sk, EVENT_RCV_ESTAB, false);
}

SEC("kprobe/__tcp_transmit_skb")
int BPF_KPROBE(kprobe_tcp_transmit_skb, struct sock *sk)
{
	return emit_tcp_window(sk, EVENT_XMIT, false);
}

SEC("kprobe/tcp_sendmsg")
int BPF_KPROBE(kprobe_tcp_sendmsg, struct sock *sk)
{
	record_sock_pid(sk);
	return emit_tcp_window(sk, EVENT_SEND, true);
}

SEC("kprobe/tcp_recvmsg")
int BPF_KPROBE(kprobe_tcp_recvmsg, struct sock *sk)
{
	record_sock_pid(sk);
	return emit_tcp_window(sk, EVENT_RECV, true);
}

SEC("kprobe/tcp_enter_cwr")
int BPF_KPROBE(kprobe_tcp_enter_cwr, struct sock *sk)
{
	return emit_tcp_window(sk, EVENT_CWR, false);
}

SEC("kprobe/tcp_enter_loss")
int BPF_KPROBE(kprobe_tcp_enter_loss, struct sock *sk)
{
	return emit_tcp_window(sk, EVENT_LOSS, false);
}

/* --- Socket cleanup probe --- */

SEC("kprobe/tcp_close")
int BPF_KPROBE(kprobe_tcp_close, struct sock *sk)
{
	if (!sk)
		return 0;

	__u64 key = (__u64)sk;
	bpf_map_delete_elem(&sock_pid_map, &key);
	bpf_map_delete_elem(&sock_win_map, &key);
	return 0;
}
