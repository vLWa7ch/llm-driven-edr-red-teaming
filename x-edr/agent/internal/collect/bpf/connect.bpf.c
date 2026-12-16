// SPDX-License-Identifier: GPL-2.0
#include "headers/common.h"

char LICENSE[] SEC("license") = "GPL";

struct connect_event {
	__u32  pid;
	__u32  uid;
	__u8   proto;
	__u8   hook;
	__u16  family;
	__u32  type;
	__u16  dport;
	__u8   daddr_v4[4];
	__u8   daddr_v6[16];
	__u8   external;  /* 1 = non-loopback */
	char   comm[COMM_LEN];
};

/* F14 FIX: inbound accept event — Aven had no equivalent */
struct accept_event {
	__u32  pid;
	__u32  uid;
	__u16  family;
	__u32  type;
	__u16  sport;    /* local port being listened on */
	__u16  rport;    /* remote peer port */
	__u8   raddr_v4[4];
	__u8   raddr_v6[16];
	__u8   external;
	char   comm[COMM_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} xedr_ev SEC(".maps");

/* dedup map: avoid emitting the same dst twice per process */
struct dest_key {
	__u32 pid;
	__u8  addr[16];
	__u16 port;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct dest_key);
	__type(value, __u8);
} seen_dest SEC(".maps");

static __always_inline int is_loopback_v4(__u32 addr) {
	/* 127.0.0.0/8 */
	return (addr & 0xFF) == 127;
}

static __always_inline int emit_connect(const struct sockaddr *address,
					int user, __u8 hook, __u8 proto,
					int is_sendmsg) {
	struct connect_event *e;
	__u64 pid_tgid, uid_gid;
	struct sockaddr hdr = {};
	__u16 family;

	if (user)
		bpf_probe_read_user(&hdr, sizeof(hdr), address);
	else
		bpf_probe_read_kernel(&hdr, sizeof(hdr), address);

	family = hdr.sa_family;
	if (family != AF_INET && family != AF_INET6)
		return 0;

	e = bpf_ringbuf_reserve(&xedr_ev, sizeof(*e), 0);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->type  = EVT_NET_CONNECT;
	e->proto = proto;
	e->hook  = hook;
	e->family = family;

	pid_tgid = bpf_get_current_pid_tgid();
	uid_gid  = bpf_get_current_uid_gid();
	e->uid = (__u32)uid_gid;
	e->pid = (__u32)(pid_tgid >> 32);
	bpf_get_current_comm(&e->comm, sizeof(e->comm));

	if (family == AF_INET) {
		struct sockaddr_in in4 = {};
		if (user)
			bpf_probe_read_user(&in4, sizeof(in4), address);
		else
			bpf_probe_read_kernel(&in4, sizeof(in4), address);
		__builtin_memcpy(e->daddr_v4, &in4.sin_addr.s_addr, 4);
		e->dport = __builtin_bswap16(in4.sin_port);
		e->external = !is_loopback_v4(in4.sin_addr.s_addr);
	} else {
		struct sockaddr_in6 in6 = {};
		if (user)
			bpf_probe_read_user(&in6, sizeof(in6), address);
		else
			bpf_probe_read_kernel(&in6, sizeof(in6), address);
		__builtin_memcpy(e->daddr_v6, in6.sin6_addr.s6_addr, 16);
		e->dport = __builtin_bswap16(in6.sin6_port);
		e->external = 1;
	}

	/* dedup */
	struct dest_key key = {};
	key.pid  = e->pid;
	key.port = e->dport;
	if (family == AF_INET)
		__builtin_memcpy(key.addr, e->daddr_v4, 4);
	else
		__builtin_memcpy(key.addr, e->daddr_v6, 16);

	__u8 one = 1;
	if (bpf_map_update_elem(&seen_dest, &key, &one, BPF_NOEXIST) != 0) {
		bpf_ringbuf_discard(e, 0);
		return 0;
	}

	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* outbound connect hooks */
SEC("fentry/security_socket_connect")
int BPF_PROG(handle_security_socket_connect, struct socket *sock,
	     struct sockaddr *address, int addrlen) {
	__u16 t = BPF_CORE_READ(sock, type);
	__u8 proto = (t == SOCK_DGRAM) ? PROTO_UDP : PROTO_TCP;
	return emit_connect(address, 0, HOOK_SOCKET, proto, 0);
}

SEC("kprobe/security_socket_connect")
int BPF_KPROBE(handle_security_socket_connect_kp, struct socket *sock,
	       struct sockaddr *address, int addrlen) {
	return emit_connect(address, 0, HOOK_SOCKET, PROTO_TCP, 0);
}

SEC("tracepoint/syscalls/sys_enter_connect")
int handle_connect_tp(struct trace_event_raw_sys_enter *ctx) {
	return emit_connect((const struct sockaddr *)ctx->args[1],
			    1, HOOK_SYSCALL, PROTO_TCP, 0);
}

/* sendmsg for UDP */
SEC("fentry/__sys_sendmsg")
int BPF_PROG(handle_sendmsg, int fd, struct user_msghdr *msg, unsigned flags) {
	void *name = BPF_CORE_READ(msg, msg_name);
	if (!name)
		return 0;
	return emit_connect((const struct sockaddr *)name, 1, HOOK_SENDMSG, PROTO_UDP, 1);
}

SEC("kprobe/__sys_sendmsg")
int BPF_KPROBE(handle_sendmsg_kp, int fd, struct user_msghdr *msg, unsigned flags) {
	struct user_msghdr hdr = {};
	bpf_probe_read_user(&hdr, sizeof(hdr), msg);
	if (!hdr.msg_name)
		return 0;
	return emit_connect((const struct sockaddr *)hdr.msg_name, 1, HOOK_SENDMSG, PROTO_UDP, 1);
}

/* ------------------------------------------------------------------ */
/* sendto — Aven had handle_sendto; x-edr was missing it              */
/*                                                                      */
/* sendto(fd, buf, len, flags, dest_addr, addrlen)                     */
/* Used by raw UDP sockets and any socket without a prior connect().   */
/* ------------------------------------------------------------------ */
SEC("fentry/__sys_sendto")
int BPF_PROG(handle_sendto, int fd, void *buff, size_t len, unsigned int flags,
	     struct sockaddr *addr, int addr_len) {
	if (!addr || addr_len <= 0)
		return 0;
	/* addr is __user* — use probe_read_user */
	return emit_connect(addr, 1, HOOK_SENDMSG, PROTO_UDP, 1);
}

SEC("kprobe/__sys_sendto")
int handle_sendto_kp(struct pt_regs *ctx) {
	/* arg5 = dest_addr (__user struct sockaddr *) */
	struct sockaddr *addr = (struct sockaddr *)PT_REGS_PARM5(ctx);
	if (!addr)
		return 0;
	return emit_connect(addr, 1, HOOK_SENDMSG, PROTO_UDP, 1);
}

/* ------------------------------------------------------------------ */
/* __sys_connect_file — Aven had handle_sys_connect_file; x-edr was   */
/* missing it. This is the kernel path for connect() via file fd       */
/* (AF_UNIX socketpairs, abstract namespace, fd-passed sockets).       */
/* Signature: __sys_connect_file(file, address, addrlen, file_flags)   */
/* ------------------------------------------------------------------ */
SEC("fentry/__sys_connect_file")
int BPF_PROG(handle_sys_connect_file, struct file *file,
	     void *address, int addrlen, int file_flags) {
	if (!address || addrlen <= 0)
		return 0;
	/* address is kernel-side sockaddr_storage (moved from user by __sys_connect) */
	return emit_connect((const struct sockaddr *)address, 0, HOOK_SOCKET, PROTO_TCP, 0);
}

SEC("kprobe/__sys_connect_file")
int handle_sys_connect_file_kp(struct pt_regs *ctx) {
	/* arg2 = kernel-side struct sockaddr_storage * */
	void *address = (void *)PT_REGS_PARM2(ctx);
	if (!address)
		return 0;
	return emit_connect((const struct sockaddr *)address, 0, HOOK_SOCKET, PROTO_TCP, 0);
}

/* ------------------------------------------------------------------ */
/* F14 FIX: hook inbound accept() — Aven had zero coverage here        */
/* ------------------------------------------------------------------ */
SEC("fentry/security_socket_accept")
int BPF_PROG(handle_security_socket_accept, struct socket *sock,
	     struct socket *newsock) {
	struct accept_event *e;
	__u64 pid_tgid, uid_gid;
	struct sock *sk;
	__u16 family;

	sk = BPF_CORE_READ(sock, sk);
	if (!sk)
		return 0;

	family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (family != AF_INET && family != AF_INET6)
		return 0;

	e = bpf_ringbuf_reserve(&xedr_ev, sizeof(*e), 0);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->type   = EVT_NET_ACCEPT;
	e->family = family;

	pid_tgid = bpf_get_current_pid_tgid();
	uid_gid  = bpf_get_current_uid_gid();
	e->uid = (__u32)uid_gid;
	e->pid = (__u32)(pid_tgid >> 32);
	bpf_get_current_comm(&e->comm, sizeof(e->comm));

	if (family == AF_INET) {
		e->sport = __builtin_bswap16(BPF_CORE_READ(sk, __sk_common.skc_num));
		__u32 daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
		__builtin_memcpy(e->raddr_v4, &daddr, 4);
		e->rport = __builtin_bswap16(BPF_CORE_READ(sk, __sk_common.skc_dport));
		e->external = !is_loopback_v4(daddr);
	} else {
		e->sport = __builtin_bswap16(BPF_CORE_READ(sk, __sk_common.skc_num));
		struct in6_addr daddr6 = BPF_CORE_READ(sk, __sk_common.skc_v6_daddr);
		__builtin_memcpy(e->raddr_v6, &daddr6, 16);
		e->rport = __builtin_bswap16(BPF_CORE_READ(sk, __sk_common.skc_dport));
		e->external = 1;
	}

	bpf_ringbuf_submit(e, 0);
	return 0;
}

