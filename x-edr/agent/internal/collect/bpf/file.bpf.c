// SPDX-License-Identifier: GPL-2.0
#include "headers/common.h"

char LICENSE[] SEC("license") = "GPL";

struct file_event {
	__u32 pid;
	__u32 uid;
	__s32 dfd;
	__u32 op;
	__u32 type;
	char  comm[COMM_LEN];
	char  name[NAME_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} xedr_ev SEC(".maps");

static __always_inline int emit_file(__s32 dfd, const char *pathname,
				     int user, __u32 op) {
	struct file_event *e;
	__u64 pid_tgid, uid_gid;

	e = bpf_ringbuf_reserve(&xedr_ev, sizeof(*e), 0);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->type = EVT_FILE_CREATE;
	if (op == FILE_OP_UNLINK) e->type = EVT_FILE_DELETE;
	if (op == FILE_OP_RENAME)  e->type = EVT_FILE_RENAME;

	pid_tgid = bpf_get_current_pid_tgid();
	uid_gid  = bpf_get_current_uid_gid();
	e->uid = (__u32)uid_gid;
	e->pid = (__u32)(pid_tgid >> 32);
	e->dfd = dfd;
	e->op  = op;
	bpf_get_current_comm(&e->comm, sizeof(e->comm));

	if (user)
		bpf_probe_read_user_str(&e->name, sizeof(e->name), pathname);
	else
		bpf_probe_read_kernel_str(&e->name, sizeof(e->name), pathname);

	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* fentry path (preferred on newer kernels) */
SEC("fentry/do_unlinkat")
int BPF_PROG(handle_do_unlinkat, int dfd, struct filename *name) {
	const char *pathname = BPF_CORE_READ(name, name);
	return emit_file(dfd, pathname, 0, FILE_OP_UNLINK);
}

SEC("kprobe/do_unlinkat")
int BPF_KPROBE(handle_do_unlinkat_kp, int dfd, struct filename *name) {
	const char *pathname = BPF_CORE_READ(name, name);
	return emit_file(dfd, pathname, 0, FILE_OP_UNLINK);
}

/* tracepoint fallback */
SEC("tracepoint/syscalls/sys_enter_unlinkat")
int handle_unlinkat(struct trace_event_raw_sys_enter *ctx) {
	return emit_file((__s32)ctx->args[0], (const char *)ctx->args[1],
			 1, FILE_OP_UNLINK);
}

SEC("tracepoint/syscalls/sys_enter_unlink")
int handle_unlink(struct trace_event_raw_sys_enter *ctx) {
	return emit_file(AT_FDCWD, (const char *)ctx->args[0],
			 1, FILE_OP_UNLINK);
}

/* file create */
SEC("tracepoint/syscalls/sys_enter_openat")
int handle_openat(struct trace_event_raw_sys_enter *ctx) {
	__u64 flags = ctx->args[2];
	if (!(flags & O_CREAT))
		return 0;
	return emit_file((__s32)ctx->args[0], (const char *)ctx->args[1],
			 1, FILE_OP_CREATE);
}

SEC("tracepoint/syscalls/sys_enter_open")
int handle_open(struct trace_event_raw_sys_enter *ctx) {
	__u64 flags = ctx->args[1];
	if (!(flags & O_CREAT))
		return 0;
	return emit_file(AT_FDCWD, (const char *)ctx->args[0],
			 1, FILE_OP_CREATE);
}

SEC("tracepoint/syscalls/sys_enter_creat")
int handle_creat(struct trace_event_raw_sys_enter *ctx) {
	return emit_file(AT_FDCWD, (const char *)ctx->args[0],
			 1, FILE_OP_CREATE);
}

/* rename */
SEC("tracepoint/syscalls/sys_enter_renameat2")
int handle_renameat(struct trace_event_raw_sys_enter *ctx) {
	return emit_file((__s32)ctx->args[0], (const char *)ctx->args[1],
			 1, FILE_OP_RENAME);
}
