// SPDX-License-Identifier: GPL-2.0
#include "headers/common.h"

char LICENSE[] SEC("license") = "GPL";

struct exit_event {
	__u32 pid;
	__u32 tid;
	__u32 uid;
	__u32 type;
	__s32 exit_code;
	char  comm[COMM_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} xedr_ev SEC(".maps");

struct sched_process_exit_args {
	__u16 common_type;
	__u8  common_flags;
	__u8  common_preempt_count;
	__s32 common_pid;
	char  comm[COMM_LEN];
	__u32 pid;
	__s32 prio;
};

SEC("tracepoint/sched/sched_process_exit")
int handle_exit(struct sched_process_exit_args *ctx) {
	struct exit_event *e;
	__u64 pid_tgid, uid_gid;

	e = bpf_ringbuf_reserve(&xedr_ev, sizeof(*e), 0);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->type = EVT_EXIT;

	pid_tgid = bpf_get_current_pid_tgid();
	uid_gid  = bpf_get_current_uid_gid();
	e->uid   = (__u32)uid_gid;
	e->tid   = (__u32)pid_tgid;
	e->pid   = (__u32)(pid_tgid >> 32);
	bpf_get_current_comm(&e->comm, sizeof(e->comm));

	bpf_ringbuf_submit(e, 0);
	return 0;
}
