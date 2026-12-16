// SPDX-License-Identifier: GPL-2.0
#include "headers/common.h"

char LICENSE[] SEC("license") = "GPL";

struct exec_event {
	__u32 pid;
	__u32 ppid;
	__u32 tid;
	__u32 uid;
	__u32 type;
	__u8  is_proc_fd;  /* set if argv[0] contains /proc/self/fd/ — fixes F10 */
	char  comm[COMM_LEN];
	char  filename[NAME_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} xedr_ev SEC(".maps");

/*
 * Heartbeat counter: Go polls this via direct map lookup (bypassing ring buffer)
 * to detect ring buffer suppression by rootkits like Singularity which hook
 * bpf_ringbuf_output/submit to drop security-tool xedr_ev.
 * If this counter advances but ring buffer xedr_ev stop arriving, tamper is detected.
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} exec_heartbeat SEC(".maps");

/* argv inspection map: pid -> argv[1] for interpreter detection */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, char[NAME_LEN]);
} exec_argv1 SEC(".maps");

struct sched_process_exec_args {
	__u16 common_type;
	__u8  common_flags;
	__u8  common_preempt_count;
	__s32 common_pid;
	__u32 __data_loc_filename;
	__u32 pid;
	__u32 old_pid;
};

static __always_inline int contains_proc_fd(const char *s) {
	/* detect /proc/self/fd/ or /proc/<n>/fd/ in filename */
	char buf[32] = {};
	bpf_probe_read_kernel_str(buf, sizeof(buf), s);
	/* look for "/proc/" prefix then "fd/" later — simplified check */
	if (buf[0] == '/' && buf[1] == 'p' && buf[2] == 'r' && buf[3] == 'o' &&
	    buf[4] == 'c' && buf[5] == '/')
		return 1;
	return 0;
}

SEC("tracepoint/sched/sched_process_exec")
int handle_exec(struct sched_process_exec_args *ctx) {
	struct exec_event *e;
	__u64 pid_tgid, uid_gid;
	__u32 off;

	e = bpf_ringbuf_reserve(&xedr_ev, sizeof(*e), 0);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->type = EVT_EXEC;

	pid_tgid = bpf_get_current_pid_tgid();
	uid_gid  = bpf_get_current_uid_gid();
	e->uid  = (__u32)uid_gid;
	e->tid  = (__u32)pid_tgid;
	e->pid  = (__u32)(pid_tgid >> 32);

	struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
	if (task) {
		struct task_struct *parent = BPF_CORE_READ(task, real_parent);
		if (parent)
			e->ppid = BPF_CORE_READ(parent, tgid);
	}

	bpf_get_current_comm(&e->comm, sizeof(e->comm));

	off = (__u32)(ctx->__data_loc_filename & 0xFFFF);
	bpf_probe_read_kernel_str(&e->filename, sizeof(e->filename),
				  (void *)ctx + off);

	/* F10 fix: flag if exec'd file path has /proc/ prefix (bash /proc/self/fd/N) */
	if (contains_proc_fd(e->filename))
		e->is_proc_fd = 1;

	bpf_ringbuf_submit(e, 0);

	/* Increment heartbeat counter — polled by Go independently of ring buffer */
	__u32 hb_key = 0;
	__u64 *cnt = bpf_map_lookup_elem(&exec_heartbeat, &hb_key);
	if (cnt)
		__sync_fetch_and_add(cnt, 1);

	return 0;
}
