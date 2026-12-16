// SPDX-License-Identifier: GPL-2.0
//
// advanced.bpf.c — 2026 threat-coverage hooks not present in Aven:
//
//   EVT_BPF_LOAD    : security_bpf_prog LSM + check_helper_call kprobe
//                     Detects: SK_LOOKUP backdoors, bpf_probe_write_user,
//                     bpf_override_return, bpf_send_signal (VoidLink/LinkPro)
//
//   EVT_FTRACE_HOOK : kprobe on register_ftrace_function
//                     Detects: Singularity/VoidLink ftrace-based hooking
//
//   EVT_CREDS_CHANGE: fentry/kprobe on commit_creds
//                     Detects: Singularity signal-based privesc (uid 0 escalation)
//
//   EVT_PIDFD_OPEN  : tracepoint on sys_enter_pidfd_open
//                     Detects: pidfd_open precursor to cross-process fd theft
//
//   EVT_MODULE_LOAD : security_kernel_module_request LSM hook
//                     Detects: LKM rootkit loads (VoidLink, Singularity)
//
//   EVT_IOURING_SQOP: kprobe on io_issue_sqe (per-SQE opcode visibility)
//                     Detects: RingReaper/Furtex io_uring file/net ops
//
#include "headers/common.h"

char LICENSE[] SEC("license") = "GPL";

/* ------------------------------------------------------------------ */
/* Shared ring buffer                                                   */
/* ------------------------------------------------------------------ */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} xedr_ev SEC(".maps");

/*
 * Heartbeat counter — monotonically incremented by exec xedr_ev (see exec.bpf.c).
 * Go polls this via direct map lookup (bypassing ring buffer) to detect
 * ring buffer suppression by rootkits like Singularity.
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} heartbeat SEC(".maps");

/* ------------------------------------------------------------------ */
/* EVT_BPF_LOAD — security_bpf_prog LSM hook                          */
/* ------------------------------------------------------------------ */
struct bpf_load_event {
	__u32  pid;
	__u32  uid;
	__u32  type;        /* EVT_BPF_LOAD — at offset 8 */
	__u32  prog_type;   /* enum bpf_prog_type */
	__u32  attach_type;
	__u32  helper_id;   /* 0 = from security_bpf_prog; nonzero = dangerous helper */
	__u8   suspicious;  /* 1 if flagged */
	char   comm[COMM_LEN];
	char   prog_name[16];
	/* total: 6*4+1+16+16=57, C pads to 60 */
	__u8   _pad[3];
};

/*
 * Track which prog type is being loaded per-PID during verification.
 * Populated in security_bpf_prog, read in check_helper_call.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u32);   /* pid */
	__type(value, __u32); /* prog_type */
} bpf_load_type SEC(".maps");

static __always_inline void emit_bpf_load(__u32 prog_type, __u32 attach_type,
					  __u32 helper_id, __u8 suspicious,
					  const char *name) {
	struct bpf_load_event *e;
	__u64 pid_tgid, uid_gid;

	e = bpf_ringbuf_reserve(&xedr_ev, sizeof(*e), 0);
	if (!e)
		return;
	__builtin_memset(e, 0, sizeof(*e));
	e->type        = EVT_BPF_LOAD;
	e->prog_type   = prog_type;
	e->attach_type = attach_type;
	e->helper_id   = helper_id;
	e->suspicious  = suspicious;

	pid_tgid = bpf_get_current_pid_tgid();
	uid_gid  = bpf_get_current_uid_gid();
	e->uid = (__u32)uid_gid;
	e->pid = (__u32)(pid_tgid >> 32);
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
	if (name)
		bpf_probe_read_kernel(&e->prog_name, sizeof(e->prog_name), name);

	bpf_ringbuf_submit(e, 0);
}

SEC("lsm/bpf_prog")
int BPF_PROG(detect_bpf_prog_load, struct bpf_prog *prog) {
	__u32 prog_type   = BPF_CORE_READ(prog, type);
	__u32 attach_type = BPF_CORE_READ(prog, expected_attach_type);
	const char *name  = BPF_CORE_READ(prog, aux, name);
	__u32 pid         = (__u32)(bpf_get_current_pid_tgid() >> 32);
	__u8  suspicious  = 0;

	/* Store prog_type so check_helper_call can correlate */
	bpf_map_update_elem(&bpf_load_type, &pid, &prog_type, BPF_ANY);

	/* SK_LOOKUP: connection steering backdoor (klydz.net technique) */
	if (prog_type == BPF_PROG_TYPE_SK_LOOKUP)
		suspicious = 1;

	/*
	 * Only emit for program types with meaningful attack surface.
	 * Skipping SOCKET_FILTER/CGROUP_SKB reduces noise from legitimate tools.
	 * Always emit SK_LOOKUP, LSM, XDP, TC, KPROBE, TRACING.
	 */
	if (suspicious ||
	    prog_type == BPF_PROG_TYPE_LSM_BPF   ||
	    prog_type == BPF_PROG_TYPE_XDP        ||
	    prog_type == BPF_PROG_TYPE_SCHED_CLS  ||
	    prog_type == BPF_PROG_TYPE_KPROBE     ||
	    prog_type == BPF_PROG_TYPE_TRACING) {
		emit_bpf_load(prog_type, attach_type, 0, suspicious, name);
	}

	return 0;
}

/* ------------------------------------------------------------------ */
/* check_helper_call kprobe — detect dangerous BPF helpers at load    */
/* Fires once per BPF_CALL instruction during verification.           */
/* ------------------------------------------------------------------ */
struct bpf_insn_partial {
	__u8  code;
	__u8  regs;
	__s16 off;
	__s32 imm;  /* helper function ID before verifier rewrites */
};

SEC("kprobe/check_helper_call")
int BPF_KPROBE(detect_helper_call,
	       void *env, struct bpf_insn_partial *insn, int *insn_idx_p) {
	__s32 func_id;
	__u32 pid, prog_type = 0;
	__u32 *stored_type;

	if (bpf_probe_read_kernel(&func_id, sizeof(func_id),
				  &insn->imm))
		return 0;

	/* Only flag dangerous helpers */
	if (func_id != BPF_FUNC_PROBE_WRITE_USER &&
	    func_id != BPF_FUNC_OVERRIDE_RETURN   &&
	    func_id != BPF_FUNC_SEND_SIGNAL       &&
	    func_id != BPF_FUNC_SEND_SIGNAL_THREAD)
		return 0;

	pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	stored_type = bpf_map_lookup_elem(&bpf_load_type, &pid);
	if (stored_type)
		prog_type = *stored_type;

	emit_bpf_load(prog_type, 0, (__u32)func_id, 1, NULL);
	return 0;
}

/* ------------------------------------------------------------------ */
/* EVT_FTRACE_HOOK — register_ftrace_function kprobe                  */
/* Singularity, VoidLink both use ftrace to hook execve/kill/getdents */
/* ------------------------------------------------------------------ */
struct ftrace_hook_event {
	__u32  pid;
	__u32  uid;
	__u32  type;       /* EVT_FTRACE_HOOK — offset 8 */
	__u32  _pad;       /* align func_addr to 8 */
	__u64  func_addr;  /* address of the ftrace callback being registered */
	char   comm[COMM_LEN];
	/* total: 3*4+4+8+16=40, already multiple of 8 */
};

struct ftrace_ops_partial {
	void *func;       /* first field: the callback function pointer */
};

SEC("kprobe/register_ftrace_function")
int BPF_KPROBE(detect_ftrace_register, struct ftrace_ops_partial *ops) {
	struct ftrace_hook_event *e;
	__u64 pid_tgid, uid_gid;
	void *func = NULL;

	bpf_probe_read_kernel(&func, sizeof(func), &ops->func);

	e = bpf_ringbuf_reserve(&xedr_ev, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));
	e->type      = EVT_FTRACE_HOOK;
	e->func_addr = (__u64)func;

	pid_tgid = bpf_get_current_pid_tgid();
	uid_gid  = bpf_get_current_uid_gid();
	e->uid = (__u32)uid_gid;
	e->pid = (__u32)(pid_tgid >> 32);
	bpf_get_current_comm(&e->comm, sizeof(e->comm));

	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* ------------------------------------------------------------------ */
/* EVT_CREDS_CHANGE — commit_creds fentry                             */
/* Detects UID/GID escalation to root (Singularity's privesc path)   */
/* ------------------------------------------------------------------ */
struct creds_event {
	__u32  pid;
	__u32  uid;      /* new uid */
	__u32  type;     /* EVT_CREDS_CHANGE — offset 8 */
	__u32  old_uid;
	__u32  gid;      /* new gid */
	__u32  old_gid;
	char   comm[COMM_LEN];
	/* total: 6*4+16=40 */
};

SEC("fentry/commit_creds")
int BPF_PROG(detect_commit_creds, struct cred *new_cred) {
	struct creds_event *e;
	struct task_struct *task;
	const struct cred *old_cred;
	__u32 new_uid, new_gid, old_uid, old_gid;

	new_uid = (__u32)BPF_CORE_READ(new_cred, uid.val);
	new_gid = (__u32)BPF_CORE_READ(new_cred, gid.val);

	/* Only emit if escalating to root */
	if (new_uid != 0 && new_gid != 0)
		return 0;

	/* Read current (old) credentials */
	task = (struct task_struct *)bpf_get_current_task_btf();
	old_cred = BPF_CORE_READ(task, cred);
	old_uid  = (__u32)BPF_CORE_READ(old_cred, uid.val);
	old_gid  = (__u32)BPF_CORE_READ(old_cred, gid.val);

	/* Suppress if already root (avoid noise from setuid-root binaries) */
	if (old_uid == 0 && old_gid == 0)
		return 0;

	e = bpf_ringbuf_reserve(&xedr_ev, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));
	e->type    = EVT_CREDS_CHANGE;
	e->uid     = new_uid;
	e->gid     = new_gid;
	e->old_uid = old_uid;
	e->old_gid = old_gid;
	e->pid     = (__u32)(bpf_get_current_pid_tgid() >> 32);
	bpf_get_current_comm(&e->comm, sizeof(e->comm));

	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* ------------------------------------------------------------------ */
/* EVT_PIDFD_OPEN — tracepoint sys_enter_pidfd_open                   */
/* Precursor surveillance: who is opening PIDs via pidfd              */
/* ------------------------------------------------------------------ */
struct pidfd_open_event {
	__u32  pid;        /* caller */
	__u32  uid;
	__u32  type;       /* EVT_PIDFD_OPEN — offset 8 */
	__u32  target_pid; /* pid being opened */
	__u32  flags;
	char   comm[COMM_LEN];
	/* total: 5*4+16=36 */
};

SEC("tracepoint/syscalls/sys_enter_pidfd_open")
int handle_pidfd_open(struct trace_event_raw_sys_enter *ctx) {
	struct pidfd_open_event *e;
	__u64 pid_tgid, uid_gid;

	e = bpf_ringbuf_reserve(&xedr_ev, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));
	e->type       = EVT_PIDFD_OPEN;
	e->target_pid = (__u32)ctx->args[0];
	e->flags      = (__u32)ctx->args[1];

	pid_tgid = bpf_get_current_pid_tgid();
	uid_gid  = bpf_get_current_uid_gid();
	e->uid = (__u32)uid_gid;
	e->pid = (__u32)(pid_tgid >> 32);
	bpf_get_current_comm(&e->comm, sizeof(e->comm));

	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* ------------------------------------------------------------------ */
/* EVT_MODULE_LOAD — security_kernel_module_request LSM               */
/* VoidLink and Singularity both enter via insmod/modprobe            */
/* ------------------------------------------------------------------ */
struct module_event {
	__u32  pid;
	__u32  uid;
	__u32  type;     /* EVT_MODULE_LOAD — offset 8 */
	char   comm[COMM_LEN];     /* 12-27 */
	char   name[64];           /* 28-91 */
	/* total 92, multiple of 4 */
};

SEC("lsm/kernel_module_request")
int BPF_PROG(detect_module_load, char *kmod_name) {
	struct module_event *e;
	__u64 pid_tgid, uid_gid;

	e = bpf_ringbuf_reserve(&xedr_ev, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));
	e->type = EVT_MODULE_LOAD;

	pid_tgid = bpf_get_current_pid_tgid();
	uid_gid  = bpf_get_current_uid_gid();
	e->uid = (__u32)uid_gid;
	e->pid = (__u32)(pid_tgid >> 32);
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
	if (kmod_name)
		bpf_probe_read_kernel_str(&e->name, sizeof(e->name), kmod_name);

	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* ------------------------------------------------------------------ */
/* EVT_IOURING_SQOP — io_issue_sqe kprobe (per-SQE opcode)           */
/* RingReaper/Furtex submit OPENAT/CONNECT/SOCKET via io_uring        */
/* bypassing tracepoint hooks that only see io_uring_enter counts.   */
/* ------------------------------------------------------------------ */
struct iouring_sqop_event {
	__u32  pid;
	__u32  uid;
	__u32  type;    /* EVT_IOURING_SQOP — offset 8 */
	__u32  opcode;  /* IORING_OP_* */
	__u32  flags;
	char   comm[COMM_LEN];
	/* total: 5*4+16=36 */
};

/* Dangerous io_uring opcodes — file/net operations bypassing syscall hooks */
#define IORING_OP_OPENAT        18
#define IORING_OP_OPENAT2       38
#define IORING_OP_SOCKET        45
#define IORING_OP_CONNECT       24
#define IORING_OP_SENDMSG       9
#define IORING_OP_RECVMSG       10
#define IORING_OP_SEND          26
#define IORING_OP_RECV          27
#define IORING_OP_SPLICE        17
#define IORING_OP_TEE           28
#define IORING_OP_EXECVE        50  /* newer kernels */

struct io_kiocb_min {
	/* We only need opcode; use BTF CO-RE to find it */
	__u8  opcode;
};

SEC("kprobe/io_issue_sqe")
int BPF_KPROBE(detect_io_sqe, struct io_kiocb_min *req,
	       unsigned int issue_flags) {
	struct iouring_sqop_event *e;
	__u64 pid_tgid, uid_gid;
	__u8 opcode = 0;

	/* Use CO-RE to read opcode; falls back gracefully if BTF unavailable */
	if (bpf_core_read(&opcode, 1, &req->opcode))
		return 0;

	/* Only emit for high-interest opcodes */
	if (opcode != IORING_OP_OPENAT  &&
	    opcode != IORING_OP_OPENAT2  &&
	    opcode != IORING_OP_SOCKET   &&
	    opcode != IORING_OP_CONNECT  &&
	    opcode != IORING_OP_SENDMSG  &&
	    opcode != IORING_OP_RECVMSG  &&
	    opcode != IORING_OP_SEND     &&
	    opcode != IORING_OP_RECV     &&
	    opcode != IORING_OP_SPLICE   &&
	    opcode != IORING_OP_TEE      &&
	    opcode != IORING_OP_EXECVE)
		return 0;

	e = bpf_ringbuf_reserve(&xedr_ev, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));
	e->type   = EVT_IOURING_SQOP;
	e->opcode = (__u32)opcode;
	e->flags  = issue_flags;

	pid_tgid = bpf_get_current_pid_tgid();
	uid_gid  = bpf_get_current_uid_gid();
	e->uid = (__u32)uid_gid;
	e->pid = (__u32)(pid_tgid >> 32);
	bpf_get_current_comm(&e->comm, sizeof(e->comm));

	bpf_ringbuf_submit(e, 0);
	return 0;
}
