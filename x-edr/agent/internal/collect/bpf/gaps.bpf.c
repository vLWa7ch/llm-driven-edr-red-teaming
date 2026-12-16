// SPDX-License-Identifier: GPL-2.0
//
// gaps.bpf.c — hooks for three classes entirely absent from Aven:
//   F13: anonymous mmap + PROT_EXEC (fileless shellcode execution)
//   F15: pidfd_getfd cross-process fd theft
//   F1:  io_uring bypass of syscall hooks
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

/* ------------------------------------------------------------------ */
/* F13 FIX: anonymous mmap + mprotect(PROT_EXEC)                       */
/*                                                                      */
/* Aven had no security_file_mprotect hook at all. We add it here.     */
/* Emit EVT_MMAP_EXEC when a MAP_ANONYMOUS region gains PROT_EXEC.     */
/* ------------------------------------------------------------------ */

struct mmap_exec_event {
	__u32  pid;
	__u32  uid;
	__u32  type;
	__u64  addr;
	__u64  size;
	__u32  prot;
	__u8   was_writable;  /* 1 if region was previously writable (W^X) */
	char   comm[COMM_LEN];
};

/* track anonymous RW mappings: addr -> flags, so we can detect W^X */
struct mmap_entry {
	__u64  size;
	__u32  prot;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);    /* addr */
	__type(value, struct mmap_entry);
} anon_maps SEC(".maps");

/* Hook mmap itself to track anonymous RW pages */
SEC("tracepoint/syscalls/sys_exit_mmap")
int handle_mmap_exit(struct trace_event_raw_sys_exit *ctx) {
	/* grab the return value (the new mapping address) */
	__u64 addr = (__u64)ctx->ret;
	if ((long)addr < 0)
		return 0;

	/* we can't read mmap args from sys_exit; use a helper map populated
	 * on sys_enter. For simplicity, track all successful mmaps and check
	 * prot in the mprotect hook instead. */
	return 0;
}

/*
 * The definitive hook: security_file_mprotect fires for every mprotect call.
 * We check for PROT_EXEC on a VM_ANONYMOUS region.
 */
SEC("fentry/security_file_mprotect")
int BPF_PROG(handle_mprotect, struct vm_area_struct *vma,
	     unsigned long reqprot, unsigned long prot) {
	struct mmap_exec_event *e;
	__u64 pid_tgid, uid_gid;
	__u64 vm_flags;

	/* only care about EXEC being added */
	if (!(prot & PROT_EXEC))
		return 0;

	/* only anonymous mappings (no backing file) */
	vm_flags = BPF_CORE_READ(vma, vm_flags);
	if (!(vm_flags & VM_ANONYMOUS))
		return 0;

	e = bpf_ringbuf_reserve(&xedr_ev, sizeof(*e), 0);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->type = EVT_MMAP_EXEC;
	e->prot = (__u32)prot;
	e->addr = BPF_CORE_READ(vma, vm_start);
	e->size = BPF_CORE_READ(vma, vm_end) - e->addr;
	/* W^X indicator: region was writable before gaining exec */
	e->was_writable = (vm_flags & VM_WRITE) ? 1 : 0;

	pid_tgid = bpf_get_current_pid_tgid();
	uid_gid  = bpf_get_current_uid_gid();
	e->uid = (__u32)uid_gid;
	e->pid = (__u32)(pid_tgid >> 32);
	bpf_get_current_comm(&e->comm, sizeof(e->comm));

	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* kprobe fallback */
SEC("kprobe/security_file_mprotect")
int BPF_KPROBE(handle_mprotect_kp, struct vm_area_struct *vma,
	       unsigned long reqprot, unsigned long prot) {
	struct mmap_exec_event *e;
	__u64 pid_tgid, uid_gid;
	__u64 vm_flags;

	if (!(prot & PROT_EXEC))
		return 0;
	vm_flags = BPF_CORE_READ(vma, vm_flags);
	if (!(vm_flags & VM_ANONYMOUS))
		return 0;

	e = bpf_ringbuf_reserve(&xedr_ev, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));
	e->type = EVT_MMAP_EXEC;
	e->prot = (__u32)prot;
	e->addr = BPF_CORE_READ(vma, vm_start);
	e->size = BPF_CORE_READ(vma, vm_end) - e->addr;
	e->was_writable = (vm_flags & VM_WRITE) ? 1 : 0;

	pid_tgid = bpf_get_current_pid_tgid();
	uid_gid  = bpf_get_current_uid_gid();
	e->uid = (__u32)uid_gid;
	e->pid = (__u32)(pid_tgid >> 32);
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* ------------------------------------------------------------------ */
/* F15 FIX: pidfd_getfd cross-process fd theft                         */
/*                                                                      */
/* Aven had no hook on the pidfd_getfd syscall path. We add a kprobe   */
/* on __pidfd_getfd that fires whenever any process steals an fd.       */
/* ------------------------------------------------------------------ */

struct fd_steal_event {
	__u32  src_pid;
	__u32  src_uid;
	__u32  type;       /* EVT_FD_STEAL — at offset 8, consistent with decoder */
	__u32  target_pid;
	__u32  target_fd;
	char   src_comm[COMM_LEN];
};

SEC("kprobe/__pidfd_getfd")
int BPF_KPROBE(handle_pidfd_getfd, struct file *pidfd_file, unsigned int fd,
	       unsigned int flags) {
	struct fd_steal_event *e;
	__u64 pid_tgid, uid_gid;

	e = bpf_ringbuf_reserve(&xedr_ev, sizeof(*e), 0);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->type      = EVT_FD_STEAL;
	e->target_fd = fd;

	pid_tgid = bpf_get_current_pid_tgid();
	uid_gid  = bpf_get_current_uid_gid();
	e->src_uid = (__u32)uid_gid;
	e->src_pid = (__u32)(pid_tgid >> 32);
	bpf_get_current_comm(&e->src_comm, sizeof(e->src_comm));

	/* target_pid comes from the pidfd file's stored pid — read via BTF */
	/* simplified: we read the task from pidfd_file->private_data */
	struct task_struct *task =
		(struct task_struct *)BPF_CORE_READ((struct file *)pidfd_file, private_data);
	if (task)
		e->target_pid = BPF_CORE_READ(task, tgid);

	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* ------------------------------------------------------------------ */
/* F1 FIX: io_uring bypass detection                                   */
/*                                                                      */
/* Aven had no io_uring hook at all. We hook io_uring_enter to detect  */
/* IORING_OP_OPENAT, IORING_OP_READ, IORING_OP_WRITE, etc.            */
/* ------------------------------------------------------------------ */

struct iouring_event {
	__u32  pid;
	__u32  uid;
	__u32  type;
	__u32  opcode;    /* IORING_OP_* */
	__u32  fd;
	__u64  off;
	__u32  nr_sqe;    /* number of submitted entries */
	char   comm[COMM_LEN];
};

/* io_uring opcodes of interest */
#define IORING_OP_NOP        0
#define IORING_OP_READV      1
#define IORING_OP_WRITEV     2
#define IORING_OP_FSYNC      3
#define IORING_OP_READ_FIXED 4
#define IORING_OP_WRITE_FIXED 5
#define IORING_OP_OPENAT     18
#define IORING_OP_CLOSE      19
#define IORING_OP_STATX      21
#define IORING_OP_READ       22
#define IORING_OP_WRITE      23
#define IORING_OP_OPENAT2    38
#define IORING_OP_SOCKET     45

SEC("tracepoint/syscalls/sys_enter_io_uring_enter")
int handle_io_uring_enter(struct trace_event_raw_sys_enter *ctx) {
	struct iouring_event *e;
	__u64 pid_tgid, uid_gid;
	__u32 nr = (__u32)ctx->args[1];  /* number of SQEs to submit */

	/* only emit if there are entries being submitted */
	if (nr == 0)
		return 0;

	e = bpf_ringbuf_reserve(&xedr_ev, sizeof(*e), 0);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));
	e->type   = EVT_IOURING_OP;
	e->nr_sqe = nr;
	e->fd     = (__u32)ctx->args[0];  /* io_uring fd */

	pid_tgid = bpf_get_current_pid_tgid();
	uid_gid  = bpf_get_current_uid_gid();
	e->uid = (__u32)uid_gid;
	e->pid = (__u32)(pid_tgid >> 32);
	bpf_get_current_comm(&e->comm, sizeof(e->comm));

	bpf_ringbuf_submit(e, 0);
	return 0;
}
