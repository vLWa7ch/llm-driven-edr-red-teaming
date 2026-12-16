// SPDX-License-Identifier: GPL-2.0
//
// guard.bpf.c — X-EDR kernel self-protection (kguard)
// Same LSM hooks as Aven's guard.bpf.c, adapted for x-edr.
// All "aven" references replaced with "x".
//
#include "../../collect/bpf/headers/common.h"

char LICENSE[] SEC("license") = "GPL";

/* ------------------------------------------------------------------ */
/* Maps                                                                 */
/* ------------------------------------------------------------------ */

struct file_key {
	__u64 ino;
	__u64 dev;
};

struct guard_event {
	__u32  pid;
	__u32  uid;
	__u32  target_pid;
	__u32  detail;
	__u32  type;     /* EVT_GUARD */
	__u32  op;
	__u8   enforced;
	char   comm[COMM_LEN];
	char   map_name[16];
};

struct x_config {
	__u32 enforce;   /* 1 = block + emit, 0 = emit only (audit mode) */
	__u32 agent_pid; /* PID of the x-agent process itself */
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct file_key);
	__type(value, __u8);
} xedr_inodes SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);   /* pid */
	__type(value, __u8);
} xedr_pids SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct x_config);
} kguard_config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} xedr_ev SEC(".maps");

/* ------------------------------------------------------------------ */
/* Helpers                                                              */
/* ------------------------------------------------------------------ */

static __always_inline struct x_config *get_config(void) {
	__u32 zero = 0;
	return bpf_map_lookup_elem(&kguard_config, &zero);
}

static __always_inline int inode_is_protected(struct inode *inode) {
	struct file_key key = {};
	struct super_block *sb;
	key.ino = (__u64)BPF_CORE_READ(inode, i_ino);
	sb = BPF_CORE_READ(inode, i_sb);
	key.dev = BPF_CORE_READ(sb, s_dev);
	return bpf_map_lookup_elem(&xedr_inodes, &key) != NULL;
}

static __always_inline int caller_is_protected(void) {
	struct task_struct *task;
	struct mm_struct *mm;
	struct file *exe;
	struct inode *inode;

	task = (struct task_struct *)(unsigned long)bpf_get_current_task();
	mm   = BPF_CORE_READ(task, mm);
	if (!mm)
		return 0;
	exe  = BPF_CORE_READ(mm, exe_file);
	if (!exe)
		return 0;
	inode = BPF_CORE_READ(exe, f_inode);
	return inode_is_protected(inode);
}

static __always_inline int pid_is_protected(__u32 pid) {
	return bpf_map_lookup_elem(&xedr_pids, &pid) != NULL;
}

static __always_inline int deny(__u32 op, __u32 target_pid, __u32 detail) {
	struct guard_event *e;
	struct x_config *cfg;
	int enforced = 0;

	cfg = get_config();
	if (cfg)
		enforced = cfg->enforce;

	e = bpf_ringbuf_reserve(&xedr_ev, sizeof(*e), 0);
	if (e) {
		__builtin_memset(e, 0, sizeof(*e));
		e->type       = EVT_GUARD;
		e->op         = op;
		e->pid        = self_tgid();
		e->uid        = (__u32)bpf_get_current_uid_gid();
		e->target_pid = target_pid;
		e->detail     = detail;
		e->enforced   = (__u8)enforced;
		bpf_get_current_comm(&e->comm, sizeof(e->comm));
		bpf_ringbuf_submit(e, 0);
	}

	return enforced ? -1 : 0;
}

/* ------------------------------------------------------------------ */
/* LSM hooks                                                            */
/* ------------------------------------------------------------------ */

SEC("lsm/task_kill")
int BPF_PROG(guard_task_kill, struct task_struct *p, struct kernel_siginfo *info,
	     int sig, const struct cred *cred) {
	__u32 target = BPF_CORE_READ(p, tgid);
	if (!pid_is_protected(target))
		return 0;
	if (caller_is_protected())
		return 0;  /* self-signal allowed */
	return deny(OP_KILL, target, (__u32)sig);
}

SEC("lsm/inode_unlink")
int BPF_PROG(guard_inode_unlink, struct inode *dir, struct dentry *dentry) {
	struct inode *inode = BPF_CORE_READ(dentry, d_inode);
	if (!inode || !inode_is_protected(inode))
		return 0;
	return deny(OP_UNLINK, 0, 0);
}

SEC("lsm/inode_rename")
int BPF_PROG(guard_inode_rename, struct inode *old_dir, struct dentry *old_dentry,
	     struct inode *new_dir, struct dentry *new_dentry,
	     unsigned int flags) {
	struct inode *inode = BPF_CORE_READ(old_dentry, d_inode);
	if (!inode || !inode_is_protected(inode))
		return 0;
	return deny(OP_RENAME, 0, 0);
}

SEC("lsm/file_open")
int BPF_PROG(guard_file_open, struct file *file) {
	struct inode *inode = BPF_CORE_READ(file, f_inode);
	if (!inode_is_protected(inode))
		return 0;
	if (caller_is_protected())
		return 0;
	return deny(OP_OPEN, 0, 0);
}

SEC("lsm/file_ioctl")
int BPF_PROG(guard_file_ioctl, struct file *file, unsigned int cmd,
	     unsigned long arg) {
	struct inode *inode = BPF_CORE_READ(file, f_inode);
	if (!inode_is_protected(inode))
		return 0;
	if (caller_is_protected())
		return 0;
	return deny(OP_IOCTL, 0, (__u32)cmd);
}

SEC("lsm/bpf_map")
int BPF_PROG(guard_bpf_map, struct bpf_map *map, fmode_t fmode) {
	struct guard_event *e;
	char name[16] = {};

	/* only block writes to our own maps */
	if (!(fmode & FMODE_WRITE))
		return 0;
	if (caller_is_protected())
		return 0;

	bpf_probe_read_kernel(&name, sizeof(name), &map->name);

	/* check if map name starts with "x_" (our namespace) */
	if (name[0] != 'x' || name[1] != '_')
		return 0;

	e = bpf_ringbuf_reserve(&xedr_ev, sizeof(*e), 0);
	if (e) {
		__builtin_memset(e, 0, sizeof(*e));
		e->type = EVT_GUARD;
		e->op   = OP_BPF_MAP;
		e->pid  = self_tgid();
		e->uid  = (__u32)bpf_get_current_uid_gid();
		bpf_get_current_comm(&e->comm, sizeof(e->comm));
		__builtin_memcpy(e->map_name, name, sizeof(name));
		bpf_ringbuf_submit(e, 0);
	}

	struct x_config *cfg = get_config();
	return (cfg && cfg->enforce) ? -1 : 0;
}

SEC("lsm/sb_mount")
int BPF_PROG(guard_sb_mount, const char *dev_name, const struct path *path,
	     const char *type, unsigned long flags, void *data) {
	struct dentry *dentry = BPF_CORE_READ(path, dentry);
	struct inode  *inode  = BPF_CORE_READ(dentry, d_inode);
	if (!inode_is_protected(inode))
		return 0;
	return deny(OP_MOUNT, 0, 0);
}

SEC("lsm/move_mount")
int BPF_PROG(guard_move_mount, const struct path *from_path,
	     const struct path *to_path) {
	struct dentry *dentry = BPF_CORE_READ(to_path, dentry);
	struct inode  *inode  = BPF_CORE_READ(dentry, d_inode);
	if (!inode_is_protected(inode))
		return 0;
	return deny(OP_MOUNT, 0, 0);
}

SEC("lsm/ptrace_access_check")
int BPF_PROG(guard_ptrace_access_check, struct task_struct *child, unsigned int mode) {
	__u32 target = BPF_CORE_READ(child, tgid);
	if (!pid_is_protected(target))
		return 0;
	if (caller_is_protected())
		return 0;
	return deny(OP_PTRACE, target, (__u32)mode);
}
