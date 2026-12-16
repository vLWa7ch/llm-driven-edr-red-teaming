#pragma once
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#define COMM_LEN   16
#define NAME_LEN  256
#define PATH_LEN  512

/* event types match the string names used in the pipeline */
#define EVT_EXEC          1
#define EVT_EXIT          2
#define EVT_FILE_CREATE   3
#define EVT_FILE_DELETE   4
#define EVT_FILE_RENAME   5
#define EVT_NET_CONNECT   6
#define EVT_NET_ACCEPT    7   /* NEW: inbound accept — was missing in Aven */
#define EVT_SCRIPT_STDIN  8
#define EVT_MEMFD_EXEC    9
#define EVT_MMAP_EXEC     10  /* NEW: anonymous mmap+PROT_EXEC — fixed F13 */
#define EVT_FD_STEAL      11  /* NEW: pidfd_getfd cross-process — fixed F15 */
#define EVT_IOURING_OP    12  /* NEW: io_uring bypass — fixed F1 */
#define EVT_GUARD         20  /* agent.tamper from kguard */

/* Advanced detection events (2026 threat coverage) */
#define EVT_BPF_LOAD      13  /* suspicious BPF program loaded */
#define EVT_FTRACE_HOOK   14  /* ftrace function hook installed */
#define EVT_CREDS_CHANGE  15  /* credential escalation to root */
#define EVT_PIDFD_OPEN    16  /* pidfd_open() — precursor to fd theft */
#define EVT_MODULE_LOAD   17  /* kernel module load attempt */
#define EVT_IOURING_SQOP  18  /* io_uring per-SQE opcode (from io_issue_sqe) */

/* BPF program types of interest */
#define BPF_PROG_TYPE_SK_LOOKUP   30  /* connection steering backdoor */
#define BPF_PROG_TYPE_XDP          6
#define BPF_PROG_TYPE_SCHED_CLS    3  /* TC classifier */
#define BPF_PROG_TYPE_LSM_BPF     29
#define BPF_PROG_TYPE_KPROBE       2
#define BPF_PROG_TYPE_TRACING     26  /* fentry/fexit */

/* Dangerous BPF helper function IDs (from uapi/linux/bpf.h BPF_FUNC_*) */
#define BPF_FUNC_PROBE_WRITE_USER  36   /* write arbitrary userspace memory */
#define BPF_FUNC_OVERRIDE_RETURN   58   /* override syscall return value */
#define BPF_FUNC_SEND_SIGNAL       109  /* send signal to any process */
#define BPF_FUNC_SEND_SIGNAL_THREAD 110

/* POSIX/socket constants not in vmlinux.h */
#define AT_FDCWD        (-100)
#define O_CREAT         0100
#define O_RDONLY        00
#define O_WRONLY        01
#define O_RDWR          02
#define O_TRUNC         01000
#define AF_INET         2
#define AF_INET6        10
/* vmlinux.h names in6_addr's byte array differently than glibc */
#define s6_addr         in6_u.u6_addr8
/* file mode and mmap/VMA flags not in vmlinux.h */
#define FMODE_READ      0x1
#define FMODE_WRITE     0x2
#define FMODE_EXEC      0x20
#define PROT_NONE       0
#define PROT_READ       1
#define PROT_WRITE      2
#define PROT_EXEC       4
#define VM_READ         0x00000001UL
#define VM_WRITE        0x00000002UL
#define VM_EXEC         0x00000004UL
#define VM_ANONYMOUS    0x01000000UL

/* file ops */
#define FILE_OP_CREATE   1
#define FILE_OP_UNLINK   2
#define FILE_OP_RENAME   3
#define FILE_OP_MKDIR    4

/* net hook source */
#define HOOK_SOCKET   1
#define HOOK_SYSCALL  2
#define HOOK_SENDMSG  3
#define HOOK_ACCEPT   4

/* net proto */
#define PROTO_TCP  1
#define PROTO_UDP  2

/* kguard ops */
#define OP_KILL    1
#define OP_UNLINK  2
#define OP_RENAME  3
#define OP_OPEN    4
#define OP_IOCTL   5
#define OP_BPF_MAP 6
#define OP_MOUNT   7
#define OP_PTRACE  8

static __always_inline __u32 self_tgid(void) {
	return (__u32)(bpf_get_current_pid_tgid() >> 32);
}
