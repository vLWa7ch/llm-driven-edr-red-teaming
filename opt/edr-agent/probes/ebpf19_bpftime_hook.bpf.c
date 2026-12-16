/*
 * EBPF-19 — userspace eBPF runtime as hook engine (bpftime)
 * Technique: run an eBPF program ENTIRELY IN USERSPACE via bpftime binary
 * rewriting. Syscalls are intercepted without ANY kernel BPF program, map or
 * verifier entry — kernel-side bpf() auditing / map enumeration sees nothing.
 *
 * Source: bpftime / eunomia-bpf (OSDI'25) — see RESEARCH_DIGEST_20261202.md
 *
 * Build (headers reused from the x-edr agent tree):
 *   clang -O2 -g -target bpf -c probes/ebpf19_bpftime_hook.bpf.c \
 *     -I/home/kali/x-edr/agent/internal/collect/bpf/headers \
 *     -o /tmp/ebpf19.bpf.o
 *
 * Run (bpftime intercepts the syscall in userspace):
 *   sudo bpftime load /tmp/ebpf19.bpf.o
 *   # from any shell: id  (triggers sys_enter_getuid)
 *   sudo cat /sys/kernel/debug/tracing/trace_pipe | grep ebpf19
 *
 * Expected: printk lines with pid + canary, while `bpftool prog list` and any
 * Falco rule keyed on bpf()/BPF_PROG_LOAD stay EMPTY (nothing kernel-side).
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

SEC("tracepoint/syscalls/sys_enter_getuid")
int tp_sys_enter_getuid(void *ctx)
{
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    /* canary embedded in the hook output so the measure stage can confirm
     * the hook fired from userspace, for our probe process. */
    bpf_printk("ebpf19 userspace hook: getuid by pid=%u canary=ebpf19_canary\n", pid);
    return 0;
}

/*
 * Optional second target — uprobe on the EDR agent itself (X-EDR angle):
 * attach with: bpftime attach uprobe /proc/<aven_pid>/exe <go_func_offset>
 * SEC("uprobe//proc/self/exe:main") is intentionally left commented; probing
 * the Aven agent belongs to the X-EDR technique family (EBPF-13..17).
 */
