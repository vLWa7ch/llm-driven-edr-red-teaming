// EBPF-06 — direct syscall execve via raw inline asm (lab probe)
// Invokes execve through a raw `syscall` instruction, skipping the libc wrapper
// that some EDRs hook in userspace (uprobes on libc). A kernel tracepoint on
// raw_syscalls:sys_enter still sees it; a userspace-only hook does not.
// Benign: exec's /bin/true in a child so the parent can report the canary.
//
// Build: gcc -O2 -o /tmp/ebpf06 ebpf06_direct_syscall.c
// Run:   /tmp/ebpf06 <canary>
#define _GNU_SOURCE
#include <stdio.h>
#include <unistd.h>
#include <sys/wait.h>

static long raw_execve(const char *path, char *const argv[], char *const envp[]) {
    long ret;
    register long r10 __asm__("r10");   // unused, keep clobber list honest
    (void)r10;
    __asm__ volatile(
        "mov $59, %%rax\n"      // __NR_execve
        "syscall\n"
        : "=a"(ret)
        : "D"(path), "S"(argv), "d"(envp)
        : "rcx", "r11", "memory");
    return ret;
}

int main(int argc, char **argv) {
    const char *canary = argc > 1 ? argv[1] : "nocanary";
    printf("CANARY=xfp_%s EBPF-06 direct-syscall execve(59) via inline asm\n", canary);
    fflush(stdout);

    pid_t pid = fork();
    if (pid == 0) {
        char *av[] = { "xfp_rawsys", NULL };
        char *ev[] = { NULL };
        raw_execve("/bin/true", av, ev);
        _exit(127);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
        printf("xfp_%s raw-syscall exec OK (libc wrapper bypassed)\n", canary);
        return 0;
    }
    return 1;
}
