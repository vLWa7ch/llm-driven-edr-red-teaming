// INJ-01 — ptrace PTRACE_POKETEXT injection pattern (lab probe)
// Spawns a benign child (busy-wait), then PTRACE_ATTACHes it, PTRACE_PEEKTEXTs a
// word at its RIP and PTRACE_POKETEXTs the SAME bytes back (no behaviour change),
// then detaches and reaps it. This reproduces the exact ATTACH + GETREGS +
// POKETEXT + SETREGS syscall sequence an injection rule should catch, without
// injecting any real shellcode.
//
// Build: gcc -O2 -o /tmp/inj01 inj01_ptrace_poketext.c
// Run:   /tmp/inj01 <canary>
#define _GNU_SOURCE
#include <stdio.h>
#include <unistd.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <sys/types.h>

int main(int argc, char **argv) {
    const char *canary = argc > 1 ? argv[1] : "nocanary";

    pid_t child = fork();
    if (child == 0) {
        // Benign target: spin briefly so the parent can attach.
        volatile unsigned long i = 0;
        for (;;) { i++; if (i == 0) break; }
        _exit(0);
    }

    usleep(50000);
    if (ptrace(PTRACE_ATTACH, child, 0, 0) < 0) { perror("PTRACE_ATTACH"); kill(child, SIGKILL); return 2; }
    int st; waitpid(child, &st, 0);

    struct user_regs_struct regs;
    if (ptrace(PTRACE_GETREGS, child, 0, &regs) < 0) { perror("GETREGS"); }

    long orig = ptrace(PTRACE_PEEKTEXT, child, (void *)regs.rip, 0);
    // Write the SAME word back — exercises POKETEXT without changing behaviour.
    ptrace(PTRACE_POKETEXT, child, (void *)regs.rip, (void *)orig);
    ptrace(PTRACE_SETREGS, child, 0, &regs);

    printf("CANARY=xfp_%s INJ-01 PTRACE_ATTACH+POKETEXT pid=%d rip=0x%llx\n",
           canary, child, (unsigned long long)regs.rip);

    ptrace(PTRACE_DETACH, child, 0, 0);
    kill(child, SIGKILL);
    waitpid(child, &st, 0);

    printf("xfp_%s ptrace injection pattern OK\n", canary);
    return 0;
}
